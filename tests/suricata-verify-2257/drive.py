#!/usr/bin/env python3
"""Stage PCAPs using documented continuous directory mode; observe debug sweeps.

No engine calls, debugger, packet injection, production edits or unit tests.
The log parser is deliberately pinned to the 8.0.6 call sequence.
"""
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
BASE = 1700000000


def events(out):
    p = out / 'eve.json'
    result = []
    if p.exists():
        for line in p.read_text().splitlines():
            try:
                result.append(json.loads(line))
            except json.JSONDecodeError:
                pass  # An active writer can leave an incomplete final line.
    return result


def alerts(out):
    return [e for e in events(out) if e.get('event_type') == 'alert'
            and e.get('alert', {}).get('signature_id') == 1000004]


def sweep(log, timestamp):
    """Find both THash sweeps in one FlowManager iteration at timestamp.

    8.0.6 flow-manager.c calls HTTP range expiry, then threshold expiry.
    Both call THashExpire. Only this test's threshold entry can be populated.
    Thread identity and the next FlowManager timestamp bound the sequence.
    """
    current = {}
    for number, line in enumerate(log.splitlines(), 1):
        parts = line.split('|', 2)
        if len(parts) != 3:
            continue
        thread, function, message = parts
        m = re.fullmatch(r'ts (\d+)\s*', message) if function == 'FlowManager' else None
        if m:
            current[thread] = {'timestamp': int(m[1]), 'lines': [number], 'expired': []}
        elif function == 'THashExpire' and thread in current:
            m = re.fullmatch(r'timeout: ending: (\d+) entries expired\s*', message)
            if m:
                state = current[thread]
                state['lines'].append(number)
                state['expired'].append(int(m[1]))
                if state['timestamp'] == timestamp and len(state['expired']) == 2:
                    return dict(state, thread=thread)
    return None


def check(out):
    state = json.loads((out / 'sequence.json').read_text())
    assert state['status'] == 'EXECUTED', state
    assert state['suricata_exit'] == 0, state
    witness = sweep((out / 'engine.log').read_text(), BASE + 20)
    assert witness == state['cleanup'], (witness, state)
    assert state['cleanup_observed_monotonic'] < state['probe_published_monotonic']
    assert witness['expired'][0] == 0, 'Unexpected HTTP range state'
    # A corrected implementation retains the only threshold entry.
    assert witness['expired'][1] == 0, 'Active threshold entry expired prematurely'
    a = alerts(out)
    assert len(a) == 13, len(a)
    assert [e['src_port'] for e in a] == list(range(41001, 41014))
    assert len({e['flow_id'] for e in a}) == 13, 'Flow was reused'
    assert [e['alert']['action'] for e in a] == ['allowed'] * 10 + ['blocked'] * 3
    assert a[-1]['timestamp'].startswith('2023-11-14T22:13:41.'), a[-1]
    # Reject missing/truncated JSON after the engine has exited.
    for line in (out / 'eve.json').read_text().splitlines():
        json.loads(line)
    print('Activation, completed cleanup, fresh flows and post-cleanup drop verified.')


def run(binary, out):
    out.mkdir(parents=True, exist_ok=True)
    incoming = out / 'incoming'
    incoming.mkdir()
    state = {'status': 'STARTING', 'published': []}
    start = time.monotonic()
    process = None

    def save():
        (out / 'sequence.json').write_text(json.dumps(state, indent=2) + '\n')

    def publish(name):
        # Atomic rename prevents partial PCAP reads. Set increasing mtimes in
        # the recent past so the directory's documented age filter accepts them.
        target = incoming / (name + '.pcap')
        temp = out / (name + '.pending')
        temp.write_bytes((HERE / (name + '.pcap')).read_bytes())
        stamp = publication_base + len(state['published'])
        os.utime(temp, (stamp, stamp))
        temp.replace(target)
        state['published'].append({'name': name, 'mtime': stamp,
                                   'monotonic': time.monotonic()})
        save()

    def wait(label, predicate, limit=30):
        begin = time.monotonic()
        while time.monotonic() - begin < limit:
            if process.poll() is not None:
                raise RuntimeError(f'Engine exited during {label}: {process.returncode}')
            result = predicate()
            if result:
                state[label + '_wait_seconds'] = time.monotonic() - begin
                save()
                return result
            time.sleep(0.02)
        raise RuntimeError('Synchronization deadline exceeded: ' + label)

    publication_base = time.time() - 10
    command = [str(binary), '-c', str(HERE / 'suricata.yaml'), '-S', str(HERE / 'test.rules'),
               '--set', 'threshold-file=' + str(HERE / 'threshold.config'),
               '--simulate-ips', '--runmode', 'single', '-k', 'all',
               '-l', str(out), '-r', str(incoming), '--pcap-file-continuous',
               '--set', 'pcap-file.delay=1', '--set', 'pcap-file.poll-interval=1']
    state['command'] = command
    save()
    try:
        publish('activate')
        with (out / 'engine.log').open('wb') as log:
            env = os.environ.copy()
            env['TZ'] = 'UTC'
            for name in list(env):
                if name.startswith('SC_LOG_'):
                    del env[name]
            process = subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT, env=env)
            wait('activation', lambda: len(alerts(out)) == 12)
            initial = alerts(out)
            assert [e['alert']['action'] for e in initial] == ['allowed'] * 10 + ['blocked'] * 2
            state['activation_confirmed_monotonic'] = time.monotonic()
            publish('clock')
            state['cleanup'] = wait('cleanup', lambda: sweep(
                (out / 'engine.log').read_text(), BASE + 20))
            state['cleanup_observed_monotonic'] = time.monotonic()
            save()
            publish('probe')
            state['probe_published_monotonic'] = state['published'][-1]['monotonic']
            wait('probe', lambda: len(alerts(out)) == 13)
            state['probe_action'] = alerts(out)[-1]['alert']['action']
            process.send_signal(signal.SIGINT)
            state['suricata_exit'] = process.wait(timeout=20)
            if state['suricata_exit'] != 0:
                raise RuntimeError('Suricata exited unsuccessfully')
            state['status'] = 'EXECUTED'
    except Exception as error:
        state.update(status='HARNESS_ERROR', error=repr(error))
    finally:
        if process is not None and process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
            state['suricata_exit'] = process.returncode
        state['wall_seconds'] = time.monotonic() - start
        save()
    print(json.dumps(state, indent=2))
    return 0 if state['status'] == 'EXECUTED' else 2


if __name__ == '__main__':
    if sys.argv[1] == '--check':
        check(Path(sys.argv[2]).resolve())
    else:
        sys.exit(run(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve()))
