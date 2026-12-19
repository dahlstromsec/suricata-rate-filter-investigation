# Suricata-Verify test for Bug #2257

This test uses one continuous offline Suricata 8.0.6 debug process in simulated IPS mode. The [build and execution guide](../../docs/reproduction.md) pins the Verify framework, engine source and flags.

## Why the driver stages three files

A fast offline replay can finish before background cleanup runs. [drive.py](drive.py) watches the engine’s progress and releases each stage only after its prerequisite. Each match has the same source address and a unique UDP source port.

| File | Packet time | Observation |
| --- | --- | --- |
| [activate.pcap](activate.pcap) | +0 to +0.110 s | Ten alerts allowed, then two blocked for the same source |
| [clock.pcap](clock.pcap) | +20 s | A nonmatching packet advances offline time past the 15-second window |
| [probe.pcap](probe.pcap) | +21 s | A fresh flow tests the active 300-second action after cleanup |

In the pinned [Flow Manager](https://github.com/OISF/suricata/blob/4c28cc1b4ac64f48efdca6ce3e09748227a04a7e/src/flow-manager.c#L949-L961), the HTTP range sweep precedes the threshold sweep. The driver requires two completed hash sweeps on the same thread at +20 seconds. There is no HTTP traffic and only one populated threshold entry. The second count therefore indicates whether the entry expired. Each wait has a 30-second deadline. Debug messages or call ordering can change across versions.

The [Verify checks](test.yaml) require 13 matching alerts, 10 allowed, three blocked, three threshold drops and zero flow drops. The last alert must be blocked. On the original 8.0.6 build the final probe was allowed. The framework’s EVE schema check was disabled. The driver parses EVE JSON and checks actions, source ports, timing and flow identity. [Paired excerpts and pilot results](../../evidence/README.md)

[generate.py](generate.py) creates synthetic Ethernet, IPv4 and UDP traffic using the Python standard library. The fixed capture epoch is a test input. [input.pcap](input.pcap) combines all 14 frames for inspection. The driver uses the three staged captures. To regenerate all four, run `python3 generate.py` in a disposable copy of this directory.

The YAML version check limits Verify to 8.0.6. The [December validation](../../evidence/2026-12-19/README.md) records separate direct driver checks on 8.0.9.
