# How cleanup shortened a rate-filter action

## From the lab to a controlled comparison

The first symptom was intermittent early acceptance of fresh TCP connections to an SSH service in an OPNsense inline IPS lab. Connection outcomes alone could reflect flow state, retransmissions, reloads or appliance configuration. They establish the reason for investigating. The controlled measurements below come from upstream Suricata 8.0.6. The work concerns connection filtering and makes no finding about SSH authentication.

The question was whether an active drop could disappear solely because the engine cleaned up threshold state. I compared the same packet sequence with and without a cleanup call. A second experiment let the Flow Manager run normally and synchronized the probe with its debug output.

## Two clocks in one entry

1. On the first match, `ThresholdSetup()` stores the counting-window anchor `tv1` and initializes the count to one. For a rate filter the action timestamp starts empty. [Entry setup](https://github.com/OISF/suricata/blob/4c28cc1b4ac64f48efdca6ce3e09748227a04a7e/src/detect-engine-threshold.c#L667-L696)
2. When the count exceeds the configured limit within the window, `ThresholdCheckUpdate()` sets `tv_timeout` and applies the new action. While active, matches leave `tv1` in place. The evaluator clears the action when the difference between whole-second timestamps exceeds the configured timeout. [Rate evaluation](https://github.com/OISF/suricata/blob/4c28cc1b4ac64f48efdca6ce3e09748227a04a7e/src/detect-engine-threshold.c#L798-L833)
3. The Flow Manager calls `ThresholdsExpire()`. The hash sweep consults `ThresholdEntryExpire()`, which tests only `ts > tv1 + seconds`. An eligible entry can disappear while its action is still active. The next match then starts a new counter. [Flow Manager](https://github.com/OISF/suricata/blob/4c28cc1b4ac64f48efdca6ce3e09748227a04a7e/src/flow-manager.c#L949-L961) · [Hash sweep](https://github.com/OISF/suricata/blob/4c28cc1b4ac64f48efdca6ce3e09748227a04a7e/src/util-thash.c#L442-L505) · [Expiry predicate](https://github.com/OISF/suricata/blob/4c28cc1b4ac64f48efdca6ce3e09748227a04a7e/src/detect-engine-threshold.c#L182-L190)

## One failing case

For `count 10, seconds 15, new_action drop, timeout 300`, the engine test uses fresh flowless TCP packets. Times below are relative to synthetic second 1000.

| Time | Event | Original | Candidate |
| --- | --- | --- | --- |
| 0–9 s | Matches 1 through 10 | Alert | Alert |
| 10 s | Match 11 | Drop | Drop |
| 15 s | Sweep exactly at the window boundary | 0 removed | 0 removed |
| 16 s | Match immediately before cleanup | Drop | Drop |
| 16 s | Explicit sweep | 1 removed | 0 removed |
| 16.001 s | Fresh match | Alert | Drop |

Omitting the sweep preserved the drop in both builds. The test schedules the sweep explicitly, so 16 seconds describes this experiment. Actual cleanup depends on scheduling and entry availability. [Original trace](../evidence/engine/original-regression.txt) · [Candidate trace](../evidence/engine/patched-regression.txt)

The five window/timeout pairs in seconds were 15/300, 15/3000, 60/300, 60/3000 and 120/300. All five cleanup cases failed on the original. The other four failures covered `by_dst`, `by_rule`, `by_both` and separate source keys. Five no-cleanup controls and three count or ordinary-expiry controls passed. The candidate passed all 17, including the action timeout boundary checks. A separate [focused model](../evidence/harness/original.txt) also shows how late activation can outlive a counting window even with a shorter timeout.

## Candidate and upstream designs

My [candidate](../patches/0002-threshold-retain-active-rate-actions.patch) caches `rate_timeout` at entry setup. Cleanup retains an active entry through the evaluator’s inclusive whole-second boundary. It guards against cleanup timestamps preceding activation, then falls back to the original counting-window check.

Victor Julien’s [official implementation](https://github.com/OISF/suricata/commit/147a136e28cc49a70ce02288f247186d5f4a6a25) first preserves the counting window, then checks a positive cached `timeout` against the activation timestamp. It uses padding after the key array. Upstream tests 24–26 cover longer and shorter timeouts and subsecond timing. OISF also developed a [separate Verify test](https://github.com/OISF/suricata-verify/pull/3603) with interleaved filler traffic. The [backport discussion](https://github.com/OISF/suricata/pull/16812) describes how an offline clock that fails to advance can mask the original defect on 8.0.x. This is why observing cleanup matters.

The [local layout probe](../tools/layout_options.c) measured 88 bytes for the original entry, 96 for the candidate and 88 for a compact alternative on the recorded host. Only the 96-byte candidate went through the engine comparison. Sizes depend on ABI and source version. [Measurements](../evidence/engine/layout.txt)

## Limits of the candidate

- **Reloads.** A reload that reuses the same key can leave the cached duration stale while packet evaluation uses the current rule. The experiment leaves migration policy open.
- **Memory pressure.** The hash table can recycle an unreferenced entry through [THashGetUsed](https://github.com/OISF/suricata/blob/4c28cc1b4ac64f48efdca6ce3e09748227a04a7e/src/util-thash.c#L821) outside the ordinary expiry predicate.
- **Concurrency.** One supplemental schedule ran 64 cleanup sweeps alongside detection. Wider worker schedules, reload races and whole-engine sanitizer coverage remain open.
- **Coverage.** Tests focus on IPv4 and the change from alert to drop. Other actions, callback overrides, flow-specific tracking, zero timeouts and backwards clocks require separate evaluation. The selected 55 existing tests cover part of the engine suite.
- **Replay.** The [Verify experiment](../tests/suricata-verify-2257/README.md) depends on debug output and a pinned call order. It measures simulated actions. Live forwarding and NETMAP behavior remain outside the measured scope. The [December validation](../evidence/2026-12-19/README.md) covers the official 8.0.9 release.
