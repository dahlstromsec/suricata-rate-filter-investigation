# Suricata Bug #2257 · Why a temporary drop ended early

[Christoffer Dahlström](https://github.com/dahlstromsec) · Suricata 8.0.6 · OPNsense IDS/IPS lab

In an OPNsense IDS/IPS lab, I saw new TCP connections to an SSH service succeed while a Suricata `rate_filter` should still have been dropping them. I independently rediscovered a defect that Ruslan Usmanov first reported in 2017. [OISF Bug #2257](https://redmine.openinfosecfoundation.org/issues/2257)

I traced the problem to two timers. One controls how long Suricata counts matches. The other controls how long it applies the new action. In 8.0.6, background cleanup could delete the entry after the counting window elapsed, even while the drop was still active.

I reported my findings privately to OISF. **On December 18, 2026, Jason Ish publicly acknowledged my report.** [OISF acknowledgment](https://redmine.openinfosecfoundation.org/issues/2257#note-17)

## What I tested

I built a candidate correction and wrote regression tests that trigger cleanup between activation and the next match. A separate Suricata-Verify test waited for the engine to finish cleanup before sending a fresh probe.

| November 10, 2026 | Original 8.0.6 | 8.0.6 with my candidate |
| --- | ---: | ---: |
| Custom engine regressions passed | 8/17 | 17/17 |
| Selected existing threshold tests passed | 55/55 | 55/55 |
| Final Verify runs | 10/10 reproduced early action loss | 10/10 retained the drop |

Both builds blocked packets 11 and 12. The counting window lasted 15 seconds and the drop timeout was 300 seconds. At 21 seconds, the original allowed the probe and the candidate blocked it. These were simulated IPS decisions on synthetic traffic. [Recorded evidence and pilot crashes](evidence/README.md)

## Upstream resolution

Victor Julien implemented the official correction. Jason Ish prepared the 8.0.x backport, included in Suricata 8.0.9. [Main correction](https://github.com/OISF/suricata/pull/16786) · [8.0.x backport](https://github.com/OISF/suricata/pull/16812)

On December 19, I repeated the comparison with the public fixtures and tested the [8.0.9 release](https://github.com/OISF/suricata/releases/tag/suricata-8.0.9). Both 8.0.6 builds reproduced the November results. The release passed all 17 regressions and blocked the probe in 10/10 direct driver runs. Verify itself skipped 8.0.9 because the test specifies 8.0.6. [December results and compatibility checks](evidence/2026-12-19/README.md)

## Explore the investigation

- [Root cause, candidate design and limitations](docs/technical-report.md)
- [Responsible disclosure and maintainer timeline](docs/disclosure.md)
- [Reproduce the engine tests and packet replay](docs/reproduction.md)
- [Review the two patches](patches/README.md)

I used AI assistance for source research, test and candidate development, evidence review and documentation.

## License

I distribute this investigation under [GPL-2.0-only](LICENSE). See [third-party notices](THIRD_PARTY_NOTICES.md) for upstream credits and the Suricata-Verify license.
