# Disclosure and upstream resolution

Ruslan Usmanov opened the original ticket on November 1, 2017. His report identified the missing action-timeout check in the older `ThresholdTimeoutCheck()` path. In 2025, Philippe Antoine asked whether the problem persisted in Suricata 8 and how to reproduce it. [Original report and discussion](https://redmine.openinfosecfoundation.org/issues/2257)

## Investigation and contact

On November 10, 2026, I recorded the 8.0.6 investigation following the OPNsense lab observation. The work progressed from an isolated model to engine regressions and a packet-level reproduction. [Evidence index](../evidence/README.md)

I contacted OISF privately about the 8.0.6 behavior. In the ensuing correspondence, OISF accepted public handling under the existing ticket. This is my summary of the exchange. I have omitted the messages and exact private contact dates.

## Public record, December 2026

| Date | Event |
| --- | --- |
| December 2 | Victor Julien’s [implementation PR #16786](https://github.com/OISF/suricata/pull/16786) reached main through [staging PR #16797](https://github.com/OISF/suricata/pull/16797) as [commit 147a136e28](https://github.com/OISF/suricata/commit/147a136e28cc49a70ce02288f247186d5f4a6a25). |
| December 2 | Jason Ish cited a recent 8.0.6 re-report when proposing backport review. His comment leaves the reporter unnamed. [Public comment](https://github.com/OISF/suricata/pull/16812#issuecomment-7351655517) |
| December 6 | OISF integrated [Jason Ish’s backport PR #16812](https://github.com/OISF/suricata/pull/16812) through [staging PR #16866](https://github.com/OISF/suricata/pull/16866). [Backport ticket #9509](https://redmine.openinfosecfoundation.org/issues/9509) |
| December 15 | OISF released [Suricata 8.0.9](https://github.com/OISF/suricata/releases/tag/suricata-8.0.9). Its [history includes the backport](https://github.com/OISF/suricata/compare/76f59b7a9716c332a3fa5e585bdd2855347191f7...suricata-8.0.9). |
| December 18 | Jason Ish credited Christoffer Dahlström and linked the dahlstromsec GitHub profile in [note 17](https://redmine.openinfosecfoundation.org/issues/2257#note-17). |

The acknowledgment credits the additional report. Authorship of the official correction belongs to Victor Julien. I compared two 8.0.6 builds in November and [tested the 8.0.9 release separately on December 19](../evidence/2026-12-19/README.md).
