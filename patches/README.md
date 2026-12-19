# Historical patches for Suricata 8.0.6

Both diffs target [4c28cc1b4a](https://github.com/OISF/suricata/tree/4c28cc1b4ac64f48efdca6ce3e09748227a04a7e). The [series](series) lists the order for the candidate unit-test build.

1. [Regression patch](0001-threshold-cleanup-regression.patch) adds 17 tests to `src/util-threshold-config.c`. Apply it to both unit builds. The [concurrent case](../tests/engine/concurrency.c) uses these fixture helpers and is registered separately.
2. [Candidate patch](0002-threshold-retain-active-rate-actions.patch) changes `src/detect-engine-threshold.c`. Apply it only to candidate builds. The debug comparison omits both C test additions.

The [manifest](manifest.json) records the historical inputs, the review export and the public files. The regression export corrected an outdated compilation comment. The public regression and concurrent case use documentation addresses in place of lab addresses. The candidate is byte-identical to the tested patch.

Use the [reproduction guide](../docs/reproduction.md) for build commands. Victor Julien’s [official correction](https://github.com/OISF/suricata/pull/16786) has a separate implementation and test suite.
