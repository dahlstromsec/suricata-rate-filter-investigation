# Public reproduction · December 19, 2026

This run used the sanitized test fixtures. The [November evidence](../README.md) records the original investigation. Separate unit and debug builds ran in two disposable Docker containers, one for the two 8.0.6 variants and one for the 8.0.9 release. Both used UID 1000, a read-only root and input mount, no network, no Linux capabilities, temporary storage and a dedicated output mount.

| Build | Custom regressions | Selected existing | Concurrent case | Upstream tests 24–26 | Post-cleanup probe |
| --- | ---: | ---: | ---: | ---: | --- |
| 8.0.6 original | 8/17 | 55/55 | 0/1 | Unavailable | Allowed in 10/10 Verify runs |
| 8.0.6 candidate | 17/17 | 55/55 | 1/1 | Unavailable | Blocked in 10/10 Verify runs |
| 8.0.9 release | 17/17 | 55/55 | 1/1 | 3/3 | Blocked in 10/10 direct driver runs |

The [unit counts and process exits](unit.csv) include the original failures. The [upstream log](upstream-tests.txt) identifies all three release-specific timeout tests. The [failure excerpts](failures.txt) show each failing case and its assertions. Both portable model outputs and the extraction manifest matched their November SHA-256 values. The model pins 8.0.6 and contains separate expectations for each implementation.

## Compatibility and interpretation

The [8.0.9 archive](https://github.com/OISF/suricata/tree/3bf1a76706146e21f1c0bb3acf97fad2936c9ccd) includes the [8.0.x backport](https://github.com/OISF/suricata/commit/76f59b7a9716c332a3fa5e585bdd2855347191f7). The historical regression patch failed its first context check. In a disposable patch copy I changed one unchanged context line from `ThresholdDestroy();` to `StatsThreadCleanup(&th_v);` to match the code immediately before the insertion point. Both hunks then applied with zero fuzz and a 267-line offset. The added test code, registrations and assertions stayed identical. The combined fixture body including the threaded case had the same SHA-256 in all three unit trees. The release debug tree used unmodified release source.

The [framework skip](version-check.txt) records an exact 8.0.6 requirement in [test.yaml](../../tests/suricata-verify-2257/test.yaml). The 8.0.9 result comes from calling the unchanged [driver](../../tests/suricata-verify-2257/drive.py) and its `--check` mode directly. Verify’s YAML filters did not run on 8.0.9. The original 8.0.6 failed Verify ten times as expected. The candidate passed all ten. All 30 engine processes exited 0.

The [replay records](replay.csv) combine driver state, the two observed sweep counts and EVE events. Review checked the ordering of cleanup and probe publication, the 13 distinct flow IDs, packet bytes against the synthetic captures, and alert actions. Each original sweep removed one threshold entry. The candidate and release removed zero. These results cover simulated IPS and a specific debug-log sequence. The first release run provides a [cleanup excerpt](release-cleanup.txt) and the [final EVE alert](release-probe.json). Live forwarding and wider concurrency remain outside this comparison.

## Build and evidence provenance

The [manifest](provenance.json) identifies commits, archives, tool versions, source hashes and binaries. The [command record](commands.txt) preserves both container invocations with the temporary host directory replaced by a variable, the build and execution scripts, and the context change. The [portable reproduction guide](../../docs/reproduction.md) gives the 8.0.6 setup.

The offline builds used the prior 8.0.6 Cargo cache and PyYAML 6.0.1. For 8.0.9 I verified all 207 registry archives against the release lockfile, including 28 newly retrieved versions, and supplied a local vendor directory. The first Rust build reported changed bindings for the two generated headers in each fresh tree. Explicit generation and subsequent `cbindgen --verify` checks succeeded before the final build in all six trees.

To repeat the release comparison, use the pinned 8.0.9 archive, adapt only the patch context as recorded, and include the same concurrency fragment for the unit build. Build debug separately without any patch. Run the existing suite selectors plus `^SCThresholdConfTest2[456]($| -)`. From the debug source root, run the two commands below with a new output directory for each iteration.

```bash
driver="$repo/tests/suricata-verify-2257/drive.py"
out=$(mktemp -d)
python3 "$driver" "$PWD/src/suricata" "$out"
python3 "$driver" --check "$out"
```
