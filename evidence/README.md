# Reading the evidence

These records come from November 10, 2026. In engine logs and the model, `patched` means the local candidate. File and binary hashes, source commits, tool versions and run identifiers appear in [provenance.json](provenance.json). The [source snapshots](versions.json) describe the versions examined that day, including the then-current main commit. Runtime results here concern 8.0.6.

## Engine results

| Suite | Original | Candidate |
| --- | --- | --- |
| New regressions | [8 passed, 9 failed](engine/original-regression.txt) | [17 passed](engine/patched-regression.txt) |
| Existing selection | [55 passed](engine/original-existing-threshold-tests.txt) | [55 passed](engine/patched-existing-threshold-tests.txt) |
| Supplemental concurrent case | [Failed](engine/original-concurrency.txt) | [Passed](engine/patched-concurrency.txt) |

For a short comparison, search both regression files for `t=1016.001000` in the first case. Compare `removed` on the preceding cleanup with `drop` on that packet. The existing suite includes deliberately invalid parser inputs that emit diagnostics. Each case records its result, followed by suite totals and the process exit code.

The clean builds used the same test source hash and 586 C compilation commands per tree. A second review of the stored results checked the normalized compile commands, header verification, binary hashes and individual test outcomes. The [layout measurement](engine/layout.txt) comes from a separate ABI probe. The [original](harness/original.txt) and [candidate](harness/patched.txt) model logs characterize each implementation using different assertions. The [model manifest](harness/manifest.json) identifies the extracted threshold functions.

## Packet evidence

[All 30 executions](verify/runs.csv) are listed in collection order. The `final` rows are ten pairs using the same two debug binaries. Every original run expired one threshold entry and allowed the probe. Every candidate run retained the entry and blocked the probe. All 20 engine processes exited successfully. Verify returned 1 for the original because the expected action checks failed, and 0 for the candidate.

Compare the last alert for source port 41013 and the second expiration count in the first final pair.

| Build | Flow Manager excerpts | EVE alert records |
| --- | --- | --- |
| Original | [One threshold entry expired](verify/original-01-cleanup.txt) | [Probe allowed](verify/original-01-alerts.jsonl) |
| Candidate | [Zero threshold entries expired](verify/candidate-01-cleanup.txt) | [Probe blocked](verify/candidate-01-alerts.jsonl) |

The pilot used a debug output regex filter. Candidate run 3 and original run 5 terminated with SIGSEGV while waiting for cleanup. Their exit values of −11 come from the driver’s error records. Each had 12 alerts and no probe. Missing measurements are blank. The other four runs per build showed the expected contrast. The filter was removed before the final batch. No stack trace established the cause of the crashes.

## Provenance and public edits

- Engine text files retain the six original logs with build roots shortened to `.` and fixture addresses replaced consistently. Line numbers refer to the historical tests.
- The CSV combines the two batch result files with counts from each run’s EVE data. First-pair extracts preserve the selected EVE alert lines and the three debug lines identified in the driver’s cleanup record. The original source files are identified by their relative archive paths and hashes in the provenance record.
- Historical digests identify the source material before editing. The [patch manifest](../patches/manifest.json) tracks regression changes separately. The [December 19 validation](2026-12-19/README.md) uses the sanitized public fixtures and records fresh runs separately.
- From the repository root, `sha256sum -c evidence/SHA256SUMS` checks the [public file hashes](SHA256SUMS). The checksum list excludes itself.
