# Reproducing the 8.0.6 comparison

The [archived results](../evidence/README.md) can be inspected without building Suricata. The commands below reconstruct the experiment in disposable trees. They use the public address substitutions and portable paths. The [December validation](../evidence/2026-12-19/README.md) records execution with the public fixtures and the separate 8.0.9 compatibility procedure.

## Prepare the sources

Use Bash on a provisioned Linux system with Git, tar, GNU patch, Python 3, PyYAML, Autotools, pkg-config, Make, GCC/G++, Rust, Cargo, cbindgen and the Suricata development libraries including PCRE2, YAML, Jansson and libpcap. The [build record](../evidence/provenance.json) lists the measured tool versions. The original builds used cached Cargo dependencies offline. A fresh environment needs access to the locked dependencies.

Start in the root of this repository. Keep the same shell for the following commands. Stop on any preparation or build error. The commands use a new temporary directory and install nothing system-wide.

```bash
repo="$PWD"
work=$(mktemp -d)
base=4c28cc1b4ac64f48efdca6ce3e09748227a04a7e
git clone --branch suricata-8.0.6 --depth 1 https://github.com/OISF/suricata.git "$work/source"
git -C "$work/source" rev-parse HEAD
git clone https://github.com/OISF/suricata-verify.git "$work/verify"
git -C "$work/verify" checkout --detach d246f6e50b8912b2da2f4db9c2656956fa789867
```

Check that the printed HEAD equals `$base`. To inspect the isolated evaluator first, run the following optional model with a compiler that supports UBSan.

```bash
python3 "$repo/tests/focused-harness/run_harness.py" "$work/source" "$work/model"
```

It extracts five threshold functions and `THashExpire`, models a single bucket with uncontended locks, and applies the candidate to a temporary source copy. Both modes assert their own observed behavior. Compare the output with [the original model](../evidence/harness/original.txt) and [the candidate model](../evidence/harness/patched.txt).

## Build four independent variants

Use the helper below to build unit-test variants with the same test code, then debug variants with only the implementation difference. The supplemental concurrency fragment is included to match the recorded unit builds. The explicit binding generation step handles initially absent headers.

```bash
build_2257() (
    set -eo pipefail
    kind=$1
    variant=$2
    tree="$work/$kind-$variant"
    mkdir "$tree"
    git -C "$work/source" archive "$base" | tar -xf - -C "$tree"
    cd "$tree"
    if [ "$kind" = unit ]; then
        feature=--enable-unittests
        patch --batch --fuzz=0 -p1 < "$repo/patches/0001-threshold-cleanup-regression.patch"
        python3 - "$repo/tests/engine/concurrency.c" <<'PY'
from pathlib import Path
import sys

source = Path("src/util-threshold-config.c")
text = source.read_text()
anchor = "#undef RF2257_REQUIRE"
register = "void SCThresholdConfRegisterTests(void)\n{\n#ifdef UNITTESTS\n"
if text.count(anchor) != 1 or text.count(register) != 1:
    raise SystemExit("Unexpected test source. Check the version and regression patch.")
fragment = Path(sys.argv[1]).read_text()
text = text.replace(anchor, fragment + "\n" + anchor)
name = "SCThresholdConfTestPhase3ConcurrentExpiry"
source.write_text(text.replace(register, register + f'    UtRegisterTest("{name}", {name});\n'))
PY
    else
        feature=--enable-debug
    fi
    if [ "$variant" = candidate ]; then
        patch --batch --fuzz=0 -p1 < "$repo/patches/0002-threshold-retain-active-rate-actions.patch"
    fi
    export CC=gcc CXX=g++ LC_ALL=C TZ=UTC CARGO_BUILD_JOBS=4
    export CFLAGS='-O1 -g -fno-omit-frame-pointer'
    export CXXFLAGS="$CFLAGS"
    sh ./autogen.sh
    ./configure "$feature" --disable-gccmarch-native --disable-suricata-update \
        --disable-python --prefix="$tree/local"
    make -C rust -j4 V=1
    mkdir -p rust/gen/htp
    (cd rust && cbindgen --config cbindgen.toml --quiet --output gen/rust-bindings.h)
    (cd rust/htp && cbindgen --config cbindgen.toml --quiet --output ../gen/htp/htp_rs.h)
    (cd rust && cbindgen --config cbindgen.toml --quiet --verify --output gen/rust-bindings.h)
    (cd rust/htp && cbindgen --config cbindgen.toml --quiet --verify --output ../gen/htp/htp_rs.h)
    make -j4 V=1
    ./src/suricata -V
)

build_2257 unit original
build_2257 unit candidate
build_2257 debug original
build_2257 debug candidate
```

## Run the three engine suites

Run each selector from each unit tree. Allow expected failures to print their summaries before continuing. Check the case counts and failures against the [six engine logs](../evidence/engine/).

```bash
for variant in original candidate; do
    (
        cd "$work/unit-$variant" || exit 1
        ./src/suricata -u -U '^SCThresholdConfTest2257'
        ./src/suricata -u -U '^(SCThresholdConfTest(0[1-9]|1[0-9]|2[0-3])($| -)|ThresholdTest|DetectThreshold|DetectDetectionFilter)'
        ./src/suricata -u -U '^SCThresholdConfTestPhase3ConcurrentExpiry$'
    )
done
```

Expect nine original regression failures with evidence of premature state removal. Both builds should pass all 55 selected tests. The recorded threaded case failed on original and passed on candidate. Thread scheduling can vary across runs.

## Run Suricata-Verify

The driver locates the debug binary relative to the source directory. Use a fresh output directory for each run. Keep Python assertions enabled. These commands mirror the final alternating order. Run them in a shell that continues after an expected Verify failure.

```bash
for iteration in {1..10}; do
    for variant in original candidate; do
        (
            cd "$work/debug-$variant" || exit 1
            python3 "$work/verify/run.py" --no-validation --skip-unix-socket -j 1 -v \
                --testdir "$repo/tests" --outdir "$work/results/$variant-$iteration" \
                suricata-verify-2257
        )
    done
done
```

Read `suricata-verify-2257/output/sequence.json` beneath each result directory. For a completed run require `EXECUTED`, engine exit 0, a completed sweep before the probe and 13 distinct matching flows. The original should fail Verify with an allowed probe. The candidate should pass with a blocked probe. A skip, crash or missing sweep is inconclusive. The [test notes](../tests/suricata-verify-2257/README.md) explain the synchronization and schema settings.
