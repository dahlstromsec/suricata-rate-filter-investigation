#!/usr/bin/env python3
"""Build a single-bucket model from a clean Suricata 8.0.6 checkout.

Adapted on 2026-12-19 for portable source and output paths. The original
and candidate modes use different assertions to characterize each behavior.
"""
# SPDX-License-Identifier: GPL-2.0-only
# Suricata extracts copyright (C) 2007-2024 Open Information Security Foundation
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("checkout", type=Path, help="Clean Suricata source directory")
parser.add_argument("output", type=Path, help="New directory for generated files")
args = parser.parse_args()
SRC = args.checkout.resolve() / "src"
OUT = args.output.resolve()
ROOT = Path(__file__).resolve().parents[2]
commit = "4c28cc1b4ac64f48efdca6ce3e09748227a04a7e"
head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=SRC, text=True)
if head.strip() != commit:
    parser.error("Expected Suricata 8.0.6 at " + commit)
subprocess.run(["git", "diff", "--exit-code", "HEAD", "--", "detect-engine-threshold.c",
                "util-thash.c", "detect-threshold.h", "util-time.h"], cwd=SRC, check=True)
text = (SRC / "detect-engine-threshold.c").read_text()
OUT.mkdir(parents=True)


def function(source, name):
    match = re.search(r"^[^\n;]*\b" + name + r"\(", source, re.M)
    assert match, name
    end = source.index("\n}", match.start()) + 2
    return source[match.start():end] + "\n"

# Apply the archived implementation to a disposable copy.
target = OUT / "detect-engine-threshold.c"
target.write_text(text)
candidate = ROOT / "patches" / "0002-threshold-retain-active-rate-actions.patch"
subprocess.run(["patch", "--batch", "--fuzz=0", str(target), str(candidate)], check=True)
patched = target.read_text()

prefix = r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <inttypes.h>
#include <limits.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sys/time.h>
#include "util-time.h"
typedef struct { uint32_t opaque[5]; } Address;
typedef struct { int unused; } DetectAddressHead;
#include "detect-threshold.h"
#define SID 0
#define GID 1
#define REV 2
#define TRACK 3
#define TENANT 4
#define ACTION_ALERT 1
#define ACTION_DROP 2
#define ACTION_PASS 4
#define ACTION_REJECT 8
#define PACKET_ALERT_FLAG_RATE_FILTER_MODIFIED 1
#define SCLogDebug(...) ((void)0)
#define unlikely(x) (x)
typedef struct { SCTime_t ts; } Packet;
typedef struct { uint8_t action; uint8_t flags; } PacketAlert;
typedef struct {
    uint8_t (*RateFilterCallback)(const Packet *, uint32_t, uint32_t, uint32_t,
                                 uint8_t, uint8_t, void *);
    void *rate_filter_callback_arg;
} DetectEngineCtx;
static bool PacketIsIPv4(const Packet *p) { (void)p; return true; }
static void SetupCache(const Packet *p, uint8_t track, int8_t ret,
                       uint32_t sid, uint32_t gid, uint32_t rev, SCTime_t entry)
{ (void)p; (void)track; (void)ret; (void)sid; (void)gid; (void)rev; (void)entry; }
/* Minimal hash containers. Locks are modeled as uncontended, not tested. */
typedef struct THashData_ {
    struct THashData_ *next, *prev;
    void *data;
    uint32_t use_cnt;
} THashData;
typedef struct { THashData *head, *tail; bool busy; } THashHashRow;
typedef struct {
    THashHashRow *array;
    struct {
        uint32_t hash_size;
        bool (*DataExpired)(void *, SCTime_t);
        void (*DataFree)(void *);
        uint32_t (*DataSize)(void *);
    } config;
    uint64_t memuse;
    uint32_t recycled;
} THashTableContext;
#define HRLOCK_TRYLOCK(hb) ((hb)->busy ? 1 : 0)
#define HRLOCK_UNLOCK(hb) ((void)(hb))
#define THashDataLock(h) ((void)(h))
#define THashDataUnlock(h) ((void)(h))
#define DEBUG_VALIDATE_BUG_ON(x) assert(!(x))
#define SC_ATOMIC_GET(x) (x)
#define SC_ATOMIC_SUB(x,y) ((x) -= (y))
static void THashDataMoveToSpare(THashTableContext *ctx, THashData *h)
{ (void)h; ctx->recycled++; }
static void DataFree(void *p) { (void)p; }
'''

driver = r'''
typedef struct {
    ThresholdEntry entry;
    THashData node;
    THashHashRow row;
    THashTableContext hash;
} Fixture;
static void init(Fixture *f) {
    memset(f, 0, sizeof(*f));
    f->node.data = &f->entry;
    f->hash.array = &f->row;
    f->hash.config.hash_size = 1;
    f->hash.config.DataExpired = ThresholdEntryExpire;
    f->hash.config.DataFree = DataFree;
}
static uint8_t match(Fixture *f, const DetectThresholdData *td, double rel) {
    uint64_t micros = (uint64_t)(rel * 1000000.0 + .5);
    Packet p = {.ts = {.secs = 1000 + micros / 1000000, .usecs = micros % 1000000}};
    PacketAlert pa = {.action = ACTION_ALERT};
    DetectEngineCtx de = {0};
    if (f->row.head == NULL) {
        memset(&f->entry, 0, sizeof(f->entry));
        f->node.next = f->node.prev = NULL;
        f->row.head = f->row.tail = &f->node;
        assert(ThresholdSetup(td, &f->entry, p.ts, 1000004, 1, 1, 0) == 1);
    } else {
        assert(ThresholdCheckUpdate(&de, td, &f->entry, &p, 1000004, 1, 1, &pa) == 1);
    }
    return pa.action;
}
static SCTime_t stamp(double rel) {
    uint64_t micros = (uint64_t)(rel * 1000000.0 + .5);
    return (SCTime_t){.secs = 1000 + micros / 1000000, .usecs = micros % 1000000};
}
static void activate(Fixture *f, const DetectThresholdData *td) {
    for (int i = 0; i < 10; i++) assert(match(f, td, (double)i) == ACTION_ALERT);
    assert(match(f, td, 10.0) == ACTION_DROP);
    assert(SCTIME_SECS(f->entry.tv1) == 1000);
    assert(SCTIME_SECS(f->entry.tv_timeout) == 1010);
}
int main(void) {
    const uint32_t pairs[][2] = {{15,300},{15,3000},{60,300},{60,3000},{120,300}};
    printf("mode,seconds,timeout,trigger_relative,cleanup_relative,removed,probe_action\n");
    for (size_t i=0; i < sizeof(pairs)/sizeof(pairs[0]); i++) {
        DetectThresholdData td = {.type=TYPE_RATE, .track=TRACK_SRC, .count=10,
                                  .seconds=pairs[i][0], .timeout=pairs[i][1], .new_action=TH_ACTION_DROP};
        Fixture f;
        init(&f); activate(&f,&td);
        assert(match(&f,&td,td.seconds + 1.0) == ACTION_DROP);
        printf("no_cleanup,%u,%u,10,NA,0,drop\n",td.seconds,td.timeout);
        init(&f); activate(&f,&td);
        assert(THashExpire(&f.hash,stamp(td.seconds)) == 0); // strict > boundary
        assert(match(&f,&td,td.seconds - .5) == ACTION_DROP); // traffic doesn't refresh tv1
        uint32_t removed=THashExpire(&f.hash,stamp(td.seconds + 1.0));
        uint8_t action=match(&f,&td,td.seconds + 1.001);
#ifdef PATCHED
        assert(removed==0 && action==ACTION_DROP);
#else
        assert(removed==1 && action==ACTION_ALERT);
        assert(f.entry.current_count==1 && SCTIME_SECS(f.entry.tv_timeout)==0);
#endif
        printf("cleanup,%u,%u,10,%u,%u,%s\n",td.seconds,td.timeout,td.seconds+1,removed,action==ACTION_DROP?"drop":"alert");
        // Even a valid entry is skipped while referenced or its bucket is busy.
        init(&f); activate(&f,&td);
        f.node.use_cnt=1;
        assert(THashExpire(&f.hash,stamp(td.seconds+1.0))==0);
        f.node.use_cnt=0; f.row.busy=true;
        assert(THashExpire(&f.hash,stamp(td.seconds+1.0))==0);
        f.row.busy=false;
        // With no premature removal, the evaluator honors timeout at second precision.
        init(&f); activate(&f,&td);
        assert(match(&f,&td,10.0+td.timeout) == ACTION_DROP);
        assert(match(&f,&td,10.999999+td.timeout) == ACTION_DROP);
        assert(match(&f,&td,11.0+td.timeout) == ACTION_ALERT);
        assert(SCTIME_SECS(f.entry.tv_timeout)==0);
        // Fresh activation: patched cleanup must protect the same inclusive boundary.
        init(&f); activate(&f,&td);
        removed=THashExpire(&f.hash,stamp(10.999999+td.timeout));
#ifdef PATCHED
        assert(removed==0);
#else
        assert(removed==1);
#endif
        assert(THashExpire(&f.hash,stamp(11.0+td.timeout)) ==
#ifdef PATCHED
               1
#else
               0
#endif
        );
    }
    // A timeout shorter than seconds also loses state if activation occurs near
    // the end of the window: creation=0, trigger=59, cleanup=61, timeout=30.
    DetectThresholdData td={.type=TYPE_RATE,.track=TRACK_SRC,.count=10,.seconds=60,.timeout=30,.new_action=TH_ACTION_DROP};
    Fixture f; init(&f);
    for(int i=0;i<10;i++) assert(match(&f,&td,i)==ACTION_ALERT);
    assert(match(&f,&td,59)==ACTION_DROP);
    uint32_t n=THashExpire(&f.hash,stamp(61));
    uint8_t a=match(&f,&td,61.001);
#ifdef PATCHED
    assert(n==0 && a==ACTION_DROP);
#else
    assert(n==1 && a==ACTION_ALERT);
#endif
    printf("late_activation,60,30,59,61,%u,%s\n",n,a==ACTION_DROP?"drop":"alert");
    // Non-rate threshold windows should remain eligible at the original time.
    ThresholdEntry e={.tv1={.secs=1000},.seconds=60};
    assert(!ThresholdEntryExpire(&e,stamp(60)));
    assert(ThresholdEntryExpire(&e,stamp(60.000001)));
    puts("PASS: matrix, cleanup contrast, count boundary, timeout boundary, busy/ref checks, late activation, non-rate expiry");
    return 0;
}
'''

names = ["ThresholdEntryExpire", "RateFilterSetAction", "BackoffCalcNextValue",
         "ThresholdSetup", "ThresholdCheckUpdate"]
manifest = {"commit": commit, "source_sha256": hashlib.sha256(text.encode()).hexdigest(),
            "functions": {}}
for name in names:
    snippet = function(text, name)
    manifest["functions"][name] = {
        "line": text[:text.index(snippet.rstrip())].count("\n") + 1,
        "sha256": hashlib.sha256(snippet.encode()).hexdigest(),
    }

thash = function((SRC / "util-thash.c").read_text(), "THashExpire")
for mode, source in [("original", text), ("patched", patched)]:
    start = source.index("typedef struct ThresholdEntry_")
    end = source.index("} ThresholdEntry;") + len("} ThresholdEntry;")
    notice = source[:source.index("*/") + 2]
    c = notice + "\n/* Extracted for the Bug 2257 model, 2026-11-10. */\n"
    c += prefix + source[start:end] + "\n"
    c += "\n".join(function(source, name) for name in names) + thash + driver
    path = OUT / (mode + ".c")
    path.write_text(c)
    command = ["cc", "-std=gnu11", "-O1", "-g", "-Wall", "-Wextra",
               "-Wno-unused-parameter", "-Werror", "-fsanitize=undefined",
               "-fno-sanitize-recover=all", "-I", str(SRC), str(path), "-o", str(OUT / mode)]
    if mode == "patched":
        command.insert(1, "-DPATCHED")
    subprocess.run(command, check=True)
    result = subprocess.check_output([str(OUT / mode)], text=True)
    (OUT / (mode + ".txt")).write_text(result)
    print(mode + ":\n" + result)
(OUT / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
