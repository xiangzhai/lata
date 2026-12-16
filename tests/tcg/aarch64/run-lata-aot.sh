#!/bin/sh
# Shared two-run/host-side driver for LATA AOT regression tests.
#
# Modes:
#   double         no-AOT / force-generate / load, compare stdout, require hit
#   double-ignore  same, check AOT_EXPECT_OUT instead of equality
#   auto           automatic generation (-1) + explicit generate-off checks
#   mmap           generate with arg 0, load with arg 1, require blob marker
#   bti            page-flags (PAGE_BTI) matching and mismatch fallback
#   compat         corrupt/truncate/key/version/identity/reloc fallback
#   concurrent     concurrent generators/loaders sharing one cache directory
set -eu

mode=$1
testbin=$2
: "${QEMU:?QEMU is required}"
QEMU_OPTS=${QEMU_OPTS:-}

case "$QEMU" in
    /*) ;;
    *) QEMU="$(cd "$(dirname "$QEMU")" && pwd)/$(basename "$QEMU")" ;;
esac
case "$testbin" in
    /*) ;;
    *) testbin="$(pwd)/$testbin" ;;
esac

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
work="$tmp/work"
cache="$tmp/cache"
cache2="$tmp/cache2"
mkdir "$work" "$cache" "$cache2"
cd "$work"

run_noopt() {
    out=$1
    err=$2
    shift 2
    env -u LATA_AOT -u LATA_AOT_DIR -u LATA_AOT_GENERATE -u LATA_AOT_LOAD \
        -u LATA_AOT_DEBUG -u LATA_AOT_STATS -u LATA_AOT_TEST_LOAD_MARKER \
        LATA_AOT=0 $QEMU $QEMU_OPTS "$testbin" "$@" >"$out" 2>"$err"
    if grep -Fq "[LATA AOT] enabled" "$err"; then
        echo "FAIL: AOT enabled message printed with LATA_AOT=0" >&2
        return 1
    fi
}

run_gen() {
    out=$1
    err=$2
    dir=$3
    shift 3
    env -u LATA_AOT_LOAD -u LATA_AOT_DEBUG -u LATA_AOT_TEST_LOAD_MARKER \
        LATA_AOT=1 LATA_AOT_DIR="$dir" LATA_AOT_GENERATE=1 \
        LATA_AOT_STATS=0 $QEMU $QEMU_OPTS "$testbin" "$@" >"$out" 2>"$err"
    if ! grep -Fq "[LATA AOT] enabled" "$err"; then
        echo "FAIL: AOT enabled message missing" >&2
        return 1
    fi
}

run_load() {
    out=$1
    err=$2
    dir=$3
    marker=$4
    shift 4
    env -u LATA_AOT_DEBUG \
        LATA_AOT=1 LATA_AOT_DIR="$dir" LATA_AOT_GENERATE=0 \
        LATA_AOT_LOAD=1 LATA_AOT_TEST_LOAD_MARKER="$marker" \
        LATA_AOT_STATS=1 $QEMU $QEMU_OPTS "$testbin" "$@" >"$out" 2>"$err"
    if ! grep -Fq "[LATA AOT] enabled" "$err"; then
        echo "FAIL: AOT enabled message missing" >&2
        return 1
    fi
}

check_cache_files() {
    dir=$1
    if [ -z "$(ls "$dir"/*.aot 2>/dev/null || true)" ]; then
        echo "FAIL: no AOT cache file generated in $dir" >&2
        return 1
    fi
}

check_stats_hit() {
    err=$1
    if ! grep -Eq 'loaded_units=[1-9][0-9]*' "$err" ||
       ! grep -Eq 'loaded_tbs=[1-9][0-9]*' "$err"; then
        echo "FAIL: AOT stats missing positive load counters:" >&2
        grep -F "[LATA AOT] stats:" "$err" >&2 || true
        return 1
    fi
}

expect_in() {
    file=$1
    text=$2
    if ! grep -Fq "$text" "$file"; then
        echo "FAIL: expected '$text' in $file" >&2
        sed -n '1,40p' "$file" >&2
        return 1
    fi
}

not_in() {
    file=$1
    text=$2
    if grep -Fq "$text" "$file" 2>/dev/null; then
        echo "FAIL: unexpected '$text' in $file" >&2
        return 1
    fi
}

case "$mode" in
double|double-ignore)
    run_noopt "$tmp/noopt.out" "$tmp/noopt.err"
    run_gen "$tmp/gen.out" "$tmp/gen.err" "$cache"
    check_cache_files "$cache"
    run_load "$tmp/load.out" "$tmp/load.err" "$cache" "$tmp/marker"
    test -s "$tmp/marker"
    check_stats_hit "$tmp/load.err"
    if [ "${AOT_EXPECT_SMC:-0}" = 1 ]; then
        if ! grep -Eq 'smc_pages=[1-9][0-9]*' "$tmp/load.err"; then
            echo "FAIL: expected smc_pages > 0" >&2
            grep -F "[LATA AOT] stats:" "$tmp/load.err" >&2 || true
            return 1
        fi
    fi
    if [ "$mode" = double ]; then
        diff -u "$tmp/noopt.out" "$tmp/gen.out"
        diff -u "$tmp/gen.out" "$tmp/load.out"
    else
        expect_in "$tmp/load.out" "${AOT_EXPECT_OUT:?AOT_EXPECT_OUT is required}"
    fi
    ;;
auto)
    run_noopt "$tmp/noopt.out" "$tmp/noopt.err"
    env -u LATA_AOT_LOAD -u LATA_AOT_DEBUG -u LATA_AOT_TEST_LOAD_MARKER \
        LATA_AOT=1 LATA_AOT_DIR="$cache" LATA_AOT_GENERATE=-1 \
        LATA_AOT_STATS=1 $QEMU $QEMU_OPTS "$testbin" \
        >"$tmp/auto.out" 2>"$tmp/auto.err"
    expect_in "$tmp/auto.err" "[LATA AOT] enabled"
    diff -u "$tmp/noopt.out" "$tmp/auto.out"
    check_cache_files "$cache"
    dynamic_tbs=$(sed -n 's/.*dynamic_tbs=\([0-9][0-9]*\).*/\1/p' \
                  "$tmp/auto.err" | tail -n 1)
    if [ "${dynamic_tbs:-0}" -lt 16 ]; then
        echo "FAIL: auto generation ran with dynamic_tbs=${dynamic_tbs:-unknown}" >&2
        return 1
    fi
    run_load "$tmp/load.out" "$tmp/load.err" "$cache" "$tmp/marker"
    test -s "$tmp/marker"
    check_stats_hit "$tmp/load.err"
    diff -u "$tmp/noopt.out" "$tmp/load.out"

    # Explicit generate=0 must not create cache files.
    env -u LATA_AOT_DEBUG -u LATA_AOT_TEST_LOAD_MARKER \
        LATA_AOT=1 LATA_AOT_DIR="$cache2" LATA_AOT_GENERATE=0 \
        LATA_AOT_LOAD=1 LATA_AOT_STATS=0 $QEMU $QEMU_OPTS "$testbin" \
        >"$tmp/off.out" 2>"$tmp/off.err"
    expect_in "$tmp/off.err" "[LATA AOT] enabled"
    if ls "$cache2"/*.aot >/dev/null 2>&1; then
        echo "FAIL: generate=0 created an AOT cache file" >&2
        return 1
    fi
    diff -u "$tmp/noopt.out" "$tmp/off.out"
    ;;
unwritable)
    run_noopt "$tmp/noopt.out" "$tmp/noopt.err"
    blocker="$tmp/not-a-dir"
    printf x > "$blocker"
    cache="$blocker/aot"
    env -u LATA_AOT_LOAD -u LATA_AOT_TEST_LOAD_MARKER \
        LATA_AOT=1 LATA_AOT_DIR="$cache" LATA_AOT_GENERATE=1 \
        LATA_AOT_DEBUG=1 LATA_AOT_STATS=1 \
        $QEMU $QEMU_OPTS "$testbin" >"$tmp/unwritable.out" 2>"$tmp/unwritable.err"
    expect_in "$tmp/unwritable.err" "[LATA AOT] enabled"
    expect_in "$tmp/unwritable.err" "cache directory $cache is not writable"
    if grep -Fq "[LATA AOT] stats: dynamic_tbs=" "$tmp/unwritable.err"; then
        :
    else
        echo "FAIL: missing AOT stats for unwritable cache" >&2
        return 1
    fi
    test ! -e "$cache"
    diff -u "$tmp/noopt.out" "$tmp/unwritable.out"
    ;;
mmap)
    run_noopt "$tmp/noopt.out" "$tmp/noopt.err" 0
    run_gen "$tmp/gen.out" "$tmp/gen.err" "$cache" 0
    check_cache_files "$cache"
    run_load "$tmp/load.out" "$tmp/load.err" "$cache" "$tmp/marker" 1
    test -s "$tmp/marker"
    expect_in "$tmp/marker" "lata-aot-mmap-blob.bin"
    check_stats_hit "$tmp/load.err"
    diff -u "$tmp/noopt.out" "$tmp/gen.out"
    diff -u "$tmp/gen.out" "$tmp/load.out"
    ;;
bti)
    run_noopt "$tmp/noopt0.out" "$tmp/noopt0.err" 0
    expect_in "$tmp/noopt0.out" "lata-aot-bti: returned 7"
    run_noopt "$tmp/noopt1.out" "$tmp/noopt1.err" 1
    expect_in "$tmp/noopt1.out" "lata-aot-bti: sigill"

    # Cache generated on an unprotected page.
    run_gen "$tmp/gen0.out" "$tmp/gen0.err" "$cache" 0
    expect_in "$tmp/gen0.out" "lata-aot-bti: returned 7"
    check_cache_files "$cache"
    run_load "$tmp/load0.out" "$tmp/load0.err" "$cache" "$tmp/marker0" 0
    expect_in "$tmp/load0.out" "lata-aot-bti: returned 7"
    expect_in "$tmp/marker0" "lata-aot-bti-blob.bin"
    check_stats_hit "$tmp/load0.err"

    # Same cache loaded on PROT_BTI page: blob unit must be rejected.
    run_load "$tmp/loadm1.out" "$tmp/loadm1.err" "$cache" "$tmp/marker1" 1
    expect_in "$tmp/loadm1.out" "lata-aot-bti: sigill"
    not_in "$tmp/marker1" "lata-aot-bti-blob.bin"

    # Cache generated on a PROT_BTI page, then loaded without PROT_BTI.
    run_gen "$tmp/gen1.out" "$tmp/gen1.err" "$cache2" 1
    expect_in "$tmp/gen1.out" "lata-aot-bti: sigill"
    check_cache_files "$cache2"
    run_load "$tmp/load1.out" "$tmp/load1.err" "$cache2" "$tmp/marker2" 1
    expect_in "$tmp/load1.out" "lata-aot-bti: sigill"
    expect_in "$tmp/marker2" "lata-aot-bti-blob.bin"
    check_stats_hit "$tmp/load1.err"
    run_load "$tmp/loadm0.out" "$tmp/loadm0.err" "$cache2" "$tmp/marker3" 0
    expect_in "$tmp/loadm0.out" "lata-aot-bti: returned 7"
    not_in "$tmp/marker3" "lata-aot-bti-blob.bin"
    ;;
compat)
    run_noopt "$tmp/noopt.out" "$tmp/noopt.err"
    run_gen "$tmp/gen.out" "$tmp/gen.err" "$cache"
    check_cache_files "$cache"
    cp -a "$cache" "$tmp/orig_cache"

    reset_cache() {
        rm -rf "$cache"
        cp -a "$tmp/orig_cache" "$cache"
    }

    mutate_cache() {
        python3 - "$cache" "$1" <<'PYEOF'
import glob
import os
import struct
import sys

cache, what = sys.argv[1], sys.argv[2]
for path in glob.glob(os.path.join(cache, "*.aot")):
    data = bytearray(open(path, "rb").read())
    if len(data) < 152:
        continue
    if what == "version":
        struct.pack_into("<I", data, 8, 99)
    elif what == "buildkey":
        struct.pack_into("<Q", data, 16, 0)
    elif what == "libsize":
        old = struct.unpack_from("<Q", data, 24)[0]
        struct.pack_into("<Q", data, 24, old + 1)
    elif what == "mtime":
        old = struct.unpack_from("<Q", data, 32)[0]
        struct.pack_into("<Q", data, 32, old + 1)
    elif what == "totalsize":
        old = struct.unpack_from("<Q", data, 144)[0]
        struct.pack_into("<Q", data, 144, old + 1)
    elif what == "reloc":
        relocs_off = struct.unpack_from("<Q", data, 112)[0]
        relocs_num = struct.unpack_from("<I", data, 76)[0]
        for i in range(relocs_num):
            off = relocs_off + i * 16
            if off + 16 <= len(data):
                struct.pack_into("<I", data, off, 0xffffffff)
                struct.pack_into("<H", data, off + 4, 0xffff)
    elif what == "bounds":
        units_off = struct.unpack_from("<Q", data, 96)[0]
        units_num = struct.unpack_from("<I", data, 68)[0]
        for i in range(units_num):
            off = units_off + i * 32 + 12
            if off + 4 <= len(data):
                struct.pack_into("<I", data, off, 0xffffffff)
    open(path, "wb").write(data)
PYEOF
    }

    corrupt_and_check() {
        name=$1
        marker="$tmp/marker_$name"
        run_load "$tmp/load_$name.out" "$tmp/load_$name.err" \
                 "$cache" "$marker"
        if [ -e "$marker" ]; then
            echo "FAIL: corrupted cache ($name) was partially loaded" >&2
            return 1
        fi
        diff -u "$tmp/noopt.out" "$tmp/load_$name.out"
    }

    # Bad magic: header must be rejected and execution falls back to JIT.
    for f in "$cache"/*.aot; do
        dd if=/dev/zero of="$f" bs=1 count=8 conv=notrunc 2>/dev/null
    done
    corrupt_and_check magic

    # Truncated file: total_size/bounds checks must reject it.
    reset_cache
    for f in "$cache"/*.aot; do
        head -c 32 "$f" > "$f.tmp"
        mv "$f.tmp" "$f"
    done
    corrupt_and_check truncate

    # Header/version/build-key/library identity mutations.
    for what in version buildkey libsize mtime totalsize bounds; do
        reset_cache
        mutate_cache "$what"
        corrupt_and_check "$what"
    done

    # Corrupt every relocation's offset and kind.
    reset_cache
    mutate_cache reloc
    corrupt_and_check reloc

    # Loading disabled must also fall back cleanly.
    reset_cache
    env -u LATA_AOT_DEBUG LATA_AOT=1 LATA_AOT_DIR="$cache" \
        LATA_AOT_GENERATE=0 LATA_AOT_LOAD=0 \
        LATA_AOT_TEST_LOAD_MARKER="$tmp/marker_noload" \
        $QEMU $QEMU_OPTS "$testbin" >"$tmp/noload.out" 2>"$tmp/noload.err"
    test ! -e "$tmp/marker_noload"
    diff -u "$tmp/noopt.out" "$tmp/noload.out"
    ;;
concurrent)
    run_noopt "$tmp/noopt.out" "$tmp/noopt.err"
    pids=
    i=1
    while [ "$i" -le 3 ]; do
        (run_gen "$tmp/gen$i.out" "$tmp/gen$i.err" "$cache") &
        pids="$pids $!"
        (env -u LATA_AOT_DEBUG -u LATA_AOT_TEST_LOAD_MARKER \
            LATA_AOT=1 LATA_AOT_DIR="$cache" LATA_AOT_GENERATE=0 \
            LATA_AOT_LOAD=1 LATA_AOT_STATS=0 $QEMU $QEMU_OPTS "$testbin" \
            >"$tmp/reader$i.out" 2>"$tmp/reader$i.err") &
        pids="$pids $!"
        i=$((i + 1))
    done
    for p in $pids; do
        wait "$p"
    done
    for i in 1 2 3; do
        diff -u "$tmp/noopt.out" "$tmp/gen$i.out"
        diff -u "$tmp/noopt.out" "$tmp/reader$i.out"
    done
    if ls "$cache"/*.tmp.* >/dev/null 2>&1; then
        echo "FAIL: stale temporary AOT file left after publish" >&2
        return 1
    fi
    check_cache_files "$cache"
    run_load "$tmp/load.out" "$tmp/load.err" "$cache" "$tmp/marker"
    test -s "$tmp/marker"
    check_stats_hit "$tmp/load.err"
    diff -u "$tmp/noopt.out" "$tmp/load.out"
    ;;
*)
    echo "unknown AOT test mode: $mode" >&2
    exit 2
    ;;
esac
