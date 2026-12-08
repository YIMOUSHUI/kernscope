#!/usr/bin/env bash
set -euo pipefail

project_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
build_dir=$(cd -- "${1:-$project_dir/build}" && pwd)
runner="$build_dir/kernscope_m2"
bench="$build_dir/kernscope_m2_bench"
for binary in "$runner" "$bench"; do
    if [[ ! -x "$binary" ]]; then
        printf 'Build first. Missing executable: %s\n' "$binary" >&2
        exit 1
    fi
done

if [[ $EUID -eq 0 && -n ${SUDO_USER:-} && ${SUDO_USER:-} != root ]]; then
    runuser -u "$SUDO_USER" -- ctest --test-dir "$build_dir" --output-on-failure
    results=$(runuser -u "$SUDO_USER" -- mktemp -d "$build_dir/m2-verify.XXXXXX")
else
    ctest --test-dir "$build_dir" --output-on-failure
    if [[ $EUID -ne 0 ]]; then
        printf 'Run with sudo to load BPF and verify probe cleanup.\n' >&2
        exit 1
    fi
    results=$(mktemp -d "$build_dir/m2-verify.XXXXXX")
fi
printf 'M2 results: %s\n' "$results"

probe_ids() {
    bpftool -j prog list | python3 -c '
import json, sys
for program in sorted(json.load(sys.stdin), key=lambda p: p["id"]):
    if program.get("name", "").startswith("ks_m2_"):
        print(program["id"])
'
}

before=$(probe_ids)
if [[ -n "$before" ]]; then
    printf 'KernScope M2 probes already exist (IDs %s). Stop them before the test.\n' "$before" >&2
    exit 1
fi

# Files are readable by the owner of the parent result directory.
umask 022
capture_pid=
bench_pid=
cleanup() {
    local status=$? after
    trap - EXIT
    if [[ -n "$capture_pid" ]]; then
        kill -INT "$capture_pid" 2>/dev/null || true
        wait "$capture_pid" 2>/dev/null || true
    fi
    if [[ -n "$bench_pid" ]]; then
        kill -TERM "$bench_pid" 2>/dev/null || true
        wait "$bench_pid" 2>/dev/null || true
    fi
    if ! after=$(probe_ids); then
        printf 'Could not query BPF programs after the test.\n' >&2
        exit 1
    fi
    printf '%s\n' "$after" > "$results/probe-ids-after.txt"
    if [[ -n "$after" ]]; then
        printf 'Residual KernScope M2 probe IDs:\n%s\n' "$after" >&2
        exit 1
    fi
    printf 'No residual KernScope M2 probes.\n'
    exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

wait_ready() {
    local pid=$1 log=$2 marker=$3
    for ((i = 0; i < 200; ++i)); do
        if grep -Fq "$marker" "$log"; then
            return 0
        fi
        if ! kill -0 "$pid" 2>/dev/null; then
            break
        fi
        sleep 0.05
    done
    printf 'Missing readiness marker %s in %s\n' "$marker" "$log" >&2
    cat "$log" >&2
    return 1
}

run_case() {
    local label=$1 workload=$2 bench_duration=$3 trace_duration=$4 mode=$5
    shift 5
    "$bench" --workload "$workload" --threads 4 --hold-count 256 \
        --duration "$bench_duration" --wait-signal \
        > "$results/$label.bench.json" 2> "$results/$label.bench.log" &
    bench_pid=$!
    wait_ready "$bench_pid" "$results/$label.bench.log" 'm2_mem_bench: ready'

    "$runner" --mode "$mode" --pid "$bench_pid" --duration "$trace_duration" --json "$@" \
        > "$results/$label.trace.json" 2> "$results/$label.trace.log" &
    capture_pid=$!
    wait_ready "$capture_pid" "$results/$label.trace.log" 'kernscope_m2: ready'
    kill -USR1 "$bench_pid"
    if ! wait "$capture_pid"; then
        capture_pid=
        cat "$results/$label.trace.log" >&2
        return 1
    fi
    capture_pid=
    if ! wait "$bench_pid"; then
        bench_pid=
        cat "$results/$label.bench.log" >&2
        return 1
    fi
    bench_pid=

    printf '\n=== %s ===\n' "$label"
    cat "$results/$label.trace.json" "$results/$label.bench.json"
}

run_case short_stream short_burst 6 5 stream --no-stack
run_case short_kernel short_burst 6 5 kernel_agg --no-stack
run_case held held_leak 4 3 kernel_agg --leak-age-ms 1500
run_case cross_cpu cross_cpu 2 4 kernel_agg --leak-age-ms 1500 --no-stack --top-n 1000
run_case page_burst page_burst 5 4 kernel_agg --no-stack

python3 - "$results" <<'PY'
import json, pathlib, sys

root = pathlib.Path(sys.argv[1])

def read(name, kind="trace"):
    return json.loads((root / f"{name}.{kind}.json").read_text())

def require(condition, message):
    if not condition:
        sys.exit(f"FAIL: {message}")

stream, agg = read("short_stream"), read("short_kernel")
for label, row in (("stream", stream), ("kernel_agg", agg)):
    require(row["triggers_per_sec"] >= 350000, f"{label} below 350000 allocator triggers/s")
    require(row["alloc_map_full_drops"] == row["invalid_samples"] == 0, f"{label} map/sample errors")
    require(row["received_events"] == row["ringbuf_emitted"], f"{label} ring drain accounting")
require(stream["ringbuf_emitted"] > 0, "stream mode sent no events")
require(agg["ringbuf_emitted"] == agg["ringbuf_dropped"] == 0, "short kernel_agg emitted ring traffic")

held = read("held")
planned = read("held", "bench")["operations"]
top = held["top_leaks"][0] if held["top_leaks"] else {}
require(planned == 256 and top.get("count") == planned, "held payload count differs from top leak group")
require(top.get("symbol", "").startswith("__alloc_skb+") and
        any("unix_dgram_sendmsg+" in frame for frame in top.get("stack", [])) and
        held["symbol_resolve_rate"] > 0, "held datagram stack symbolization")
require(held["pairing_complete"], "held capture lost allocation records")

cross = read("cross_cpu")
require(cross["kfree_cross_cpu"] > 0, "no actual cross-CPU frees matched")
require(read("cross_cpu", "bench")["operations"] > 0 and cross["pairing_complete"], "cross-CPU workload or map loss")
cross_groups = cross["top_leaks"]
require(sum(group["count"] for group in cross_groups) == cross["suspected_leak_count"],
        "cross-CPU candidate list truncated")
require(all(not group["symbol"].startswith("0x") for group in cross_groups),
        "cannot classify cross-CPU candidates without symbols")
require(not any(group["symbol"].startswith("__alloc_skb+") for group in cross_groups),
        "cross-CPU datagram payload remains in the aged live map")

pages = read("page_burst")
require(pages["page_alloc_count"] > 0, "page allocation not observed")
require(sum(pages["page_order_hist"]) == pages["page_alloc_count"], "page order histogram accounting")

print("\nA/B                  triggers/s   ring emitted   drop %    collector user+sys (s)   workload user+sys (s)")
for name, row in (("short_stream", stream), ("short_kernel", agg)):
    bench = read(name, "bench")
    print(f'{name:18} {row["triggers_per_sec"]:10.0f} {row["ringbuf_emitted"]:14} '
          f'{100 * row["ringbuf_drop_ratio"]:8.3f} '
          f'{row["user_cpu_seconds"] + row["system_cpu_seconds"]:23.4f} '
          f'{bench["user_cpu_seconds"] + bench["system_cpu_seconds"]:23.4f}')
print("PASS: dual-mode accounting, 256/256 held payloads, cross-CPU datagram release and page orders")
PY
