#!/usr/bin/env bash
set -euo pipefail

project_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
build_dir=$(cd -- "${1:-$project_dir/build}" && pwd)
runner="$build_dir/kernscope_m4"
bench="$build_dir/kernscope_m4_bench"
btf_args=()
if [[ -n ${M4_BTF:-} ]]; then
    btf_args=(--btf "$M4_BTF")
fi
for binary in "$runner" "$bench"; do
    if [[ ! -x "$binary" ]]; then
        printf 'Build first. Missing executable: %s\n' "$binary" >&2
        exit 1
    fi
done

if [[ $EUID -eq 0 && -n ${SUDO_USER:-} && ${SUDO_USER:-} != root ]]; then
    runuser -u "$SUDO_USER" -- ctest --test-dir "$build_dir" --output-on-failure
    results=$(runuser -u "$SUDO_USER" -- mktemp -d "$build_dir/m4-verify.XXXXXX")
else
    ctest --test-dir "$build_dir" --output-on-failure
    if [[ $EUID -ne 0 ]]; then
        printf 'Run as root to attach the M4 tracepoints.\n' >&2
        exit 1
    fi
    results=$(mktemp -d "$build_dir/m4-verify.XXXXXX")
fi
printf 'M4 results: %s\n' "$results"

probe_ids() {
    bpftool -j prog list | python3 -c '
import json, sys
for program in sorted(json.load(sys.stdin), key=lambda item: item["id"]):
    if program.get("name", "").startswith("ks_m4_"):
        print(program["id"])
'
}

before=$(probe_ids)
if [[ -n "$before" ]]; then
    printf 'KernScope M4 already active (IDs %s). End it before taking a clean baseline.\n' "$before" >&2
    exit 1
fi

# The owner of the result directory can read the raw data after the sudo run.
umask 022
capture_pid=
bench_pid=
cleanup() {
    local status=$? after
    trap - EXIT
    if [[ -n "$capture_pid" ]]; then
        kill -TERM "$capture_pid" 2>/dev/null || true
        wait "$capture_pid" 2>/dev/null || true
    fi
    if [[ -n "$bench_pid" ]]; then
        kill -TERM "$bench_pid" 2>/dev/null || true
        wait "$bench_pid" 2>/dev/null || true
    fi
    if ! after=$(probe_ids); then
        printf 'Could not check M4 probe cleanup.\n' >&2
        exit 1
    fi
    printf '%s\n' "$after" > "$results/probe-ids-after.txt"
    if [[ -n "$after" ]]; then
        printf 'Residual M4 probes:\n%s\n' "$after" >&2
        exit 1
    fi
    printf 'No residual M4 probes. Raw results: %s\n' "$results"
    exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

wait_ready() {
    local pid=$1 log=$2 line=$3 attempts=${4:-200} i
    for ((i = 0; i < attempts; ++i)); do
        if grep -Fxq "$line" "$log"; then
            return 0
        fi
        if ! kill -0 "$pid" 2>/dev/null; then
            break
        fi
        sleep 0.025
    done
    printf 'Readiness marker missing in %s\n' "$log" >&2
    cat "$log" >&2
    return 1
}

run_case() {
    local label=$1 duration=$2
    printf 'Running %s for %s s\n' "$label" "$duration"
    "$bench" --workload "$label" --duration "$duration" --wait-signal \
        --work-dir "${M4_IO_DIR:-$results}" \
        > "$results/$label.bench.json" 2> "$results/$label.bench.log" &
    bench_pid=$!
    wait_ready "$bench_pid" "$results/$label.bench.log" 'm4_offcpu_bench: ready'

    "$runner" --pid "$bench_pid" --top 200 "${btf_args[@]}" \
        --folded-out "$results/$label.folded" --svg-out "$results/$label.svg" \
        --json-out "$results/$label.json" \
        > "$results/$label.trace.stdout" 2> "$results/$label.trace.log" &
    capture_pid=$!
    wait_ready "$capture_pid" "$results/$label.trace.log" 'kernscope_m4: ready'
    kill -USR1 "$bench_pid"
    wait_ready "$bench_pid" "$results/$label.bench.log" 'm4_offcpu_bench: done' "$(((duration + 10) * 40))"
    kill -INT "$capture_pid"
    if ! wait "$capture_pid"; then
        capture_pid=
        cat "$results/$label.trace.log" >&2
        return 1
    fi
    capture_pid=
    # Release the target only after the collector has refreshed its proc maps
    # and resolved both stacks.
    kill -USR2 "$bench_pid"
    if ! wait "$bench_pid"; then
        bench_pid=
        cat "$results/$label.bench.log" >&2
        return 1
    fi
    bench_pid=
}

run_case mutex_lock 3
run_case io_sync 3
run_case mixed_offcpu 4

python3 - "$results" <<'PY'
from decimal import Decimal
import json
import pathlib
import sys
import xml.etree.ElementTree as ET

root = pathlib.Path(sys.argv[1])
namespace = "{http://www.w3.org/2000/svg}"

def require(ok, message):
    if not ok:
        sys.exit(f"FAIL: {message}")

def has(stack, part):
    return any(part in frame.casefold() for frame in stack)

def named(row, state, user, kernel=None):
    return any(item["state"] == state and has(item["user_stack"], user) and
               (not kernel or has(item["kernel_stack"], kernel)) for item in row["top_stacks"])

results = {}
graphs = {}
for label in ("mutex_lock", "io_sync", "mixed_offcpu"):
    report = root / f"{label}.json"
    require(report.read_bytes() == (root / f"{label}.trace.stdout").read_bytes(),
            f"{label}: file and stdout JSON differ")
    row = json.loads(report.read_text(), parse_float=Decimal)
    results[label] = row
    require(row["total_events"] > 0 and row["agg_map_drops"] == 0 and row["accounting_complete"],
            f"{label}: missing events or aggregation mismatch")
    folded = root / f"{label}.folded"
    svg = root / f"{label}.svg"
    require(row["folded_path"] == str(folded) and row["svg_path"] == str(svg),
            f"{label}: report paths differ")
    lines = folded.read_text().splitlines()
    require(lines and sum(Decimal(line.rsplit(" ", 1)[1]) for line in lines) ==
            row["total_folded_us"] == Decimal(row["total_block_ns"]) / 1000,
            f"{label}: folded duration differs from the aggregate")
    graph = ET.parse(svg).getroot()
    require(graph.tag == namespace + "svg" and graph.findall(".//" + namespace + "rect") and
            graph.find(namespace + "script") is not None and int(graph.get("data-total", -1)) == row["total_block_ns"],
            f"{label}: invalid/empty SVG or SVG sample total differs")
    graphs[label] = [node.get("data-label", "") for node in graph.iter()]

mutex = results["mutex_lock"]
require(mutex["s_state_events"] > 0 and named(mutex, "S", "lock_shared_queue", "futex"),
        "mutex_lock: no matched lock_shared_queue -> futex S-state stack")

io = results["io_sync"]
require(io["d_state_events"] > 0 and io["d_state_ns"] > 0 and named(io, "D", "flush_telemetry_log"),
        "io_sync: no flush_telemetry_log D-state stack; check the workload filesystem")

mixed = results["mixed_offcpu"]
require(mixed["s_state_events"] > 0 and mixed["d_state_events"] > 0,
        "mixed_offcpu: expected both S and D states")
require(mixed["ringbuf_emitted"] == mixed["ringbuf_dropped"] == mixed["received_alerts"] == 0,
        "mixed_offcpu: default aggregation emitted RingBuffer traffic")
cpu = mixed["user_cpu_seconds"] + mixed["system_cpu_seconds"]
require(mixed["duration_seconds"] > 0 and cpu / mixed["duration_seconds"] < Decimal("0.05"),
        "mixed_offcpu: collector CPU exceeded 5% of one CPU")
graph = graphs["mixed_offcpu"]
require(all(has(graph, name) for name in ("lock_shared_queue", "flush_telemetry_log", "wait_frame_interval", "futex")),
        "mixed_offcpu: business or kernel stack name missing in SVG")

print("\nWorkload           S events   D events    Blocked (ms)   CPU (ms)  Ring events")
for label, row in results.items():
    cpu_ms = 1000 * (row["user_cpu_seconds"] + row["system_cpu_seconds"])
    print(f'{label:17} {row["s_state_events"]:9} {row["d_state_events"]:10} '
          f'{Decimal(row["total_block_ns"]) / 1000000:15.3f} {cpu_ms:10.3f} {row["ringbuf_emitted"]:12}')
    print("  SVG", root / f"{label}.svg")
mixed_lines = (root / "mixed_offcpu.folded").read_text().splitlines()
lock_us = sum(Decimal(line.rsplit(" ", 1)[1]) for line in mixed_lines
              if "lock_shared_queue" in line and "futex" in line.casefold())
print(f'Mixed mutex share of blocked time: {100 * lock_us / mixed["total_folded_us"]:.2f}%')
print("PASS: M4 futex, fsync, mixed aggregation and SVG export")
PY
