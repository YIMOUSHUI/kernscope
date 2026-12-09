#!/usr/bin/env bash
set -euo pipefail

project_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
build_dir=$(cd -- "${1:-$project_dir/build}" && pwd)
runner="$build_dir/kernscope_m3"
bench="$build_dir/kernscope_m3_bench"
bench_cpu=${M3_BENCH_CPU:-1}
btf_args=()
if [[ -n ${M3_BTF:-} ]]; then
    btf_args=(--btf "$M3_BTF")
fi
for binary in "$runner" "$bench"; do
    if [[ ! -x "$binary" ]]; then
        printf 'Build first. Missing executable: %s\n' "$binary" >&2
        exit 1
    fi
done

if [[ $EUID -eq 0 && -n ${SUDO_USER:-} && ${SUDO_USER:-} != root ]]; then
    runuser -u "$SUDO_USER" -- ctest --test-dir "$build_dir" --output-on-failure
    results=$(runuser -u "$SUDO_USER" -- mktemp -d "$build_dir/m3-verify.XXXXXX")
else
    ctest --test-dir "$build_dir" --output-on-failure
    if [[ $EUID -ne 0 ]]; then
        printf 'Run as root to attach the M3 tracepoints.\n' >&2
        exit 1
    fi
    results=$(mktemp -d "$build_dir/m3-verify.XXXXXX")
fi
printf 'M3 results: %s\n' "$results"

probe_ids() {
    bpftool -j prog list | python3 -c '
import json, sys
for program in sorted(json.load(sys.stdin), key=lambda item: item["id"]):
    if program.get("name", "").startswith("ks_m3_"):
        print(program["id"])
'
}

before=$(probe_ids)
if [[ -n "$before" ]]; then
    printf 'KernScope M3 already active (IDs %s). End it before taking a clean baseline.\n' "$before" >&2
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
        printf 'Could not check M3 probe cleanup.\n' >&2
        exit 1
    fi
    printf '%s\n' "$after" > "$results/probe-ids-after.txt"
    if [[ -n "$after" ]]; then
        printf 'Residual M3 probes:\n%s\n' "$after" >&2
        exit 1
    fi
    printf 'No residual M3 probes. Raw results: %s\n' "$results"
    exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

wait_ready() {
    local pid=$1 log=$2 line=$3 i
    for ((i = 0; i < 200; ++i)); do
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

run_observed() {
    local label=$1 workload=$2 duration=$3 threshold=$4
    local filter=()
    printf 'Running %s for %s s\n' "$label" "$duration"
    "$bench" --workload "$workload" --duration "$duration" --cpu "$bench_cpu" --wait-signal \
        > "$results/$label.bench.json" 2> "$results/$label.bench.log" &
    bench_pid=$!
    wait_ready "$bench_pid" "$results/$label.bench.log" 'm3_sched_bench: ready'

    if [[ "$workload" != migrating ]]; then
        # The benchmark's main thread performs the measured periodic wakeups.
        filter=(--tid "$bench_pid")
    fi
    "$runner" --pid "$bench_pid" "${filter[@]}" --thresh-us "$threshold" \
        --max-spikes 200 "${btf_args[@]}" \
        > "$results/$label.trace.json" 2> "$results/$label.trace.log" &
    capture_pid=$!
    wait_ready "$capture_pid" "$results/$label.trace.log" 'kernscope_m3: ready'
    kill -USR1 "$bench_pid"
    if ! wait "$bench_pid"; then
        bench_pid=
        cat "$results/$label.bench.log" >&2
        return 1
    fi
    bench_pid=
    kill -INT "$capture_pid"
    if ! wait "$capture_pid"; then
        capture_pid=
        cat "$results/$label.trace.log" >&2
        return 1
    fi
    capture_pid=
}

printf 'Running baseline_clean for 4 s\n'
"$bench" --workload periodic_clean --duration 4 --cpu "$bench_cpu" \
    > "$results/baseline_clean.bench.json" 2> "$results/baseline_clean.bench.log"
run_observed observed_clean periodic_clean 4 500
run_observed contention cpu_contention 4 300
run_observed softirq_storm softirq_storm 4 100
run_observed migrating migrating 3 100

python3 - "$results" <<'PY'
import json
import pathlib
import sys

root = pathlib.Path(sys.argv[1])

def load(label, kind):
    return json.loads((root / f"{label}.{kind}.json").read_text())

def require(ok, message):
    if not ok:
        sys.exit(f"FAIL: {message}")

base, observed = (load(label, "bench") for label in ("baseline_clean", "observed_clean"))
require(base["sample_count"] > 0 and observed["sample_count"] > 0, "missing periodic samples")
rows = {label: load(label, "trace") for label in
        ("observed_clean", "contention", "softirq_storm", "migrating")}
for label, row in rows.items():
    require(row["wakeup_count"] > 0 and row["accounting_complete"],
            f"{label}: wakeups absent or histogram/ring accounting incomplete")
    require(row["ringbuf_dropped"] == row["invalid_samples"] == 0, f"{label}: dropped or invalid spikes")
    for spike in row["top_spikes"]:
        fields = [spike[name] for name in ("hardirq_ns", "softirq_ns", "preemptor_ns")]
        require(all(0 <= value <= spike["wait_ns"] for value in fields) and sum(fields) == spike["wait_ns"],
                f"{label}: invalid IRQ decomposition")
        if spike["runq_migrated"]:
            require(fields[:2] == [0, 0], f"{label}: cross-CPU IRQ subtraction")

contention = rows["contention"]
require(contention["over_thresh_count"] > 0 and
        any(group["prev_comm"] == "m3_cpu_hog" for group in contention["top_preemptors"]) and
        any(spike["prev_comm"] == "m3_cpu_hog" and spike["wait_ns"] >= 500000
            for spike in contention["top_spikes"]), "missing >=500 us m3_cpu_hog attribution")

soft = rows["softirq_storm"]
require(load("softirq_storm", "bench")["udp_datagrams"] > 0, "missing loopback workload")
require(soft["softirq_total_count"] > 0 and
        any(spike["softirq_ns"] > 0 and spike["top_softirq_name"] in {"NET_RX", "TIMER", "HRTIMER"}
            for spike in soft["top_spikes"]), "missing named softirq-attributed spike")
require(rows["migrating"]["migrated_count"] > 0, "natural scheduler migration absent")

trace = rows["observed_clean"]
cpu_seconds = trace["user_cpu_seconds"] + trace["system_cpu_seconds"]
print("\nObserver effect            app P99 (us)    collector CPU (ms)   wakeups")
print(f'baseline_clean          {base["p99_ns"]/1000:14.3f} {"-":>21} {"-":>9}')
print(f'observed_clean          {observed["p99_ns"]/1000:14.3f} {cpu_seconds*1000:21.3f} {trace["wakeup_count"]:9}')
print(f'P99 observed minus baseline: {(observed["p99_ns"]-base["p99_ns"])/1000:+.3f} us')
for label, row in rows.items():
    print(f'{label}: spikes={row["received_spikes"]} softirq_attributed={row["softirq_attributed_spikes"]} '
          f'migrations={row["migrated_count"]} hardirq_count={row["hardirq_total_count"]}')
print("PASS: M3 five-group accounting and attribution")
PY
