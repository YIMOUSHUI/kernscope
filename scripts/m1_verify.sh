#!/usr/bin/env bash
set -euo pipefail

project_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
build_dir=${1:-"$project_dir/build"}
binary="$build_dir/kernscope_m1"

if [[ ! -x "$binary" ]]; then
    printf 'Build first. Missing executable: %s\n' "$binary" >&2
    exit 1
fi

if [[ ${EUID} -eq 0 && -n ${SUDO_USER:-} && ${SUDO_USER:-} != root ]]; then
    runuser -u "$SUDO_USER" -- ctest --test-dir "$build_dir" --output-on-failure
else
    ctest --test-dir "$build_dir" --output-on-failure
fi

if [[ ${EUID} -ne 0 ]]; then
    printf 'Run with sudo to load BPF, attach sched_switch and inspect program IDs.\n' >&2
    exit 1
fi

load_pid=
cleanup() {
    if [[ -n "$load_pid" ]]; then
        kill -TERM "$load_pid" 2>/dev/null || true
        wait "$load_pid" 2>/dev/null || true
    fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

probe_ids() {
    bpftool -j prog list | python3 -c '
import json, sys
for program in sorted(json.load(sys.stdin), key=lambda p: p["id"]):
    if program.get("name") == "ks_m1_switch":
        print(program["id"])
'
}

before=$(probe_ids)
if [[ -n "$before" ]]; then
    printf 'A KernScope probe is already loaded (IDs: %s). Stop it before the comparison.\n' "$before" >&2
    exit 1
fi

python3 - <<'PY' &
import os
import threading
import time

def wake_loop():
    while True:
        time.sleep(0.001)

for _ in range(min(8, max(2, len(os.sched_getaffinity(0))))):
    threading.Thread(target=wake_loop, daemon=True).start()
threading.Event().wait()
PY
load_pid=$!
sleep 0.2
kill -0 "$load_pid"

run_case() {
    local label=$1 report
    shift
    printf '\n=== %s ===\n' "$label"
    if ! report=$("$binary" "$@"); then
        printf 'Capture failed: %s\n' "$label" >&2
        return 1
    fi
    printf '%s\n' "$report"
    python3 -c '
import json, sys
d = json.loads(sys.argv[1])
if not (0 < d["received_events"] <= d["emitted_events"] and
        d["total_events"] == d["emitted_events"] + d["dropped_events"] and
        d["invalid_samples"] == 0):
    sys.exit("M1 event accounting validation failed")
' "$report"
}

result=0
run_case 'RingBuffer / 5 s' --channel ringbuf --duration 5 || result=1
run_case 'PerfBuffer / 5 s' --channel perfbuf --duration 5 || result=1
run_case 'RingBuffer / explicit kernel BTF / 2 s' --channel ringbuf --duration 2 \
    --btf /sys/kernel/btf/vmlinux || result=1

after=$(probe_ids)
printf '\n=== bpftool prog list cleanup check ===\n'
if [[ "$after" != "$before" ]]; then
    printf 'Unexpected KernScope probe IDs after exit:\n%s\n' "$after" >&2
    exit 1
fi
printf 'No residual ks_m1_switch programs.\n'
exit "$result"
