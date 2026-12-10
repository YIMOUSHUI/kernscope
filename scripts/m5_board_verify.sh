#!/usr/bin/env bash
set -euo pipefail

if (( EUID != 0 )); then
    printf 'Run as root on the RK3576 board.\n' >&2
    exit 1
fi
jit_path=/proc/sys/net/core/bpf_jit_enable
if ! IFS= read -r original_jit < "$jit_path"; then
    printf 'Cannot read %s\n' "$jit_path" >&2
    exit 1
fi

restore_jit() {
    local status=$? current
    trap - EXIT
    if ! IFS= read -r current < "$jit_path" ||
       { [[ "$current" != "$original_jit" ]] && ! printf '%s\n' "$original_jit" > "$jit_path"; }; then
        printf 'Failed to restore bpf_jit_enable=%s\n' "$original_jit" >&2
        exit 1
    fi
    if ! IFS= read -r current < "$jit_path" || [[ "$current" != "$original_jit" ]]; then
        printf 'bpf_jit_enable readback did not match %s\n' "$original_jit" >&2
        exit 1
    fi
    printf 'Restored bpf_jit_enable=%s\n' "$current"
    exit "$status"
}
trap restore_jit EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

python3 - "$0" "$jit_path" "$original_jit" <<'PY'
from contextlib import contextmanager
from decimal import Decimal
import json
import os
from pathlib import Path
import platform
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET


class Failed(RuntimeError):
    pass


def require(condition, message):
    if not condition:
        raise Failed(message)


deploy = Path(sys.argv[1]).resolve().parent
jit = Path(sys.argv[2])
original_jit = sys.argv[3]
names = [*(f"kernscope_m{i}" for i in range(1, 5)),
         *(f"kernscope_m{i}_bench" for i in range(2, 5))]
require(platform.machine() == "aarch64", "this package runs on aarch64")
for name in names:
    require(os.access(deploy / name, os.X_OK), f"missing executable: {deploy / name}")
require(Path("/sys/kernel/btf/vmlinux").is_file(), "running kernel BTF is missing")
root = Path(tempfile.mkdtemp(prefix="m5-verify.", dir=deploy))
print(f"Results: {root}", flush=True)

bpftool = shutil.which("bpftool")
prefixes = tuple(f"ks_m{i}_" for i in range(1, 5))


def probe_ids():
    if not bpftool:
        return None
    try:
        raw = subprocess.check_output([bpftool, "-j", "prog", "list"], text=True, timeout=10)
        return sorted(row["id"] for row in json.loads(raw) if row.get("name", "").startswith(prefixes))
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print(f"Optional bpftool enumeration unavailable: {error}", file=sys.stderr)
        return None


def interrupted(signum, _frame):
    raise KeyboardInterrupt(f"signal {signum}")


signal.signal(signal.SIGINT, interrupted)
signal.signal(signal.SIGTERM, interrupted)


@contextmanager
def child(label, argv, suffix):
    extension = "stdout" if suffix == "wake" else "json"
    out = root / f"{label}.{suffix}.{extension}"
    err = root / f"{label}.{suffix}.log"
    with out.open("w") as output, err.open("w") as errors:
        process = subprocess.Popen(argv, stdout=output, stderr=errors, start_new_session=True)
    try:
        yield process, out, err
    finally:
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=4)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


def marker(job, text, seconds=12):
    process, _, log = job
    until = time.monotonic() + seconds
    while time.monotonic() < until:
        if text in log.read_text(errors="replace").splitlines() and process.poll() is None:
            return
        if process.poll() is not None:
            break
        time.sleep(.015)
    raise Failed(f"{text!r} missing; see {log}")


def finish(job, sig=None, timeout=20):
    process, out, log = job
    if sig is not None:
        require(process.poll() is None, f"process stopped early; see {log}")
        process.send_signal(sig)
    try:
        status = process.wait(timeout=timeout)
    except subprocess.TimeoutExpired as error:
        raise Failed(f"process timed out; see {log}") from error
    require(status == 0, f"process exited {status}; see {log}")
    return json.loads(out.read_text(), parse_float=Decimal)


def set_jit(value):
    if jit.read_text().strip() != value:
        jit.write_text(value + "\n")
    require(jit.read_text().strip() == value, f"bpf_jit_enable rejected {value}")
    return value


def cpu_choice():
    allowed = sorted(os.sched_getaffinity(0))
    override = os.environ.get("M5_CPU")
    if override is not None:
        selected = int(override)
        require(selected in allowed, f"M5_CPU={selected} is outside the allowed affinity")
        return selected
    for field in ("cpu_capacity", "cpufreq/cpuinfo_max_freq"):
        scores = {}
        for cpu in allowed:
            path = Path(f"/sys/devices/system/cpu/cpu{cpu}") / field
            try:
                scores[cpu] = int(path.read_text())
            except (OSError, ValueError):
                continue
        if len(scores) > 1 and max(scores.values()) != min(scores.values()):
            return max(scores, key=scores.get)
    return next(cpu for cpu in (4, 1, *allowed) if cpu in allowed)


def cpu_ms(row):
    return 1000 * (row["user_cpu_seconds"] + row["system_cpu_seconds"])


def benchmark(m, label, workload, duration, bench_args, trace_args, trace_duration=None, parked=False):
    print(f"  {label}", flush=True)
    bench = [deploy / f"kernscope_m{m}_bench", "--workload", workload,
             "--duration", str(duration), "--wait-signal", *bench_args]
    with child(label, bench, "bench") as b:
        marker(b, f"m{m}_" + {2: "mem_bench", 3: "sched_bench", 4: "offcpu_bench"}[m] + ": ready")
        args = [deploy / f"kernscope_m{m}", "--pid", str(b[0].pid), *trace_args]
        if m == 3 and workload != "migrating":
            args += ["--tid", str(b[0].pid)]
        if trace_duration is not None:
            args += ["--duration", str(trace_duration)]
        with child(label, args, "trace") as trace:
            marker(trace, f"kernscope_m{m}: ready")
            b[0].send_signal(signal.SIGUSR1)
            if parked:
                marker(b, "m4_offcpu_bench: done", duration + 15)
                data = finish(trace, signal.SIGINT)
                bench_data = finish(b, signal.SIGUSR2)
            elif trace_duration is None:
                bench_data = finish(b)
                data = finish(trace, signal.SIGINT)
            else:
                data = finish(trace)
                bench_data = finish(b)
    return data, bench_data


def phase_m1():
    wake_load = r"""
import os, threading, time
def wake():
    while True:
        time.sleep(0.001)
for i in range(min(8, len(os.sched_getaffinity(0)))):
    threading.Thread(target=wake, daemon=True).start()
print("ready", flush=True)
threading.Event().wait()
"""
    rows = {}
    errors = []
    try:
        for mode, value in (("m1_jit", "1"), ("m1_interpreter", "0")):
            try:
                print(f"  {mode}: bpf_jit_enable={set_jit(value)}", flush=True)
                with child(mode, [sys.executable, "-c", wake_load], "wake") as work:
                    until = time.monotonic() + 5
                    while not work[1].read_text().startswith("ready"):
                        require(work[0].poll() is None and time.monotonic() < until,
                                "M1 wake workload did not start")
                        time.sleep(.015)
                    with child(mode, [deploy / "kernscope_m1", "--channel", "ringbuf",
                                      "--ringbuf-kb", "4096", "--duration", "3"], "trace") as trace:
                        data = finish(trace)
                require(data["total_events"] == data["emitted_events"] == data["received_events"] > 0
                        and data["dropped_events"] == data["invalid_samples"] == 0, f"{mode}: ring accounting")
                rows[mode] = data
                rate = data["received_events"] / data["duration_seconds"]
                print(f"  {mode}: {rate:.0f} events/s, collector CPU {cpu_ms(data):.3f} ms")
            except (Failed, OSError, ValueError) as error:
                errors.append(f"{mode}: {error}")
    finally:
        set_jit(original_jit)
    require(not errors, "; ".join(errors))
    return list(rows)


def phase_m2():
    for mode, label in (("stream", "short_stream"), ("kernel_agg", "short_kernel")):
        data, load = benchmark(2, label, "short_burst", 4, ["--threads", "4"],
                               ["--mode", mode, "--no-stack", "--json"], trace_duration=3)
        require(load["operations"] > 0 and data["kmalloc_count"] > 0 and data["kfree_count"] > 0
                and data["ringbuf_emitted"] == data["received_events"]
                and data["invalid_samples"] == data["alloc_map_full_drops"] == 0, f"{label}: missing events or map error")
        if mode == "stream":
            require(data["ringbuf_emitted"] > 0, "M2 stream emitted no records")
        else:
            require(data["ringbuf_emitted"] == data["ringbuf_dropped"] == 0 and data["pairing_complete"],
                    "M2 kernel aggregation did not stay in-kernel")
        print(f"  {label}: {data['triggers_per_sec']:.0f} triggers/s, ring {data['ringbuf_emitted']}, "
              f"dropped {data['ringbuf_dropped']}, collector CPU {cpu_ms(data):.3f} ms, "
              f"workload CPU {cpu_ms(load):.3f} ms")

    held, load = benchmark(2, "held_leak", "held_leak", 4, ["--hold-count", "256"],
                           ["--mode", "kernel_agg", "--leak-age-ms", "1500", "--json"], trace_duration=3)
    top = held["top_leaks"][0] if held["top_leaks"] else {}
    require(load["operations"] == 256 and top.get("count") == 256 and
            "__alloc_skb" in top.get("symbol", "") and
            any("unix_dgram_sendmsg" in item for item in top.get("stack", [])) and
            held["symbol_resolve_rate"] > 0 and held["pairing_complete"], "M2 held datagram stack/recall")
    print(f"  held_leak: 256/256, symbol resolution {held['symbol_resolve_rate']:.1%}")

    cross, load = benchmark(2, "cross_cpu", "cross_cpu", 2, [],
                            ["--mode", "kernel_agg", "--leak-age-ms", "1500", "--no-stack", "--top-n", "1000", "--json"],
                            trace_duration=4)
    candidates = cross["top_leaks"]
    require(load["operations"] > 0 and cross["kfree_cross_cpu"] > 0 and cross["pairing_complete"]
            and sum(group["count"] for group in candidates) == cross["suspected_leak_count"]
            and all(not group["symbol"].startswith("0x") and "__alloc_skb" not in group["symbol"]
                    for group in candidates), "M2 cross-CPU free or outstanding datagram")
    print(f"  cross_cpu: {cross['kfree_cross_cpu']} cross-CPU frees, "
          f"{cross['suspected_leak_count']} aged metadata candidates")


def phase_m3():
    cpu = cpu_choice()
    print(f"  pinned scenarios on CPU {cpu}")
    for label, workload, seconds, threshold in (
        ("observed_clean", "periodic_clean", 4, 500),
        ("contention", "cpu_contention", 4, 300),
        ("softirq_storm", "softirq_storm", 4, 100),
        ("migrating", "migrating", 3, 100),
    ):
        row, bench = benchmark(3, label, workload, seconds, ["--cpu", str(cpu)],
                               ["--thresh-us", str(threshold), "--max-spikes", "2000"])
        require(bench["sample_count"] > 0 and row["wakeup_count"] > 0 and row["accounting_complete"]
                and row["ringbuf_dropped"] == row["invalid_samples"] == 0, f"M3 {label}: incomplete accounting")
        spikes = row["top_spikes"]
        for point in spikes:
            parts = [point[name] for name in ("hardirq_ns", "softirq_ns", "preemptor_ns")]
            require(all(part >= 0 for part in parts) and sum(parts) == point["wait_ns"],
                    f"M3 {label}: invalid wait decomposition")
            if point["runq_migrated"]:
                require(parts[:2] == [0, 0], "M3 subtracted meters from two CPUs")
        if label == "contention":
            require(any(point["prev_comm"] == "m3_cpu_hog" for point in spikes), "M3 CPU hog attribution missing")
        elif label == "softirq_storm":
            require(bench["udp_datagrams"] > 0 and row["hardirq_total_count"] > 0 and row["softirq_total_count"] > 0
                    and any(point["softirq_ns"] > 0 and point["top_softirq_name"] == "NET_RX"
                            for point in spikes), "M3 NET_RX attribution or hardware IRQ count missing")
        elif label == "migrating":
            require(row["migrated_count"] > 0, "M3 no natural migration observed")
            # On the RK3576, CPUs 0–3 and 4–7 are its two clusters. Only
            # runqueue migrations retain both CPU IDs after wakeup rebasing.
            cross_cluster = sum(0 <= point["wake_cpu"] < 8 and 0 <= point["run_cpu"] < 8
                                and (point["wake_cpu"] < 4) != (point["run_cpu"] < 4)
                                for point in spikes)
            print(f"  migrating: {cross_cluster} retained cross-cluster runqueue spikes")
        print(f"  {label}: {row['received_spikes']} spikes, {row['hardirq_total_count']} hard IRQs, "
              f"{row['migrated_count']} migrations, app P99 {bench['p99_ns'] / 1000:.2f} us")


def phase_m4():
    namespace = "{http://www.w3.org/2000/svg}"
    for label, seconds in (("mutex_lock", 3), ("io_sync", 3), ("mixed_offcpu", 4)):
        folded, svg, json_file = (root / f"{label}.{suffix}" for suffix in ("folded", "svg", "json"))
        row, _ = benchmark(4, label, label, seconds, ["--work-dir", os.environ.get("M5_IO_DIR", str(root))],
                           ["--top", "200", "--folded-out", str(folded), "--svg-out", str(svg),
                            "--json-out", str(json_file)], parked=True)
        require(row["accounting_complete"] and row["agg_map_drops"] == 0 and row["total_events"] > 0
                and row["user_symbol_resolve_rate"] > 0 and row["kernel_symbol_resolve_rate"] > 0,
                f"M4 {label}: aggregation or dual-stack symbolization")
        require(row["ringbuf_emitted"] == row["received_alerts"] == row["ringbuf_dropped"] == 0,
                f"M4 {label}: unexpected ring traffic")
        require(json_file.read_bytes() == (root / f"{label}.trace.json").read_bytes(),
                f"M4 {label}: stdout vs file mismatch")
        weights = sum(Decimal(line.rsplit(" ", 1)[1]) for line in folded.read_text().splitlines())
        graph = ET.parse(svg).getroot()
        labels = " ".join(item.get("data-label", "") for item in graph.iter())
        require(graph.tag == namespace + "svg" and graph.findall(".//" + namespace + "rect")
                and graph.find(namespace + "script") is not None
                and int(graph.get("data-total", -1)) == row["total_block_ns"]
                and weights == row["total_folded_us"] == Decimal(row["total_block_ns"]) / 1000,
                f"M4 {label}: SVG/folded totals")
        mutex = any(item["state"] == "S" and any("lock_shared_queue" in frame for frame in item["user_stack"])
                    and any("futex" in frame for frame in item["kernel_stack"]) for item in row["top_stacks"])
        io = any(item["state"] == "D" and any("flush_telemetry_log" in frame for frame in item["user_stack"])
                 for item in row["top_stacks"])
        if label != "io_sync":
            require(row["s_state_events"] > 0 and mutex, f"M4 {label}: futex stack missing")
        if label != "mutex_lock":
            require(row["d_state_events"] > 0 and row["d_state_ns"] > 0 and io,
                    f"M4 {label}: fsync D stack missing; verify test directory is on eMMC")
        if label == "mixed_offcpu":
            require(all(name in labels for name in ("lock_shared_queue", "flush_telemetry_log", "wait_frame_interval")),
                    "M4 mixed SVG misses a workload frame")
            print(f"  mixed SVG: {svg}")
        print(f"  {label}: {row['total_events']} blocks, S/D {row['s_state_events']}/{row['d_state_events']}, "
              f"both stack types resolved, collector CPU {cpu_ms(row):.3f} ms")


def finish_files():
    uid = os.environ.get("SUDO_UID")
    gid = os.environ.get("SUDO_GID")
    if uid is not None and gid is not None:
        for path in root.iterdir():
            os.chown(path, int(uid), int(gid), follow_symlinks=False)
        os.chown(root, int(uid), int(gid))


summary = {"kernel": platform.release(), "architecture": platform.machine(),
           "initial_jit": original_jit, "phases": {}}
try:
    initial = probe_ids()
    require(not initial, f"KernScope already has active probes: {initial}")
    for name, phase in (("M1", phase_m1), ("M2", phase_m2), ("M3", phase_m3), ("M4", phase_m4)):
        print(name, flush=True)
        try:
            phase()
            summary["phases"][name] = {"passed": True}
        except (Failed, OSError, ValueError, KeyError, ET.ParseError) as error:
            summary["phases"][name] = {"passed": False, "error": str(error)}
            print(f"  FAIL: {error}", file=sys.stderr, flush=True)
    final = probe_ids()
    summary["residual_probe_ids"] = final
    require(not final, f"Residual KernScope probes: {final}")
    if final is None:
        print("All started collectors exited; kernel-wide probe enumeration unavailable via bpftool.")
    else:
        print("No residual KernScope probes.")
    require(all(result["passed"] for result in summary["phases"].values()),
            "board verification failed; see summary.json")
    print(f"PASS: M1–M4 board verification; raw results: {root}")
except (Failed, OSError, subprocess.SubprocessError, KeyboardInterrupt) as error:
    summary["error"] = str(error)
    print(f"FAIL: {error}; raw results: {root}", file=sys.stderr)
    sys.exit(1)
finally:
    (root / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    finish_files()
PY
