# KernScope M1

KernScope M1 measures delivery and ordering of Linux `sched_switch` records
through a BPF RingBuffer or a per-CPU PerfBuffer. It uses a single CO-RE
tracepoint and four maps. Userspace emits one JSON report per run.

## Build and run

Ubuntu 22.04 needs a C++17 compiler, CMake 3.18+, pkg-config, libbpf-dev
0.5+, a Clang build with the BPF target, llvm-strip, and bpftool. A bpftool
with `gen min_core_btf` is required when the system libbpf cannot parse the
kernel's full BTF.

```sh
cd /home/dda/linux/kernscope
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
ctest --test-dir build --output-on-failure
sudo bash scripts/m1_verify.sh
```

The verification script takes an optional build-directory argument. It runs
the ABI and CLI tests, then compares both channels under the same thread wakeup
workload and checks for remaining KernScope probes. A successful run reports
nonzero received events and a consistent total/emitted/dropped count. Some
loss or reordering can occur under load and is reported for comparison.

## Measurement details

- `--pid 0` includes all switches. An explicit ID matches either
  `prev_pid` or `next_pid` in the formatted tracepoint. Those are Linux thread
  IDs. Passing a thread-group ID matches that group's leader, so a process-wide
  filter for all its threads requires a different tracepoint context or a
  separate thread membership mechanism.
- `prev_state` preserves the low 32 bits of the tracepoint field. Both
  channels carry the same 56-byte event layout. A perf raw sample can add
  tail padding, which the consumer skips. The RingBuffer requires exactly
  56 bytes.
- `out_of_order_events` counts events older than the greatest timestamp
  already consumed. `max_reorder_ns` is the largest backward difference.
- `perf_lost_callbacks` sums event counts reported by perf loss callbacks.
  `perf_lost_notifications` counts callback invocations. Perf-reported
  losses can overlap with BPF output errors, so use each counter separately.
- Reported CPU time covers the collection loop, final drain and stats read,
  with separate user and system CPU totals. No events are written to disk
  by the executable.
- libbpf 0.5 uses the three-argument `perf_buffer__new` and
  `bpf_map__resize`. libbpf 0.6 already supports the six-argument
  PerfBuffer API. libbpf 0.7+ uses `bpf_map__set_max_entries`.
  The 0.x build first tries the original target BTF. If the library cannot
  parse a newer BTF kind, `bpftool` extracts the types needed by the
  embedded object into a temporary file for CO-RE.

## RK3576 build inputs

For aarch64, pass a CMake toolchain file targeting aarch64 and configure
pkg-config to find the target libbpf. Pass the board's BTF file via
`-DKERNSCOPE_VMLINUX_BTF=/path/to/rk3576-vmlinux.btf`. The build maps
`CMAKE_SYSTEM_PROCESSOR` to `__TARGET_ARCH_arm64`. Clang, llvm-strip and
bpftool run on the build host. Run the verification script on the target
with its matching userspace libraries.

## M2 memory lifetime comparison

`kernscope_m2` attaches six CO-RE tracepoints for kmalloc, kfree, page
allocation/free, and direct reclaim. Stream mode emits selected allocations
and all frees for userspace pointer matching. Kernel aggregation matches
by pointer in a global hash and emits only enabled large-allocation and
direct-reclaim alerts. This permits cross-thread, cross-process and
cross-CPU frees without attributing unrelated allocations to the filter.

```sh
./build/kernscope_m2 --help
# Run both CTest targets without sudo
ctest --test-dir build --output-on-failure
# Run the four workloads and retain the raw reports in build/m2-verify.*
sudo bash scripts/m2_verify.sh
```

`--pid` selects a TGID and `--tid` selects one TID. When both are supplied,
both must match the allocation. `--no-stack` keeps call-site symbolization
and skips stack capture. Symbols come from `/proc/kallsyms` and depend on
the host's address visibility. A zero alert threshold disables that alert.

`top_leaks` lists live allocations older than the configured threshold
when the observation stops. `top_live` includes live allocations of any
age. Legitimately live kernel objects can appear in either report. Stack
IDs may be reused. Stream losses or alloc-map insertion failures can
invalidate pairing, as indicated by `pairing_complete`. The histogram's
last bin includes orders 10 and above. Free counts observe the
`mm_page_free` tracepoint and can differ from allocation counts because
the kernel also has a distinct batched-free tracepoint.

The 5-second Stream/Kernel runs use the same process filter and disable
stack capture to isolate delivery and matching overhead. The collector
CPU fields cover collection, final drain and map reads. The workload
reports the user and system CPU time of its full run separately. For
`held_leak`, the expected group contains the 256 queued datagram heads;
socket and memcg metadata may show up as other live groups. The cross-CPU
assertion checks the aged datagram allocation groups after the receiver
has drained, with metadata still visible in the raw report.

To select an already installed independent libbpf, pass its installation
prefix containing a usable `libbpf.pc`:

```sh
cmake -S . -B build-m2-libbpf14 -DCMAKE_BUILD_TYPE=Release \
  -DKERNSCOPE_LIBBPF_PREFIX=/path/to/libbpf-prefix
cmake --build build-m2-libbpf14 --parallel
ctest --test-dir build-m2-libbpf14 --output-on-failure
sudo bash scripts/m2_verify.sh build-m2-libbpf14
```
