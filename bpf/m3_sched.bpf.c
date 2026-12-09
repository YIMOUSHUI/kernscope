#include "vmlinux.h"
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>
#include "kernscope/m3_math.h"

/* Local CO-RE flavors allow either CPU field even when the build BTF
 * declares only one of them. */
struct task_struct___cpu {
    int cpu;
} __attribute__((preserve_access_index));

struct thread_info___cpu {
    unsigned int cpu;
} __attribute__((preserve_access_index));

struct task_struct___thread_cpu {
    struct thread_info___cpu thread_info;
} __attribute__((preserve_access_index));

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct ks_m3_config);
} m3_cfg SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, KS_M3_MAX_CPUS);
    __type(key, __u32);
    __type(value, struct ks_m3_cpu_irq_stats);
} cpu_irq_stats SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 65536);
    __type(key, __u32);
    __type(value, struct ks_m3_wakeup);
} wakeup_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct ks_m3_sched_stats);
} sched_stats SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 4 * 1024 * 1024);
} rb SEC(".maps");

static __always_inline const struct ks_m3_config *active_config(void)
{
    const __u32 key = 0;
    const struct ks_m3_config *cfg = bpf_map_lookup_elem(&m3_cfg, &key);
    return cfg && cfg->enabled ? cfg : 0;
}

static __always_inline struct ks_m3_sched_stats *local_sched(void)
{
    const __u32 key = 0;
    return bpf_map_lookup_elem(&sched_stats, &key);
}

static __always_inline struct ks_m3_cpu_irq_stats *cpu_meter(__u32 cpu, __u32 max_cpus)
{
    if (cpu >= KS_M3_MAX_CPUS || cpu >= max_cpus)
        return 0;
    return bpf_map_lookup_elem(&cpu_irq_stats, &cpu);
}

static __always_inline struct ks_m3_cpu_irq_stats *local_meter(void)
{
    const struct ks_m3_config *cfg = active_config();
    return cfg ? cpu_meter(bpf_get_smp_processor_id(), cfg->max_cpus) : 0;
}

static __always_inline __u32 task_cpu_id(struct task_struct *task)
{
    const struct task_struct___cpu *direct = (const void *)task;
    const struct task_struct___thread_cpu *thread = (const void *)task;
    if (bpf_core_field_exists(direct->cpu))
        return (__u32)BPF_CORE_READ(direct, cpu);
    if (bpf_core_field_exists(thread->thread_info.cpu))
        return BPF_CORE_READ(thread, thread_info.cpu);
    return ~0U;
}

struct meter_snapshot {
    __u64 hard;
    __u64 soft;
    __u64 last_hard_end;
    __u64 last_hard_ns;
    __u64 last_soft_end;
    __u64 last_soft_ns;
    __s32 irq;
    __s32 vec;
};

#define READ_FIELD(m, f) (*(const volatile typeof((m)->f) *)&(m)->f)
#define compiler_barrier() asm volatile("" ::: "memory")

/* Remote readers never write an IRQ counter. The two sequence counters
 * are separate because hardirq can interrupt a softirq writer on this CPU. */
static __always_inline bool read_meter(const struct ks_m3_cpu_irq_stats *meter,
                                      __u64 now, struct meter_snapshot *out)
{
#pragma unroll
    for (int retry = 0; retry < 2; ++retry) {
        const __u32 hard_seq = READ_FIELD(meter, hard_seq);
        const __u32 soft_seq = READ_FIELD(meter, soft_seq);
        if ((hard_seq | soft_seq) & 1)
            continue;
        compiler_barrier();
        const __u64 hard_total = READ_FIELD(meter, hardirq_total_ns);
        const __u64 hard_enter = READ_FIELD(meter, hardirq_enter_ts);
        const __u32 in_hard = READ_FIELD(meter, in_hardirq);
        const __u64 soft_total = READ_FIELD(meter, softirq_total_ns);
        const __u64 soft_enter = READ_FIELD(meter, softirq_enter_ts);
        const __u32 in_soft = READ_FIELD(meter, in_softirq);
        const __u64 soft_base = READ_FIELD(meter, softirq_nested_hardirq_base);
        out->last_hard_end = READ_FIELD(meter, last_irq_end_ts);
        out->last_hard_ns = READ_FIELD(meter, last_irq_ns);
        out->last_soft_end = READ_FIELD(meter, last_softirq_end_ts);
        out->last_soft_ns = READ_FIELD(meter, last_softirq_ns);
        out->irq = READ_FIELD(meter, last_irq);
        out->vec = (__s32)READ_FIELD(meter, last_softirq_vec);
        compiler_barrier();
        if (hard_seq != READ_FIELD(meter, hard_seq) || soft_seq != READ_FIELD(meter, soft_seq))
            continue;
        if (out->last_hard_end > now || out->last_soft_end > now ||
            (in_hard && hard_enter > now) || (in_soft && soft_enter > now))
            return false;
        out->hard = ks_m3_effective_hardirq(hard_total, hard_enter, in_hard, now);
        out->soft = ks_m3_effective_softirq(soft_total, soft_enter, in_soft,
                                           soft_base, out->hard, now);
        return true;
    }
    return false;
}

static __always_inline void rebase(struct ks_m3_wakeup *wake,
                                   __u32 cpu, __u32 max_cpus, __u64 now)
{
    wake->wake_cpu = cpu;
    wake->baseline_ts = now;
    wake->flags |= KS_M3_FLAG_IRQ_SNAPSHOT_UNAVAILABLE;
    wake->hardirq_base_ns = 0;
    wake->softirq_base_ns = 0;

    const struct ks_m3_cpu_irq_stats *meter = cpu_meter(cpu, max_cpus);
    struct meter_snapshot sample;
    if (meter && read_meter(meter, now, &sample)) {
        wake->hardirq_base_ns = sample.hard;
        wake->softirq_base_ns = sample.soft;
        wake->flags &= ~KS_M3_FLAG_IRQ_SNAPSHOT_UNAVAILABLE;
    }
}

SEC("raw_tp/sched_waking")
int ks_m3_waking(struct bpf_raw_tracepoint_args *ctx)
{
    const __u64 now = bpf_ktime_get_ns();
    const struct ks_m3_config *cfg = active_config();
    struct task_struct *task = (void *)ctx->args[0];
    if (!cfg || !task)
        return 0;

    const __u32 tid = BPF_CORE_READ(task, pid);
    const __u32 tgid = BPF_CORE_READ(task, tgid);
    const __u32 waker = (__u32)bpf_get_current_pid_tgid();
    /* try_to_wake_up(current) can emit both tracepoints without a wait. */
    if (!tid || tid == waker || (cfg->target_tid && cfg->target_tid != tid) ||
        (cfg->target_tgid && cfg->target_tgid != tgid))
        return 0;
    struct ks_m3_wakeup wake = {
        .wake_ts = now,
        .target_tgid = tgid,
        .target_prio = BPF_CORE_READ(task, prio),
        .waker_pid = waker,
    };
    bpf_get_current_comm(wake.waker_comm, sizeof(wake.waker_comm));
    rebase(&wake, task_cpu_id(task), cfg->max_cpus, now);
    if (bpf_map_update_elem(&wakeup_map, &tid, &wake, BPF_ANY)) {
        struct ks_m3_sched_stats *stats = local_sched();
        if (stats)
            stats->wakeup_map_drops++;
    }
    return 0;
}

SEC("raw_tp/sched_wakeup")
int ks_m3_wakeup(struct bpf_raw_tracepoint_args *ctx)
{
    const struct ks_m3_config *cfg = active_config();
    struct task_struct *task = (void *)ctx->args[0];
    if (!cfg || !task)
        return 0;
    const __u32 tid = BPF_CORE_READ(task, pid);
    struct ks_m3_wakeup *wake = bpf_map_lookup_elem(&wakeup_map, &tid);
    if (!wake)
        return 0;
    const __u32 cpu = task_cpu_id(task);
    if (cpu != wake->wake_cpu) {
        wake->flags |= KS_M3_FLAG_WAKEUP_MIGRATED;
        rebase(wake, cpu, cfg->max_cpus, bpf_ktime_get_ns());
    }
    return 0;
}

SEC("raw_tp/sched_switch")
int ks_m3_switch(struct bpf_raw_tracepoint_args *ctx)
{
    const __u64 now = bpf_ktime_get_ns();
    const struct ks_m3_config *cfg = active_config();
    struct task_struct *next = (void *)ctx->args[2];
    if (!cfg || !next)
        return 0;
    const __u32 tid = BPF_CORE_READ(next, pid);
    if (!tid || (cfg->target_tid && cfg->target_tid != tid))
        return 0;
    const struct ks_m3_wakeup *pending = bpf_map_lookup_elem(&wakeup_map, &tid);
    if (!pending)
        return 0;
    const struct ks_m3_wakeup wake = *pending;
    bpf_map_delete_elem(&wakeup_map, &tid);
    if (now < wake.wake_ts || wake.target_tgid != (__u32)BPF_CORE_READ(next, tgid))
        return 0;

    struct ks_m3_sched_stats *stats = local_sched();
    if (!stats)
        return 0;
    const __u32 cpu = bpf_get_smp_processor_id();
    const __u64 wait = now - wake.wake_ts;
    const bool migrated = wake.wake_cpu != cpu;
    __u32 flags = wake.flags;
    if (migrated)
        flags |= KS_M3_FLAG_RUNQ_MIGRATED;
    if (flags & (KS_M3_FLAG_WAKEUP_MIGRATED | KS_M3_FLAG_RUNQ_MIGRATED))
        stats->migrated_count++;
    if (!stats->wakeup_count || wait < stats->min_wait_ns)
        stats->min_wait_ns = wait;
    if (wait > stats->max_wait_ns)
        stats->max_wait_ns = wait;
    stats->wakeup_count++;
    stats->total_wait_ns += wait;
    stats->wait_hist_us[ks_m3_hist_bucket(wait) & (KS_M3_HIST_BUCKETS - 1)]++;
    if (wait < cfg->thresh_ns)
        return 0;

    stats->over_thresh_count++;
    struct ks_m3_spike_event *event = bpf_ringbuf_reserve(&rb, sizeof(*event), 0);
    if (!event) {
        stats->ringbuf_dropped++;
        return 0;
    }
    __builtin_memset(event, 0, sizeof(*event));
    event->ts_ns = now;
    event->wait_ns = wait;
    event->preemptor_ns = wait;
    event->target_tgid = wake.target_tgid;
    event->target_tid = tid;
    event->target_prio = wake.target_prio;
    event->waker_pid = wake.waker_pid;
    event->wake_cpu = wake.wake_cpu;
    event->run_cpu = cpu;
    event->top_irq = -1;
    event->top_softirq_vec = -1;
    __builtin_memcpy(event->waker_comm, wake.waker_comm, sizeof(event->waker_comm));
    bpf_core_read(event->target_comm, sizeof(event->target_comm), &next->comm);

    struct task_struct *prev = (void *)ctx->args[1];
    if (prev) {
        event->prev_pid = BPF_CORE_READ(prev, pid);
        event->prev_prio = BPF_CORE_READ(prev, prio);
        bpf_core_read(event->prev_comm, sizeof(event->prev_comm), &prev->comm);
    }
    if (!event->prev_pid)
        flags |= KS_M3_FLAG_PREV_IDLE;

    if (!migrated && !(flags & KS_M3_FLAG_IRQ_SNAPSHOT_UNAVAILABLE)) {
        const struct ks_m3_cpu_irq_stats *meter = cpu_meter(cpu, cfg->max_cpus);
        struct meter_snapshot sample;
        if (meter && read_meter(meter, now, &sample)) {
            const struct ks_m3_charge value = ks_m3_charge_wait(wait,
                ks_m3_delta(now, wake.baseline_ts), wake.wake_cpu, cpu,
                wake.hardirq_base_ns, sample.hard, wake.softirq_base_ns, sample.soft);
            event->hardirq_ns = value.hard;
            event->softirq_ns = value.soft;
            event->preemptor_ns = value.residual;
            if (value.hard || value.soft)
                flags |= KS_M3_FLAG_IRQ_ATTRIBUTED;
            if (value.hard && sample.last_hard_end >= wake.baseline_ts && sample.irq >= 0) {
                event->top_irq = sample.irq;
                event->top_irq_ns = ks_m3_min(value.hard,
                    ks_m3_min(sample.last_hard_ns, ks_m3_delta(sample.last_hard_end, wake.baseline_ts)));
            }
            if (value.soft && sample.last_soft_end >= wake.baseline_ts) {
                event->top_softirq_vec = sample.vec;
                event->top_softirq_ns = ks_m3_min(value.soft,
                    ks_m3_min(sample.last_soft_ns, ks_m3_delta(sample.last_soft_end, wake.baseline_ts)));
            }
        } else {
            flags |= KS_M3_FLAG_IRQ_SNAPSHOT_UNAVAILABLE;
        }
    }
    event->flags = flags;
    bpf_ringbuf_submit(event, 0);
    stats->ringbuf_emitted++;
    return 0;
}

SEC("tracepoint/irq/irq_handler_entry")
int ks_m3_hard_in(struct trace_event_raw_irq_handler_entry *ctx)
{
    struct ks_m3_cpu_irq_stats *meter = local_meter();
    if (!meter)
        return 0;
    const __u64 now = bpf_ktime_get_ns();
    const __s32 irq = BPF_CORE_READ(ctx, irq);
    __sync_fetch_and_add(&meter->hard_seq, 1);
    if (!meter->in_hardirq) {
        meter->hardirq_enter_ts = now;
        meter->current_irq = irq;
    }
    meter->in_hardirq++;
    __sync_fetch_and_add(&meter->hard_seq, 1);
    return 0;
}

SEC("tracepoint/irq/irq_handler_exit")
int ks_m3_hard_out(void *ctx __attribute__((unused)))
{
    struct ks_m3_cpu_irq_stats *meter = local_meter();
    if (!meter || !meter->in_hardirq)
        return 0;
    const __u64 now = bpf_ktime_get_ns();
    __sync_fetch_and_add(&meter->hard_seq, 1);
    meter->hardirq_count++;
    if (--meter->in_hardirq == 0) {
        const __u64 elapsed = ks_m3_delta(now, meter->hardirq_enter_ts);
        meter->hardirq_total_ns += elapsed;
        meter->last_irq = meter->current_irq;
        meter->last_irq_ns = elapsed;
        meter->last_irq_end_ts = now;
    }
    __sync_fetch_and_add(&meter->hard_seq, 1);
    return 0;
}

SEC("tracepoint/irq/softirq_entry")
int ks_m3_soft_in(struct trace_event_raw_softirq *ctx)
{
    struct ks_m3_cpu_irq_stats *meter = local_meter();
    if (!meter)
        return 0;
    const __u32 vec = BPF_CORE_READ(ctx, vec);
    if (vec >= KS_M3_SOFTIRQS)
        return 0;
    const __u64 now = bpf_ktime_get_ns();
    __sync_fetch_and_add(&meter->soft_seq, 1);
    meter->current_vec = vec;
    meter->softirq_enter_ts = now;
    meter->softirq_nested_hardirq_base = meter->hardirq_total_ns;
    meter->in_softirq = 1;
    __sync_fetch_and_add(&meter->soft_seq, 1);
    return 0;
}

SEC("tracepoint/irq/softirq_exit")
int ks_m3_soft_out(struct trace_event_raw_softirq *ctx)
{
    struct ks_m3_cpu_irq_stats *meter = local_meter();
    if (!meter || !meter->in_softirq)
        return 0;
    const __u32 vec = BPF_CORE_READ(ctx, vec);
    if (vec >= KS_M3_SOFTIRQS || meter->current_vec != vec)
        return 0;
    const __u64 now = bpf_ktime_get_ns();
    __sync_fetch_and_add(&meter->soft_seq, 1);
    const __u64 pure = ks_m3_effective_softirq(0, meter->softirq_enter_ts, 1,
        meter->softirq_nested_hardirq_base, meter->hardirq_total_ns, now);
    meter->softirq_total_ns += pure;
    meter->softirq_count++;
    meter->softirq_vec_count[vec]++;
    meter->softirq_vec_ns[vec] += pure;
    meter->in_softirq = 0;
    meter->last_softirq_vec = vec;
    meter->last_softirq_ns = pure;
    meter->last_softirq_end_ts = now;
    __sync_fetch_and_add(&meter->soft_seq, 1);
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
