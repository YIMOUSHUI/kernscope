#ifndef KERNSCOPE_M3_TYPES_H
#define KERNSCOPE_M3_TYPES_H

#include "kernscope/common_types.h"

#define KS_M3_MAX_CPUS 256
#define KS_M3_HIST_BUCKETS 32
#define KS_M3_SOFTIRQS 10

enum ks_m3_flags {
    KS_M3_FLAG_WAKEUP_MIGRATED = 1U << 0,
    KS_M3_FLAG_RUNQ_MIGRATED = 1U << 1,
    KS_M3_FLAG_IRQ_ATTRIBUTED = 1U << 2,
    KS_M3_FLAG_PREV_IDLE = 1U << 3,
    KS_M3_FLAG_IRQ_SNAPSHOT_UNAVAILABLE = 1U << 4
};

struct ks_m3_config {
    ks_u32 enabled;
    ks_u32 target_tgid;
    ks_u32 target_tid;
    ks_u32 max_cpus;
    ks_u64 thresh_ns;
};

struct ks_m3_cpu_irq_stats {
    ks_u64 hardirq_total_ns;
    ks_u64 hardirq_count;
    ks_u64 hardirq_enter_ts;
    ks_u64 last_irq_ns;
    ks_u64 last_irq_end_ts;
    ks_u32 in_hardirq;
    ks_s32 last_irq;
    ks_s32 current_irq;
    ks_u32 hard_seq;
    ks_u64 _pad_hard;

    ks_u64 softirq_total_ns;
    ks_u64 softirq_count;
    ks_u64 softirq_enter_ts;
    ks_u64 softirq_nested_hardirq_base;
    ks_u64 last_softirq_ns;
    ks_u64 last_softirq_end_ts;
    ks_u32 in_softirq;
    ks_u32 last_softirq_vec;
    ks_u32 current_vec;
    ks_u32 soft_seq;

    ks_u64 softirq_vec_count[KS_M3_SOFTIRQS];
    ks_u64 softirq_vec_ns[KS_M3_SOFTIRQS];
    ks_u64 _pad_tail[4];
} __attribute__((aligned(64)));

struct ks_m3_wakeup {
    ks_u64 wake_ts;
    ks_u64 baseline_ts;
    ks_u64 hardirq_base_ns;
    ks_u64 softirq_base_ns;
    ks_u32 wake_cpu;
    ks_u32 waker_pid;
    ks_u32 target_tgid;
    ks_s32 target_prio;
    ks_u32 flags;
    char waker_comm[16];
    ks_u32 _pad;
};

struct ks_m3_sched_stats {
    ks_u64 wakeup_count;
    ks_u64 over_thresh_count;
    ks_u64 migrated_count;
    ks_u64 total_wait_ns;
    ks_u64 min_wait_ns;
    ks_u64 max_wait_ns;
    ks_u64 ringbuf_emitted;
    ks_u64 ringbuf_dropped;
    ks_u64 wakeup_map_drops;
    ks_u64 wait_hist_us[KS_M3_HIST_BUCKETS];
};

struct ks_m3_spike_event {
    ks_u64 ts_ns;
    ks_u64 wait_ns;
    ks_u64 hardirq_ns;
    ks_u64 softirq_ns;
    ks_u64 preemptor_ns;
    ks_u64 top_irq_ns;
    ks_u64 top_softirq_ns;
    ks_u32 target_tgid;
    ks_u32 target_tid;
    ks_s32 target_prio;
    ks_u32 waker_pid;
    ks_u32 prev_pid;
    ks_s32 prev_prio;
    ks_u32 wake_cpu;
    ks_u32 run_cpu;
    ks_u32 flags;
    ks_s32 top_irq;
    ks_s32 top_softirq_vec;
    char target_comm[16];
    char waker_comm[16];
    char prev_comm[16];
    ks_u32 _pad;
};

#endif
