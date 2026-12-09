#ifndef KERNSCOPE_M4_TYPES_H
#define KERNSCOPE_M4_TYPES_H

#include "kernscope/common_types.h"

#define KS_M4_STACK_DEPTH 64
#define KS_M4_HIST_BUCKETS 32

enum ks_m4_state {
    KS_M4_STATE_S = 1,
    KS_M4_STATE_D = 2
};

struct ks_m4_config {
    ks_u32 enabled;
    ks_u32 target_tgid;
    ks_u32 target_tid;
    ks_u32 state_mask;
    ks_u64 min_block_ns;
    ks_u64 alert_ns;
    ks_u32 capture_user_stack;
    ks_u32 _pad;
};

struct ks_m4_start {
    ks_u64 off_ts;
    ks_u32 tgid;
    ks_s32 kstack_id;
    ks_s32 ustack_id;
    ks_u32 state_class;
    char comm[16];
};

struct ks_m4_key {
    ks_u32 tgid;
    ks_s32 kstack_id;
    ks_s32 ustack_id;
    unsigned char state_class;
    unsigned char _pad[3];
};

struct ks_m4_value {
    ks_u64 total_ns;
    ks_u64 count;
    ks_u64 max_ns;
    char comm[16];
};

struct ks_m4_stats {
    ks_u64 total_events;
    ks_u64 s_state_events;
    ks_u64 d_state_events;
    ks_u64 total_block_ns;
    ks_u64 s_state_ns;
    ks_u64 d_state_ns;
    ks_u64 max_block_ns;
    ks_u64 block_hist_us[KS_M4_HIST_BUCKETS];
    ks_u64 start_map_drops;
    ks_u64 agg_map_drops;
    ks_u64 agg_max_update_drops;
    ks_u64 kstack_failures;
    ks_u64 ustack_failures;
    ks_u64 alert_count;
    ks_u64 ringbuf_emitted;
    ks_u64 ringbuf_dropped;
};

struct ks_m4_alert {
    ks_u64 ts_ns;
    ks_u64 block_ns;
    ks_u32 tgid;
    ks_u32 tid;
    ks_s32 kstack_id;
    ks_s32 ustack_id;
    ks_u32 state_class;
    ks_u32 _pad;
    char comm[16];
};

#ifdef KERNSCOPE_BPF
static __always_inline
#else
static inline
#endif
ks_u32 ks_m4_classify(ks_u64 preempt, ks_u64 state, ks_u32 mask)
{
    if (preempt)
        return 0;
    const ks_u32 kind = (state & 2) ? KS_M4_STATE_D : ((state & 1) ? KS_M4_STATE_S : 0);
    return (kind & mask) ? kind : 0;
}

#endif
