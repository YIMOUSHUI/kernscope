#ifndef KERNSCOPE_M2_TYPES_H
#define KERNSCOPE_M2_TYPES_H

#include "kernscope/common_types.h"

#define KS_M2_PAGE_ORDERS 11
#define KS_M2_STACK_DEPTH 127

enum ks_m2_mode {
    KS_M2_MODE_STREAM = 0,
    KS_M2_MODE_KERNEL_AGG = 1
};

enum ks_m2_event_type {
    KS_M2_KMALLOC_STREAM = 0,
    KS_M2_KFREE_STREAM = 1,
    KS_M2_LARGE_ALLOC_ALERT = 2,
    KS_M2_DIRECT_RECLAIM_ALERT = 3
};

struct ks_m2_config {
    ks_u32 target_pid;
    ks_u32 target_tid;
    ks_u32 mode;
    ks_u32 enabled;
    ks_u64 large_alloc_bytes;
    ks_u64 reclaim_thresh_ns;
    ks_u32 capture_stack;
    ks_u32 _pad;
};

struct ks_m2_alloc_info {
    ks_u64 ts_ns;
    ks_u64 bytes_req;
    ks_u64 bytes_alloc;
    ks_u32 pid;
    ks_u32 tid;
    ks_s32 stack_id;
    ks_u32 cpu;
    ks_u64 call_site;
    ks_u64 gfp_flags;
};

struct ks_m2_stats {
    ks_u64 kmalloc_count;
    ks_u64 kfree_count;
    ks_u64 kfree_matched;
    ks_u64 kfree_unmatched;
    ks_u64 kfree_cross_cpu;
    ks_u64 total_bytes_req;
    ks_u64 total_bytes_alloc;
    ks_u64 page_alloc_count;
    ks_u64 page_free_count;
    ks_u64 page_order_hist[KS_M2_PAGE_ORDERS];
    ks_u64 reclaim_count;
    ks_u64 reclaim_total_ns;
    ks_u64 reclaim_max_ns;
    ks_u64 ringbuf_emitted;
    ks_u64 ringbuf_dropped;
    ks_u64 alloc_map_full_drops;
    ks_u64 reclaim_map_drops;
};

struct ks_m2_event {
    ks_u64 ts_ns;
    ks_u32 type;
    ks_u32 pid;
    ks_u32 tid;
    ks_u32 cpu;
    ks_u64 ptr;
    ks_u64 bytes_req;
    ks_u64 bytes_alloc;
    ks_u64 duration_ns;
    ks_s32 stack_id;
    ks_u32 _pad;
    ks_u64 call_site;
    ks_u64 gfp_flags;
    char comm[16];
};

#endif
