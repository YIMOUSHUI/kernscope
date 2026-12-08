#ifndef KERNSCOPE_COMMON_TYPES_H
#define KERNSCOPE_COMMON_TYPES_H

#ifdef KERNSCOPE_BPF
/* The BPF translation unit has already included the generated vmlinux.h. */
typedef __u32 ks_u32;
typedef __u64 ks_u64;
typedef __s32 ks_s32;
#else
#include <stdint.h>
typedef uint32_t ks_u32;
typedef uint64_t ks_u64;
typedef int32_t ks_s32;
#endif

enum ks_channel_mode {
    KS_CH_RINGBUF = 0,
    KS_CH_PERFBUF = 1
};

struct ks_m1_config {
    ks_u32 target_pid;
    ks_u32 channel_mode;
    ks_u32 enabled;
    ks_u32 _pad;
};

struct ks_m1_stats {
    ks_u64 total_events;
    ks_u64 emitted_events;
    ks_u64 dropped_events;
};

struct ks_m1_event {
    ks_u64 ts_ns;
    ks_u32 cpu;
    ks_u32 prev_pid;
    ks_u32 next_pid;
    ks_s32 prev_state;
    char prev_comm[16];
    char next_comm[16];
};

#endif
