#include "vmlinux.h"
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>
#include "kernscope/m3_math.h" /* Shared log2 microsecond histogram. */
#include "kernscope/m4_types.h"

struct task_struct___m4_new {
    unsigned int __state;
} __attribute__((preserve_access_index));

struct task_struct___m4_old {
    long state;
} __attribute__((preserve_access_index));

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct ks_m4_config);
} m4_cfg SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_STACK_TRACE);
    __uint(max_entries, 16384);
    __uint(key_size, sizeof(__u32));
    __uint(value_size, KS_M4_STACK_DEPTH * sizeof(__u64));
} stacks SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 65536);
    __type(key, __u32);
    __type(value, struct ks_m4_start);
} offcpu_start SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 32768);
    __type(key, struct ks_m4_key);
    __type(value, struct ks_m4_value);
} offcpu_agg SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct ks_m4_stats);
} offcpu_stats SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 2 * 1024 * 1024);
} rb SEC(".maps");

static __always_inline __u64 task_state(struct task_struct *task)
{
    const struct task_struct___m4_new *modern = (const void *)task;
    const struct task_struct___m4_old *legacy = (const void *)task;
    if (bpf_core_field_exists(modern->__state))
        return BPF_CORE_READ(modern, __state);
    if (bpf_core_field_exists(legacy->state))
        return (__u64)BPF_CORE_READ(legacy, state);
    return 0;
}

static __always_inline void add_group(const struct ks_m4_start *start, __u64 block,
                                      struct ks_m4_stats *stats)
{
    const struct ks_m4_key key = {
        .tgid = start->tgid,
        .kstack_id = start->kstack_id,
        .ustack_id = start->ustack_id,
        .state_class = start->state_class,
    };
    struct ks_m4_value *group = bpf_map_lookup_elem(&offcpu_agg, &key);
    if (!group) {
        struct ks_m4_value first = {.total_ns = block, .count = 1, .max_ns = block};
        __builtin_memcpy(first.comm, start->comm, sizeof(first.comm));
        if (bpf_map_update_elem(&offcpu_agg, &key, &first, BPF_NOEXIST) == 0)
            return;
        /* An insertion on another CPU may have won this key. */
        group = bpf_map_lookup_elem(&offcpu_agg, &key);
        if (!group) {
            stats->agg_map_drops++;
            return;
        }
    }
    __sync_fetch_and_add(&group->total_ns, block);
    __sync_fetch_and_add(&group->count, 1);
    /* Keep the first comm for this shared key, which avoids torn string writes. */
    __u64 observed = *(volatile __u64 *)&group->max_ns;
    for (int attempt = 0; attempt < 16; ++attempt) {
        if (observed >= block)
            return;
        const __u64 previous = __sync_val_compare_and_swap(&group->max_ns, observed, block);
        if (previous == observed)
            return;
        observed = previous;
    }
    if (observed < block)
        stats->agg_max_update_drops++;
}

static __always_inline void alert(const struct ks_m4_start *start, __u32 tid,
                                  __u64 now, __u64 block, struct ks_m4_stats *stats)
{
    stats->alert_count++;
    struct ks_m4_alert *event = bpf_ringbuf_reserve(&rb, sizeof(*event), 0);
    if (!event) {
        stats->ringbuf_dropped++;
        return;
    }
    event->ts_ns = now;
    event->block_ns = block;
    event->tgid = start->tgid;
    event->tid = tid;
    event->kstack_id = start->kstack_id;
    event->ustack_id = start->ustack_id;
    event->state_class = start->state_class;
    event->_pad = 0;
    __builtin_memcpy(event->comm, start->comm, sizeof(event->comm));
    bpf_ringbuf_submit(event, 0);
    stats->ringbuf_emitted++;
}

static __always_inline void finish_block(struct task_struct *next, __u64 now,
                                         const struct ks_m4_config *cfg,
                                         struct ks_m4_stats *stats)
{
    const __u32 tid = BPF_CORE_READ(next, pid);
    if (!tid || (cfg->target_tid && cfg->target_tid != tid))
        return;
    const struct ks_m4_start *pending = bpf_map_lookup_elem(&offcpu_start, &tid);
    if (!pending)
        return;
    const struct ks_m4_start start = *pending;
    if (bpf_map_delete_elem(&offcpu_start, &tid) || now < start.off_ts ||
        start.tgid != (__u32)BPF_CORE_READ(next, tgid))
        return;
    const __u64 block = now - start.off_ts;
    if (block < cfg->min_block_ns)
        return;
    stats->total_events++;
    stats->total_block_ns += block;
    if (start.state_class == KS_M4_STATE_D) {
        stats->d_state_events++;
        stats->d_state_ns += block;
    } else {
        stats->s_state_events++;
        stats->s_state_ns += block;
    }
    if (block > stats->max_block_ns)
        stats->max_block_ns = block;
    stats->block_hist_us[ks_m3_hist_bucket(block) & (KS_M4_HIST_BUCKETS - 1)]++;
    add_group(&start, block, stats);
    if (cfg->alert_ns && block >= cfg->alert_ns)
        alert(&start, tid, now, block, stats);
}

SEC("raw_tp/sched_switch")
int ks_m4_switch(struct bpf_raw_tracepoint_args *ctx)
{
    const __u32 zero = 0;
    const struct ks_m4_config *cfg = bpf_map_lookup_elem(&m4_cfg, &zero);
    if (!cfg || !cfg->enabled)
        return 0;
    struct ks_m4_stats *stats = bpf_map_lookup_elem(&offcpu_stats, &zero);
    if (!stats)
        return 0;
    const __u64 now = bpf_ktime_get_ns();
    struct task_struct *next = (void *)ctx->args[2];
    if (next)
        finish_block(next, now, cfg, stats);

    struct task_struct *prev = (void *)ctx->args[1];
    if (!prev || ctx->args[0])
        return 0;
    const __u32 tid = BPF_CORE_READ(prev, pid);
    if (!tid || (cfg->target_tid && cfg->target_tid != tid))
        return 0;
    const __u32 tgid = BPF_CORE_READ(prev, tgid);
    if (cfg->target_tgid && cfg->target_tgid != tgid)
        return 0;
    const __u32 state = ks_m4_classify(0, task_state(prev), cfg->state_mask);
    if (!state)
        return 0;

    struct ks_m4_start start = {.off_ts = now, .tgid = tgid, .state_class = state,
                                .kstack_id = -1, .ustack_id = -1};
    const long kernel = bpf_get_stackid(ctx, &stacks, BPF_F_REUSE_STACKID);
    if (kernel >= 0)
        start.kstack_id = kernel;
    else
        stats->kstack_failures++;
    if (cfg->capture_user_stack) {
        const long user = bpf_get_stackid(ctx, &stacks, BPF_F_USER_STACK | BPF_F_REUSE_STACKID);
        if (user >= 0)
            start.ustack_id = user;
        else
            stats->ustack_failures++;
    }
    bpf_get_current_comm(start.comm, sizeof(start.comm));
    if (bpf_map_update_elem(&offcpu_start, &tid, &start, BPF_ANY))
        stats->start_map_drops++;
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
