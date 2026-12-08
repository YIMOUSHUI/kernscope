#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include "kernscope/common_types.h"

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct ks_m1_config);
} config_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct ks_m1_stats);
} stats_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} rb SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
    /* The kernel rejects BTF key/value type IDs for this map type. */
    __uint(key_size, sizeof(__u32));
    __uint(value_size, sizeof(__u32));
} pb SEC(".maps");

static __always_inline void fill_event(struct ks_m1_event *event,
                                      struct trace_event_raw_sched_switch *ctx,
                                      __u32 prev_pid, __u32 next_pid)
{
    event->ts_ns = bpf_ktime_get_ns();
    event->cpu = bpf_get_smp_processor_id();
    event->prev_pid = prev_pid;
    event->next_pid = next_pid;
    /* M1 exports the low 32 bits of the kernel's tracepoint state field. */
    event->prev_state = (__s32)BPF_CORE_READ(ctx, prev_state);
    bpf_core_read(event->prev_comm, sizeof(event->prev_comm), &ctx->prev_comm);
    bpf_core_read(event->next_comm, sizeof(event->next_comm), &ctx->next_comm);
}

SEC("tp/sched/sched_switch")
int ks_m1_switch(struct trace_event_raw_sched_switch *ctx)
{
    const __u32 key = 0;
    const struct ks_m1_config *config = bpf_map_lookup_elem(&config_map, &key);
    if (!config || !config->enabled)
        return 0;

    /* The verifier supplies a valid tracepoint context. The two IDs are TIDs. */
    const __u32 prev_pid = BPF_CORE_READ(ctx, prev_pid);
    const __u32 next_pid = BPF_CORE_READ(ctx, next_pid);
    const __u32 target = config->target_pid;
    if (target && prev_pid != target && next_pid != target)
        return 0;

    struct ks_m1_stats *stats = bpf_map_lookup_elem(&stats_map, &key);
    if (!stats)
        return 0;

    stats->total_events++;
    if (config->channel_mode == KS_CH_RINGBUF) {
        struct ks_m1_event *event = bpf_ringbuf_reserve(&rb, sizeof(*event), 0);
        if (!event) {
            stats->dropped_events++;
            return 0;
        }
        fill_event(event, ctx, prev_pid, next_pid);
        bpf_ringbuf_submit(event, 0);
    } else if (config->channel_mode == KS_CH_PERFBUF) {
        struct ks_m1_event event = {0};
        fill_event(&event, ctx, prev_pid, next_pid);
        if (bpf_perf_event_output(ctx, &pb, BPF_F_CURRENT_CPU, &event, sizeof(event))) {
            stats->dropped_events++;
            return 0;
        }
    } else {
        stats->dropped_events++;
        return 0;
    }

    stats->emitted_events++;
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
