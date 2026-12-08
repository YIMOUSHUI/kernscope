#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include "kernscope/m2_types.h"

/* CO-RE ignores the ___ suffix. Keep the legacy page pointer a separate flavor
 * so builds also work with generated headers containing only the PFN form. */
struct trace_event_raw_mm_page_alloc___pfn {
    unsigned long pfn;
} __attribute__((preserve_access_index));

struct trace_event_raw_mm_page_alloc___legacy {
    struct page *page;
} __attribute__((preserve_access_index));

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct ks_m2_config);
} config_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct ks_m2_stats);
} stats_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 131072);
    __type(key, __u64);
    __type(value, struct ks_m2_alloc_info);
} alloc_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_STACK_TRACE);
    __uint(max_entries, 16384);
    __uint(key_size, sizeof(__u32));
    __uint(value_size, KS_M2_STACK_DEPTH * sizeof(__u64));
} stack_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 16384);
    __type(key, __u32);
    __type(value, __u64);
} reclaim_start_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1024 * 1024);
} rb SEC(".maps");

static __always_inline const struct ks_m2_config *active_config(void)
{
    const __u32 zero = 0;
    const struct ks_m2_config *cfg = bpf_map_lookup_elem(&config_map, &zero);
    return cfg && cfg->enabled ? cfg : 0;
}

static __always_inline struct ks_m2_stats *stats_for_cpu(void)
{
    const __u32 zero = 0;
    return bpf_map_lookup_elem(&stats_map, &zero);
}

static __always_inline bool selected(const struct ks_m2_config *cfg, __u64 id)
{
    return (!cfg->target_pid || cfg->target_pid == (__u32)(id >> 32)) &&
           (!cfg->target_tid || cfg->target_tid == (__u32)id);
}

static __always_inline void emit(struct ks_m2_stats *stats, __u32 type, __u64 ptr,
                                 const struct ks_m2_alloc_info *info, __u64 duration)
{
    struct ks_m2_event *event = bpf_ringbuf_reserve(&rb, sizeof(*event), 0);
    if (!event) {
        stats->ringbuf_dropped++;
        return;
    }
    event->ts_ns = info->ts_ns;
    event->type = type;
    event->pid = info->pid;
    event->tid = info->tid;
    event->cpu = info->cpu;
    event->ptr = ptr;
    event->bytes_req = info->bytes_req;
    event->bytes_alloc = info->bytes_alloc;
    event->duration_ns = duration;
    event->stack_id = info->stack_id;
    event->_pad = 0;
    event->call_site = info->call_site;
    event->gfp_flags = info->gfp_flags;
    bpf_get_current_comm(event->comm, sizeof(event->comm));
    bpf_ringbuf_submit(event, 0);
    stats->ringbuf_emitted++;
}

SEC("tp/kmem/kmalloc")
int ks_m2_kmalloc(struct trace_event_raw_kmalloc *ctx)
{
    const struct ks_m2_config *cfg = active_config();
    const __u64 id = bpf_get_current_pid_tgid();
    if (!cfg || !selected(cfg, id))
        return 0;
    const __u64 ptr = (__u64)BPF_CORE_READ(ctx, ptr);
    if (ptr <= 16) /* NULL and ZERO_SIZE_PTR are not live objects. */
        return 0;
    struct ks_m2_stats *stats = stats_for_cpu();
    if (!stats)
        return 0;

    struct ks_m2_alloc_info info = {
        .ts_ns = bpf_ktime_get_ns(),
        .bytes_req = BPF_CORE_READ(ctx, bytes_req),
        .bytes_alloc = BPF_CORE_READ(ctx, bytes_alloc),
        .pid = id >> 32,
        .tid = (__u32)id,
        .stack_id = -1,
        .cpu = bpf_get_smp_processor_id(),
        .call_site = BPF_CORE_READ(ctx, call_site),
        .gfp_flags = BPF_CORE_READ(ctx, gfp_flags),
    };
    if (cfg->capture_stack)
        info.stack_id = bpf_get_stackid(ctx, &stack_map, BPF_F_REUSE_STACKID);
    stats->kmalloc_count++;
    stats->total_bytes_req += info.bytes_req;
    stats->total_bytes_alloc += info.bytes_alloc;
    if (cfg->mode == KS_M2_MODE_STREAM) {
        emit(stats, KS_M2_KMALLOC_STREAM, ptr, &info, 0);
    } else {
        if (bpf_map_update_elem(&alloc_map, &ptr, &info, BPF_ANY))
            stats->alloc_map_full_drops++;
        if (cfg->large_alloc_bytes && info.bytes_alloc >= cfg->large_alloc_bytes)
            emit(stats, KS_M2_LARGE_ALLOC_ALERT, ptr, &info, 0);
    }
    return 0;
}

SEC("tp/kmem/kfree")
int ks_m2_kfree(struct trace_event_raw_kfree *ctx)
{
    const struct ks_m2_config *cfg = active_config();
    if (!cfg)
        return 0;
    const __u64 ptr = (__u64)BPF_CORE_READ(ctx, ptr);
    if (ptr <= 16)
        return 0;
    const __u64 id = bpf_get_current_pid_tgid();
    const bool in_filter = selected(cfg, id);
    struct ks_m2_stats *stats = stats_for_cpu();
    if (!stats)
        return 0;

    if (cfg->mode == KS_M2_MODE_STREAM) {
        /* Forward foreign frees too. The consumer owns the pointer index. */
        if (in_filter)
            stats->kfree_count++;
        const struct ks_m2_alloc_info info = {
            .ts_ns = bpf_ktime_get_ns(),
            .pid = id >> 32,
            .tid = (__u32)id,
            .stack_id = -1,
            .cpu = bpf_get_smp_processor_id(),
            .call_site = BPF_CORE_READ(ctx, call_site),
        };
        emit(stats, KS_M2_KFREE_STREAM, ptr, &info, 0);
        return 0;
    }

    const struct ks_m2_alloc_info *info = bpf_map_lookup_elem(&alloc_map, &ptr);
    if (info) {
        const __u32 alloc_cpu = info->cpu;
        if (bpf_map_delete_elem(&alloc_map, &ptr) == 0) {
            stats->kfree_matched++;
            stats->kfree_count++;
            if (alloc_cpu != bpf_get_smp_processor_id())
                stats->kfree_cross_cpu++;
            return 0;
        }
    }
    if (in_filter) {
        stats->kfree_count++;
        stats->kfree_unmatched++;
    }
    return 0;
}

SEC("tp/kmem/mm_page_alloc")
int ks_m2_page_alloc(struct trace_event_raw_mm_page_alloc *ctx)
{
    const struct ks_m2_config *cfg = active_config();
    if (!cfg || !selected(cfg, bpf_get_current_pid_tgid()))
        return 0;
    struct trace_event_raw_mm_page_alloc___pfn *modern = (void *)ctx;
    if (bpf_core_field_exists(modern->pfn)) {
        if (BPF_CORE_READ(modern, pfn) == ~0UL)
            return 0;
    } else {
        struct trace_event_raw_mm_page_alloc___legacy *old = (void *)ctx;
        if (bpf_core_field_exists(old->page) && !BPF_CORE_READ(old, page))
            return 0;
    }
    struct ks_m2_stats *stats = stats_for_cpu();
    if (stats) {
        unsigned int order = BPF_CORE_READ(ctx, order);
        if (order >= KS_M2_PAGE_ORDERS)
            order = KS_M2_PAGE_ORDERS - 1;
        stats->page_alloc_count++;
        stats->page_order_hist[order]++;
    }
    return 0;
}

SEC("tp/kmem/mm_page_free")
int ks_m2_page_free(void *ctx __attribute__((unused)))
{
    const struct ks_m2_config *cfg = active_config();
    if (cfg && selected(cfg, bpf_get_current_pid_tgid())) {
        struct ks_m2_stats *stats = stats_for_cpu();
        if (stats)
            stats->page_free_count++;
    }
    return 0;
}

SEC("tp/vmscan/mm_vmscan_direct_reclaim_begin")
int ks_m2_rec_begin(void *ctx __attribute__((unused)))
{
    const struct ks_m2_config *cfg = active_config();
    const __u64 id = bpf_get_current_pid_tgid();
    if (!cfg || !selected(cfg, id))
        return 0;
    const __u32 tid = (__u32)id;
    const __u64 start = bpf_ktime_get_ns();
    if (bpf_map_update_elem(&reclaim_start_map, &tid, &start, BPF_ANY)) {
        struct ks_m2_stats *stats = stats_for_cpu();
        if (stats)
            stats->reclaim_map_drops++;
    }
    return 0;
}

SEC("tp/vmscan/mm_vmscan_direct_reclaim_end")
int ks_m2_rec_end(void *ctx)
{
    const struct ks_m2_config *cfg = active_config();
    const __u64 id = bpf_get_current_pid_tgid();
    if (!cfg || !selected(cfg, id))
        return 0;
    const __u32 tid = (__u32)id;
    const __u64 *start = bpf_map_lookup_elem(&reclaim_start_map, &tid);
    if (!start)
        return 0;
    const __u64 end = bpf_ktime_get_ns();
    const __u64 elapsed = end - *start;
    bpf_map_delete_elem(&reclaim_start_map, &tid);
    struct ks_m2_stats *stats = stats_for_cpu();
    if (!stats)
        return 0;
    stats->reclaim_count++;
    stats->reclaim_total_ns += elapsed;
    if (elapsed > stats->reclaim_max_ns)
        stats->reclaim_max_ns = elapsed;
    if (cfg->mode == KS_M2_MODE_KERNEL_AGG && cfg->reclaim_thresh_ns &&
        elapsed >= cfg->reclaim_thresh_ns) {
        struct ks_m2_alloc_info info = {
            .ts_ns = end,
            .pid = id >> 32,
            .tid = tid,
            .stack_id = -1,
            .cpu = bpf_get_smp_processor_id(),
        };
        if (cfg->capture_stack)
            info.stack_id = bpf_get_stackid(ctx, &stack_map, BPF_F_REUSE_STACKID);
        emit(stats, KS_M2_DIRECT_RECLAIM_ALERT, 0, &info, elapsed);
    }
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
