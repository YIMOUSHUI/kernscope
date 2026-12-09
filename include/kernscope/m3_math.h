#ifndef KERNSCOPE_M3_MATH_H
#define KERNSCOPE_M3_MATH_H

#include "kernscope/m3_types.h"

#ifdef KERNSCOPE_BPF
#define KS_M3_INLINE static __always_inline
#else
#define KS_M3_INLINE static inline
#endif

KS_M3_INLINE ks_u64 ks_m3_delta(ks_u64 after, ks_u64 before)
{
    return after > before ? after - before : 0;
}

KS_M3_INLINE ks_u64 ks_m3_min(ks_u64 a, ks_u64 b)
{
    return a < b ? a : b;
}

KS_M3_INLINE ks_u64 ks_m3_saturating_add(ks_u64 a, ks_u64 b)
{
    return b > ~(ks_u64)0 - a ? ~(ks_u64)0 : a + b;
}

KS_M3_INLINE ks_u64 ks_m3_effective_hardirq(ks_u64 total, ks_u64 enter,
                                           ks_u32 active, ks_u64 now)
{
    return ks_m3_saturating_add(total, active ? ks_m3_delta(now, enter) : 0);
}

KS_M3_INLINE ks_u64 ks_m3_effective_softirq(ks_u64 total, ks_u64 enter,
                                           ks_u32 active, ks_u64 hard_base,
                                           ks_u64 hard_effective, ks_u64 now)
{
    const ks_u64 pure = ks_m3_delta(ks_m3_delta(now, enter), ks_m3_delta(hard_effective, hard_base));
    return ks_m3_saturating_add(total, active ? pure : 0);
}

KS_M3_INLINE ks_u32 ks_m3_hist_bucket(ks_u64 ns)
{
    ks_u64 us = ns / 1000;
    if (!us)
        return 0;
    if (us >= (1ULL << 30))
        return 31;
    ks_u32 bucket = 1;
    if (us >= (1U << 16)) { us >>= 16; bucket += 16; }
    if (us >= (1U << 8)) { us >>= 8; bucket += 8; }
    if (us >= (1U << 4)) { us >>= 4; bucket += 4; }
    if (us >= (1U << 2)) { us >>= 2; bucket += 2; }
    if (us >= (1U << 1)) { bucket += 1; }
    return bucket;
}

struct ks_m3_charge {
    ks_u64 hard;
    ks_u64 soft;
    ks_u64 residual;
};

KS_M3_INLINE struct ks_m3_charge ks_m3_charge_wait(
    ks_u64 wait, ks_u64 metered_wait, ks_u32 wake_cpu, ks_u32 run_cpu,
    ks_u64 hard_before, ks_u64 hard_after, ks_u64 soft_before, ks_u64 soft_after)
{
    struct ks_m3_charge value = {0, 0, wait};
    if (wake_cpu == run_cpu) {
        const ks_u64 budget = ks_m3_min(wait, metered_wait);
        value.hard = ks_m3_min(budget, ks_m3_delta(hard_after, hard_before));
        value.soft = ks_m3_min(budget - value.hard, ks_m3_delta(soft_after, soft_before));
        value.residual -= value.hard + value.soft;
    }
    return value;
}

#undef KS_M3_INLINE

#endif
