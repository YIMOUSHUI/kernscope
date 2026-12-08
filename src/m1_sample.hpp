#pragma once

#include "kernscope/common_types.h"

#include <cstddef>
#include <cstring>

namespace kernscope {

inline bool decodeSample(ks_channel_mode channel, const void* data, std::size_t size,
                         ks_m1_event& event) noexcept
{
    // PERF_SAMPLE_RAW can append alignment bytes after the event.
    if (size < sizeof(event) || (channel == KS_CH_RINGBUF && size != sizeof(event))) {
        return false;
    }
    // Perf payloads may start at a 4-byte offset despite the event's 8-byte alignment.
    std::memcpy(&event, data, sizeof(event));
    return true;
}

} // namespace kernscope
