/*
 * YUME - Yume Universal Multiprotocol Engine
 * Copyright (C) 2026  FixCraft Inc.
 * Licensed under the GNU Affero General Public License v3.0 or later.
 */

#pragma once

#include <chrono>
#include <cstdint>

#ifndef YUME_ENABLE_DEV_DIAGNOSTICS
#define YUME_ENABLE_DEV_DIAGNOSTICS 0
#endif

namespace yume::diagnostics {

// Hot-path timing that exists only in a build configured with
// -DYUME_DEV_DIAGNOSTICS=ON. In every other build each helper here is empty
// and reads no clock.
inline constexpr bool kTimingCompiledIn =
    YUME_ENABLE_DEV_DIAGNOSTICS != 0;

class Stopwatch {
public:
    using Clock = std::chrono::steady_clock;

    explicit Stopwatch(bool active) noexcept
#if YUME_ENABLE_DEV_DIAGNOSTICS
        : active_(active), started_(active ? Clock::now() : Clock::time_point{})
#endif
    {
#if !YUME_ENABLE_DEV_DIAGNOSTICS
        (void)active;
#endif
    }

    bool active() const noexcept {
#if YUME_ENABLE_DEV_DIAGNOSTICS
        return active_;
#else
        return false;
#endif
    }

    std::uint64_t elapsed_ns() const noexcept {
#if YUME_ENABLE_DEV_DIAGNOSTICS
        if (!active_) return 0;
        return static_cast<std::uint64_t>(
            std::chrono::duration_cast<std::chrono::nanoseconds>(
                Clock::now() - started_).count());
#else
        return 0;
#endif
    }

private:
#if YUME_ENABLE_DEV_DIAGNOSTICS
    bool active_{false};
    Clock::time_point started_{};
#endif
};

}  // namespace yume::diagnostics
