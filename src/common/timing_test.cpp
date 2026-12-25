/*
 * YUME - Yume Universal Multiprotocol Engine
 * Copyright (C) 2026  FixCraft Inc.
 * Licensed under the GNU Affero General Public License v3.0 or later.
 */

#include "common/timing.hpp"

#include <cassert>

static_assert(yume::diagnostics::kTimingCompiledIn ==
              static_cast<bool>(YUME_TEST_EXPECT_DEV_DIAGNOSTICS));

int main() {
    using yume::diagnostics::Stopwatch;

    assert(!Stopwatch(false).active());
    assert(Stopwatch(false).elapsed_ns() == 0U);
#if YUME_ENABLE_DEV_DIAGNOSTICS
    assert(Stopwatch(true).active());
#else
    assert(!Stopwatch(true).active());
    assert(Stopwatch(true).elapsed_ns() == 0U);
#endif
    return 0;
}
