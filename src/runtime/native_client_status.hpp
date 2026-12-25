/*
 * YUME - Yume Universal Multiprotocol Engine
 * Copyright (C) 2026 FixCraft Inc.
 * Licensed under the GNU Affero General Public License v3.0 or later.
 */

#pragma once

#include <chrono>
#include <cstdint>
#include <optional>
#include <string>

#include "engine/session_engine.hpp"
#include "engine/status.hpp"

namespace yume::runtime {

enum class NativeClientState : std::uint8_t {
    Idle,        // created, start() not called yet
    Connecting,  // one dial, TLS, carrier and AUTH attempt is in flight
    Connected,   // a session is authenticated
    Waiting,     // backing off before the next attempt
    Closed,      // closed explicitly or after an unrecoverable failure
};

// A point-in-time view for status displays. It holds no secret material.
struct NativeClientStatus final {
    NativeClientState state{NativeClientState::Idle};
    // The most recent failed attempt, ended session or terminal failure.
    // Success until one occurs.
    engine::Status last_failure;
    // Verified composite fingerprint of the server, set while Connected.
    std::string server_identity;
    // When the current session authenticated, set while Connected.
    std::chrono::steady_clock::time_point connected_since{};
    // The session's key epoch, the smaller of the two sides'
    // max_epoch_bytes, set while Connected.
    std::optional<std::uint32_t> epoch_bytes;
    // Delay before the next attempt, set while Waiting.
    std::chrono::milliseconds retry_delay{0};
    // Sessions authenticated since start, and failed attempts since the most
    // recent authenticated session.
    std::uint64_t sessions{0U};
    std::uint32_t failed_attempts{0U};
    // Totals over every session of this runtime, including the current one.
    engine::SessionTraffic traffic;
};

}  // namespace yume::runtime
