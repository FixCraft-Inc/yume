/*
 * YUME - Yume Universal Multiprotocol Engine
 * Copyright (C) 2026  FixCraft Inc.
 * Licensed under the GNU Affero General Public License v3.0 or later.
 */

#include "engine/status.hpp"

#include <algorithm>

namespace yume::engine {

std::string_view status_code_name(StatusCode code) noexcept {
    switch (code) {
        case StatusCode::Ok:
            return "ok";
        case StatusCode::InvalidArgument:
            return "invalid-argument";
        case StatusCode::ResourceExhausted:
            return "resource-exhausted";
        case StatusCode::Cancelled:
            return "cancelled";
        case StatusCode::Closed:
            return "closed";
        case StatusCode::FailedPrecondition:
            return "failed-precondition";
        case StatusCode::NotFound:
            return "not-found";
        case StatusCode::AlreadyExists:
            return "already-exists";
        case StatusCode::ProviderMismatch:
            return "provider-mismatch";
        case StatusCode::Internal:
            return "internal";
        case StatusCode::EndOfStream:
            return "end-of-stream";
        case StatusCode::PermissionDenied:
            return "permission-denied";
        case StatusCode::AddressInUse:
            return "address-in-use";
        case StatusCode::Incompatible:
            return "incompatible";
    }
    return "unknown";
}

Status::Status(StatusCode code, std::string_view message)
    : code_(code) {
    if (code_ == StatusCode::Ok) {
        return;
    }
    const std::size_t retained =
        std::min(message.size(), kMaxStatusMessageBytes);
    message_.assign(message.data(), retained);
}

Status Status::diagnostic(StatusCode code, std::string_view message) noexcept {
    try {
        return Status(code, message);
    } catch (...) {
        Status result;
        result.code_ = code;
        return result;
    }
}

}  // namespace yume::engine
