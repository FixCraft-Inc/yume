/*
 * YUME - Yume Universal Multiprotocol Engine
 * Copyright (C) 2026  FixCraft Inc.
 * Licensed under the GNU Affero General Public License v3.0 or later.
 */

#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>

namespace yume::engine {

inline constexpr std::size_t kMaxStatusMessageBytes = 1024U;

enum class StatusCode : std::uint8_t {
    Ok,
    InvalidArgument,
    ResourceExhausted,
    Cancelled,
    Closed,
    FailedPrecondition,
    NotFound,
    AlreadyExists,
    ProviderMismatch,
    Internal,
    // A stream read reached the authenticated peer's write-side FIN after
    // every record accepted before it was delivered. Session termination,
    // local close and peer refusal/abort never use this code, so a lost
    // connection cannot be mistaken for a complete byte stream.
    EndOfStream,
    // Local provider outcomes, never serialized as protocol status values.
    PermissionDenied,
    AddressInUse,
    // The authenticated peer announced limits this side cannot meet, such
    // as key epochs. Retrying with the same configuration cannot succeed.
    // Never serialized: both sides reach it from the same AUTH data.
    Incompatible,
};

// The name shown to people and in control replies, such as "not-found".
std::string_view status_code_name(StatusCode code) noexcept;

class Status final {
public:
    Status() = default;
    Status(StatusCode code, std::string_view message = {});

    static Status success() noexcept { return {}; }
    // The code is authoritative. If diagnostic storage cannot be allocated,
    // return the same code with an empty message.
    static Status diagnostic(StatusCode code,
                             std::string_view message = {}) noexcept;

    bool ok() const noexcept { return code_ == StatusCode::Ok; }
    StatusCode code() const noexcept { return code_; }
    const std::string& message() const noexcept { return message_; }

private:
    StatusCode code_{StatusCode::Ok};
    std::string message_;
};

template <typename T>
class Result final {
    static_assert(!std::is_reference_v<T>);
    static_assert(!std::is_same_v<std::remove_cv_t<T>, Status>);

public:
    explicit Result(T value)
        : value_(std::move(value)) {}

    explicit Result(Status status)
        : status_(status.ok()
              ? Status(StatusCode::Internal,
                       "successful status cannot represent a failed result")
              : std::move(status)) {}

    Result(const Result&) = delete;
    Result& operator=(const Result&) = delete;
    Result(Result&&) noexcept(std::is_nothrow_move_constructible_v<T>) = default;
    Result& operator=(Result&&) noexcept(
        std::is_nothrow_move_assignable_v<T>) = default;

    bool ok() const noexcept { return value_.has_value(); }
    const Status& status() const noexcept { return status_; }
    [[nodiscard]] Status take_status() && noexcept {
        return std::move(status_);
    }

    T* value_if() noexcept { return value_ ? &*value_ : nullptr; }
    const T* value_if() const noexcept { return value_ ? &*value_ : nullptr; }

    T& value() & {
        if (!value_) {
            throw std::logic_error("attempted to read a failed result");
        }
        return *value_;
    }

    const T& value() const& {
        if (!value_) {
            throw std::logic_error("attempted to read a failed result");
        }
        return *value_;
    }

    T take_value() && {
        if (!value_) {
            throw std::logic_error("attempted to move from a failed result");
        }
        return std::move(*value_);
    }

private:
    std::optional<T> value_;
    Status status_{};
};

}  // namespace yume::engine
