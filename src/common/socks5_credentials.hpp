/*
 * YUME - Yume Universal Multiprotocol Engine
 * Copyright (C) 2026 FixCraft Inc.
 * Licensed under the GNU Affero General Public License v3.0 or later.
 */

#pragma once

#include <cstddef>
#include <optional>
#include <string>
#include <utility>

#include "common/secure_erase.hpp"

namespace yume::common {

// RFC 1929 username and password for a SOCKS5 proxy, each 1 to 255 bytes.
// Moves and destruction wipe the storage they leave behind, including the
// inline storage of short strings. Wiping is best effort and does not reach
// copies made elsewhere.
class Socks5Credentials final {
public:
    static constexpr std::size_t kMaxFieldBytes = 255U;

    // nullopt when either field is empty or too long. The arguments are
    // wiped either way.
    static std::optional<Socks5Credentials> create(std::string username, std::string password) {
        std::optional<Socks5Credentials> made;
        if (valid(username) && valid(password)) {
            made.emplace(Socks5Credentials(std::move(username), std::move(password)));
        }
        security::secure_erase(username);
        security::secure_erase(password);
        return made;
    }

    Socks5Credentials(Socks5Credentials&& other) noexcept
        : username_(std::move(other.username_)), password_(std::move(other.password_)) {
        other.wipe_all();
    }
    Socks5Credentials& operator=(Socks5Credentials&& other) noexcept {
        if (this != &other) {
            wipe_all();
            username_ = std::move(other.username_);
            password_ = std::move(other.password_);
            other.wipe_all();
        }
        return *this;
    }
    Socks5Credentials(const Socks5Credentials&) = delete;
    Socks5Credentials& operator=(const Socks5Credentials&) = delete;
    ~Socks5Credentials() { wipe_all(); }

    const std::string& username() const noexcept { return username_; }
    const std::string& password() const noexcept { return password_; }

private:
    Socks5Credentials(std::string username, std::string password) noexcept
        : username_(std::move(username)), password_(std::move(password)) {
        security::secure_erase(username);
        security::secure_erase(password);
    }

    static bool valid(const std::string& field) noexcept {
        return !field.empty() && field.size() <= kMaxFieldBytes;
    }

    void wipe_all() noexcept {
        security::secure_erase(username_);
        security::secure_erase(password_);
    }

    std::string username_;
    std::string password_;
};

}  // namespace yume::common
