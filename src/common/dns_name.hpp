/*
 * YUME - Yume Universal Multiprotocol Engine
 * Copyright (C) 2026  FixCraft Inc.
 * Licensed under the GNU Affero General Public License v3.0 or later.
 */

#pragma once

#include <cstddef>
#include <string_view>

namespace yume::common {

inline constexpr std::size_t kMaxDnsNameBytes = 253U;
inline constexpr std::size_t kMaxDnsLabelBytes = 63U;

// Names are lowercase on the wire. A setting or a TLS server name may come in
// either case, and its reader lowercases it.
enum class DnsNameCase { Lower, Any };

inline constexpr bool dns_name_alphanumeric(char byte,
                                            DnsNameCase letters) noexcept {
    return (byte >= 'a' && byte <= 'z') || (byte >= '0' && byte <= '9') ||
           (letters == DnsNameCase::Any && byte >= 'A' && byte <= 'Z');
}

// A DNS host name: labels of 1 to 63 letters, digits and inner hyphens joined
// by single dots, at most 253 bytes, without a trailing dot. Digits and dots
// alone also pass, see numeric_host_name().
inline constexpr bool valid_dns_name(
    std::string_view name, DnsNameCase letters = DnsNameCase::Lower) noexcept {
    if (name.empty() || name.size() > kMaxDnsNameBytes) return false;
    for (;;) {
        const std::size_t end = name.find('.');
        const std::string_view label = name.substr(0, end);
        if (label.empty() || label.size() > kMaxDnsLabelBytes ||
            label.front() == '-' || label.back() == '-') {
            return false;
        }
        for (const char byte : label) {
            if (byte != '-' && !dns_name_alphanumeric(byte, letters))
                return false;
        }
        if (end == std::string_view::npos) return true;
        name.remove_prefix(end + 1U);
    }
}

// Whether every label is a decimal, octal or 0x number. The system resolver
// reads such a name as an IPv4 address in forms few people expect: 010.0.0.1
// is 8.0.0.1 and 0x7f.1 is 127.0.0.1. Whoever takes a name from a person or a
// program refuses these, so the address reached is the one that was written.
inline constexpr bool numeric_host_name(std::string_view name) noexcept {
    if (name.empty()) return false;
    for (;;) {
        const std::size_t end = name.find('.');
        std::string_view label = name.substr(0, end);
        const bool hexadecimal = label.size() > 2U && label[0] == '0' &&
                                 (label[1] == 'x' || label[1] == 'X');
        if (hexadecimal) label.remove_prefix(2U);
        if (label.empty()) return false;
        for (const char byte : label) {
            const bool digit = byte >= '0' && byte <= '9';
            const bool letter =
                (byte >= 'a' && byte <= 'f') || (byte >= 'A' && byte <= 'F');
            if (!digit && !(hexadecimal && letter)) return false;
        }
        if (end == std::string_view::npos) return true;
        name.remove_prefix(end + 1U);
    }
}

}  // namespace yume::common
