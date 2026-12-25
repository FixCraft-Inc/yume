/*
 * YUME - Yume Universal Multiprotocol Engine
 * Copyright (C) 2026  FixCraft Inc.
 * Licensed under the GNU Affero General Public License v3.0 or later.
 */

#include "common/dns_name.hpp"

#include <iostream>
#include <string>
#include <string_view>

namespace {
using yume::common::DnsNameCase;
using yume::common::numeric_host_name;
using yume::common::valid_dns_name;

int failures = 0;

void check(bool condition, std::string_view what, std::string_view name) {
    if (condition) return;
    ++failures;
    std::cerr << what << ": \"" << name << "\"\n";
}
}  // namespace

int main() {
    const std::string label(63U, 'a');
    // 253 bytes, the longest name.
    const std::string longest =
        label + '.' + label + '.' + label + '.' + std::string(61U, 'a');
    for (const std::string& name :
         {std::string("a"), std::string("example.com"), std::string("a-b.c1"),
          std::string("1.example"), std::string("xn--e1afmkfd.xn--p1ai"), label,
          longest}) {
        check(valid_dns_name(name), "valid name refused", name);
        check(!numeric_host_name(name), "name taken as a number", name);
    }
    for (const std::string& name :
         {std::string(), std::string("."), std::string("a."), std::string(".a"),
          std::string("a..b"), std::string("-a"), std::string("a-"),
          std::string("a.-b"), std::string("a_b"), std::string("a b"),
          std::string("a\0b", 3U), std::string("\xc3\xa9"), label + 'a',
          longest + 'a'}) {
        check(!valid_dns_name(name), "invalid name accepted", name);
        check(!valid_dns_name(name, DnsNameCase::Any),
              "invalid name accepted in either case", name);
    }
    check(!valid_dns_name("Example.com"), "uppercase accepted", "Example.com");
    check(valid_dns_name("Example.com", DnsNameCase::Any), "uppercase refused",
          "Example.com");

    // Every form glibc's getaddrinfo reads as an IPv4 address, and numbers it
    // refuses, which are no names either.
    for (const std::string_view name :
         {"010.0.0.1", "0x7f.0.0.1", "0X7F.1", "0x7f.1", "127.1", "1", "0",
          "192.0.2.1", "08.0.0.1", "1.2.3.4.5"}) {
        check(numeric_host_name(name), "number taken as a name", name);
    }
    for (const std::string_view name :
         {"", ".", "1.", "1..2", "0x", "0xg", "1.0x", "7f.1", "1.example",
          "0x7f.example"}) {
        check(!numeric_host_name(name), "name taken as a number", name);
    }
    return failures == 0 ? 0 : 1;
}
