/*
 * YUME - Yume Universal Multiprotocol Engine
 * Copyright (C) 2026  FixCraft Inc.
 * Licensed under the GNU Affero General Public License v3.0 or later.
 */

#include "config/v1/config.hpp"

#include <array>
#include <cstdlib>
#include <exception>
#include <fstream>
#include <functional>
#include <iostream>
#include <iterator>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>

#include <nlohmann/json.hpp>

namespace {

using Json = nlohmann::json;
using namespace yume::config::v1;

static_assert(!std::is_default_constructible_v<Config>);
static_assert(std::is_copy_constructible_v<Config>);
static_assert(!std::is_copy_assignable_v<Config>);
static_assert(!std::is_move_assignable_v<Config>);
static_assert(std::is_same_v<decltype(std::declval<const Config&>().endpoint()),
                             const Endpoint&>);
static_assert(std::is_same_v<decltype(std::declval<const Config&>().suite()),
                             const Suite&>);
static_assert(
    std::is_same_v<decltype(std::declval<const Config&>().credentials()),
                   const Credentials&>);
static_assert(std::is_same_v<decltype(std::declval<const Config&>().cover()),
                             const Cover&>);
static_assert(
    std::is_same_v<decltype(std::declval<const Config&>().services()),
                   const std::vector<Service>&>);
static_assert(
    std::is_same_v<decltype(std::declval<const Config&>().adapters()),
                   const std::vector<Adapter>&>);
static_assert(std::is_same_v<decltype(std::declval<const Config&>().limits()),
                             const ResourceLimits&>);
static_assert(
    std::is_same_v<decltype(std::declval<const FileReference&>().path()),
                   const std::string&>);

[[noreturn]] void TestFailure(std::string message) {
    throw std::runtime_error(std::move(message));
}

void Check(bool condition, std::string_view message) {
    if (!condition) TestFailure(std::string(message));
}

Json File(std::string path) {
    return Json{{"file", std::move(path)}};
}

Json SuiteDocument() {
    return {
        {"id", "ytp1-tls13-h2"},
        {"secure_channel", "tls13-native"},
        {"front_door", "h2-web"},
        {"carrier", "h2-duplex"},
        {"session", "ytp1-hybrid"},
    };
}

Json LimitsDocument() {
    return {
        {"max_frame_bytes", 262144},
        {"max_streams", 256},
        {"max_queued_bytes", 4194304},
        {"max_pending_opens", 64},
        {"max_rekey_jobs", 4},
        {"max_control_messages", 128},
        {"max_packet_bytes", 65535},
        {"max_packet_batch", 64},
    };
}

Json TunNetworkDocument() {
    return {{"addresses", Json::array({"10.71.0.1/32"})},
            {"routes", Json::array({"10.71.0.2/32"})},
            {"local_networks", Json::array({"10.71.0.1/32"})},
            {"peer_networks", Json::array({"10.71.0.2/32"})},
            {"dns", {{"servers", Json::array()}, {"domains", Json::array()}}}};
}

Json ClientDocument() {
    return {
        {"schema", 1},
        {"role", "client"},
        {"endpoint", {{"host", "origin.example.com"}, {"port", 443}}},
        {"suite", SuiteDocument()},
        {"credentials",
         {
             {"composite_key", File("credentials/client-composite.pem")},
             {"access_psk", File("credentials/client-access.psk")},
             {"admission_key", File("credentials/admission.key")},
             {"server_trust", File("credentials/server-trust.pem")},
             {"server_identity",
              File("credentials/server-composite.pub.pem")},
             {"server_mlkem", File("credentials/server-mlkem.pub")},
         }},
        {"cover", {{"profile", "chrome151-node24-v1"}}},
        {"services",
         Json::array({
             {{"name", "tcp"},
              {"kind", "stream"},
              {"max_concurrent_streams", 256}},
             {{"name", "packet"},
              {"kind", "packet"},
              {"max_concurrent_streams", 256}},
         })},
        {"adapters",
         Json::array({
             {{"kind", "socks5"},
              {"service", "tcp"},
              {"listen_address", "127.0.0.1"},
              {"listen_port", 1080}},
         })},
        {"limits", LimitsDocument()},
    };
}

Json PublicDestinations() {
    return {{"public", true}, {"networks", Json::array()}};
}

Json ServerDocument() {
    return {
        {"schema", 1},
        {"role", "server"},
        {"endpoint",
         {{"listen_addresses", Json::array({"0.0.0.0", "::"})},
          {"port", 443}}},
        {"suite", SuiteDocument()},
        {"credentials",
         {
             {"composite_key", File("credentials/server-composite.pem")},
             {"authorized_keys", File("credentials/authorized-keys.json")},
             {"admin_keys", File("credentials/admin-keys.json")},
             {"tls_certificate", File("credentials/server-tls.pem")},
             {"tls_key", File("credentials/server-tls.key")},
             {"admission_key", File("credentials/admission.key")},
             {"mlkem_key", File("credentials/server-mlkem.key")},
         }},
        {"cover",
         {{"profile", "chrome151-node24-v1"},
          {"root", File("cover-site")}}},
        {"services",
         Json::array({
             {{"name", "tcp"},
              {"kind", "stream"},
              {"max_concurrent_streams", 256}},
             {{"name", "udp"},
              {"kind", "packet"},
              {"max_concurrent_streams", 256}},
             {{"name", "packet"},
              {"kind", "packet"},
              {"max_concurrent_streams", 256}},
         })},
        {"adapters",
         Json::array({
             {{"kind", "direct_tcp"},
              {"service", "tcp"},
              {"destinations", PublicDestinations()}},
             {{"kind", "direct_udp"},
              {"service", "udp"},
              {"destinations", PublicDestinations()}},
         })},
        {"limits", LimitsDocument()},
    };
}

void ExpectError(const Json& document,
                 std::string_view pointer,
                 std::string_view detail = {}) {
    try {
        (void)Parse(document);
    } catch (const ValidationError& error) {
        if (error.json_pointer() != pointer) {
            TestFailure("expected JSON pointer '" + std::string(pointer) +
                        "', got '" + error.json_pointer() + "' (" +
                        error.detail() + ")");
        }
        Check(std::string_view(error.what()).find(
                  "JSON pointer \"" + std::string(pointer) + "\"") !=
                  std::string_view::npos,
              "validation message omitted its JSON pointer");
        if (!detail.empty()) {
            if (error.detail().find(detail) == std::string::npos) {
                TestFailure("error at '" + std::string(pointer) +
                            "' did not contain '" + std::string(detail) +
                            "': " + error.detail());
            }
        }
        return;
    }
    TestFailure("invalid config was accepted at " + std::string(pointer));
}

void ExpectJsonError(std::string_view text,
                     std::string_view pointer,
                     std::string_view detail = {}) {
    try {
        (void)ParseJson(text);
    } catch (const ValidationError& error) {
        if (error.json_pointer() != pointer) {
            TestFailure("expected JSON text pointer '" +
                        std::string(pointer) + "', got '" +
                        error.json_pointer() + "'");
        }
        if (!detail.empty()) {
            if (error.detail().find(detail) == std::string::npos) {
                TestFailure("JSON text error did not contain '" +
                            std::string(detail) + "': " + error.detail());
            }
        }
        return;
    }
    TestFailure("invalid JSON text was accepted");
}

void TestValidDocumentsAndTypedValues() {
    const Config client = Parse(ClientDocument());
    Check(client.schema() == 1 && client.role() == Role::Client,
          "client identity was not retained");
    const auto& client_endpoint = std::get<ClientEndpoint>(client.endpoint());
    Check(client_endpoint.host() == "origin.example.com" &&
              client_endpoint.port() == 443,
          "client endpoint changed");
    Check(client.suite().id() == kSuiteId &&
              client.suite().secure_channel() == kSecureChannelProvider &&
              client.suite().front_door() == kFrontDoorProvider &&
              client.suite().carrier() == kCarrierProvider &&
              client.suite().session() == kSessionComponent,
          "mandatory suite changed");
    const auto& client_credentials =
        std::get<ClientCredentials>(client.credentials());
    Check(client_credentials.access_psk().path() ==
              "credentials/client-access.psk",
          "client credential reference changed");
    Check(client_credentials.server_identity().path() ==
              "credentials/server-composite.pub.pem",
          "server composite trust reference changed");
    Check(std::holds_alternative<ClientCover>(client.cover()),
          "client cover type changed");
    Check(client.services().size() == 2 &&
              client.services().front().max_concurrent_streams() == 256 &&
              client.adapters().size() == 1,
          "client capabilities changed");
    Check(client.limits().max_frame_bytes() == 262144 &&
              client.limits().max_packet_batch() == 64,
          "client limits changed");

    const Config from_text = ParseJson(ClientDocument().dump());
    Check(from_text.role() == Role::Client,
          "ParseJson did not delegate to typed validation");

    const Config server = Parse(ServerDocument());
    Check(server.role() == Role::Server,
          "server role was not retained");
    const auto& server_endpoint = std::get<ServerEndpoint>(server.endpoint());
    Check(server_endpoint.listen_addresses().size() == 2 &&
              server_endpoint.listen_addresses().at(1) == "::",
          "server listen addresses changed");
    Check(std::holds_alternative<ServerCredentials>(server.credentials()) &&
              std::holds_alternative<StaticCover>(server.cover()),
          "server typed variants changed");

    Json reverse = ServerDocument();
    reverse["cover"].erase("root");
    reverse["cover"]["reverse_proxy"] =
        {{"url", "http://[::1]:3000/"}};
    const Config reverse_config = Parse(reverse);
    Check(std::get<ReverseProxyCover>(reverse_config.cover()).url() ==
              "http://[::1]:3000/",
          "reverse proxy URL changed");

    Json embedded = ClientDocument();
    embedded["adapters"] = Json::array();
    Check(Parse(embedded).adapters().empty(),
          "adapter-free embedding config was rejected");

    Json packet = ClientDocument();
    packet["adapters"] = Json::array(
        {{{"kind", "packet"},
          {"service", "packet"},
          {"interface_name", "yume0"},
          {"mtu", 1420}, {"network", TunNetworkDocument()}}});
    Check(std::holds_alternative<PacketAdapter>(
              Parse(packet).adapters().front()),
          "packet adapter was not typed");

    const Config without_udp = Parse(ClientDocument());
    Check(!std::get<Socks5Adapter>(without_udp.adapters().front())
               .udp_service(),
          "a SOCKS5 adapter without udp_service gained one");
    Json udp = ClientDocument();
    udp["adapters"][0]["udp_service"] = "packet";
    const Config udp_config = Parse(udp);
    const auto& socks = std::get<Socks5Adapter>(udp_config.adapters().front());
    Check(socks.udp_service() && *socks.udp_service() == "packet",
          "SOCKS5 udp_service was not retained");
    // UDP ASSOCIATE needs a declared packet service.
    udp["adapters"][0]["udp_service"] = "tcp";
    ExpectError(udp, "/adapters/0/udp_service");
    udp["adapters"][0]["udp_service"] = "missing";
    ExpectError(udp, "/adapters/0/udp_service");
    udp["adapters"][0]["udp_service"] = 7;
    ExpectError(udp, "/adapters/0/udp_service");
}

void TestTopLevelClosureAndVersion() {
    Json document = ClientDocument();
    document["~bad/key"] = true;
    ExpectError(document, "/~0bad~1key", "unknown key");

    document = ClientDocument();
    document["zzz"] = true;
    ExpectError(document, "/zzz", "unknown key");
    // A document written for another schema or program is refused by its role
    // and schema, whatever other keys it holds.
    document["schema"] = "wrong";
    ExpectError(document, "/schema", "integer");
    document["role"] = "peer";
    ExpectError(document, "/role", "client");
    document.erase("role");
    ExpectError(document, "/role", "required key");

    constexpr std::array<std::string_view, 9> required{{
        "schema", "role", "endpoint", "suite", "credentials", "cover",
        "services", "adapters", "limits"}};
    for (const auto key : required) {
        document = ClientDocument();
        document.erase(key);
        ExpectError(document, "/" + std::string(key), "required key");
    }

    document = ClientDocument();
    document["schema"] = 0;
    ExpectError(document, "/schema", "1..1");
    document["schema"] = 2;
    ExpectError(document, "/schema", "1..1");
    document["schema"] = 1.0;
    ExpectError(document, "/schema", "integer");
    document["schema"] = "1";
    ExpectError(document, "/schema", "integer");

    document = ClientDocument();
    document["role"] = "peer";
    ExpectError(document, "/role", "client");
    document["role"] = 1;
    ExpectError(document, "/role", "string");
    ExpectError(Json::array(), "", "object");
}

void TestAliasesAreRejected() {
    constexpr std::array<std::string_view, 14> old_top_level_keys{{
        "server",
        "port",
        "identity",
        "listen_port",
        "tls_backend",
        "tls_helper_path",
        "security_mode",
        "security_custom",
        "inner_crypto",
        "inner_psk_file",
        "obfs_secret",
        "obfs_secret_file",
        "rekey_window",
        "real_backend",
    }};
    for (const auto key : old_top_level_keys) {
        Json document = ClientDocument();
        document[key] = true;
        ExpectError(document, "/" + std::string(key), "unknown key");
    }

    Json document = ClientDocument();
    document["endpoint"]["server"] = "origin.example.com";
    ExpectError(document, "/endpoint/server", "unknown key");
    document = ClientDocument();
    document["suite"]["backend"] = "native";
    ExpectError(document, "/suite/backend", "unknown key");
    document = ClientDocument();
    document["credentials"]["identity"] = File("identity.pem");
    ExpectError(document, "/credentials/identity", "unknown key");
    document = ClientDocument();
    document["cover"]["transport_profile"] = "chrome151-node24-v1";
    ExpectError(document, "/cover/transport_profile", "unknown key");
    document = ClientDocument();
    document["services"][0]["proto"] = "tcp";
    ExpectError(document, "/services/0/proto", "unknown key");
    document = ClientDocument();
    document["adapters"][0]["bind"] = "127.0.0.1:1080";
    ExpectError(document, "/adapters/0/bind", "unknown key");
    document = ClientDocument();
    document["limits"]["max_sessions"] = 256;
    ExpectError(document, "/limits/max_sessions", "unknown key");
}

void TestEndpointValidation() {
    Json document = ClientDocument();
    document["endpoint"]["legacy_server"] = "example.com";
    ExpectError(document, "/endpoint/legacy_server", "unknown key");
    document = ClientDocument();
    document["endpoint"].erase("host");
    ExpectError(document, "/endpoint/host", "required key");
    document = ClientDocument();
    document["endpoint"]["host"] = "999.999.999.999";
    ExpectError(document, "/endpoint/host");
    document["endpoint"]["host"] = "bad host";
    ExpectError(document, "/endpoint/host");
    // The system resolver reads a leading zero as octal, so 010.0.0.1 would
    // reach 8.0.0.1. Neither a host nor an embedded IPv4 tail may have one.
    for (const char* host : {"010.0.0.1", "192.0.2.010", "::ffff:192.0.2.01",
                             "0x7f.0.0.1", "0x7f.1"}) {
        document["endpoint"]["host"] = host;
        ExpectError(document, "/endpoint/host");
    }
    document["endpoint"]["host"] = "192.0.2.10";
    Check(Parse(document).role() == Role::Client,
          "valid client IPv4 host was rejected");
    for (const char* host : {"2001:db8::1", "::1", "::ffff:192.0.2.1"}) {
        document["endpoint"]["host"] = host;
        ExpectError(document, "/endpoint/host", "endpoint.connect_address");
    }
    document["endpoint"]["host"] = "example.com";
    document["endpoint"]["connect_address"] = "2001:db8::1";
    Check(Parse(document).role() == Role::Client,
          "DNS host with IPv6 connection address was rejected");
    document["endpoint"]["port"] = 0;
    ExpectError(document, "/endpoint/port");
    document["endpoint"]["port"] = 65536;
    ExpectError(document, "/endpoint/port");
    document["endpoint"]["port"] = "443";
    ExpectError(document, "/endpoint/port", "integer");

    document = ServerDocument();
    document["endpoint"]["host"] = "example.com";
    ExpectError(document, "/endpoint/host", "unknown key");
    document = ServerDocument();
    document["endpoint"]["listen_addresses"] = Json::array();
    ExpectError(document, "/endpoint/listen_addresses", "1..16");
    document["endpoint"]["listen_addresses"] = Json::array({"localhost"});
    ExpectError(document, "/endpoint/listen_addresses/0", "IP literal");
    document["endpoint"]["listen_addresses"] =
        Json::array({"127.0.0.1", "127.0.0.1"});
    ExpectError(document, "/endpoint/listen_addresses/1", "duplicate");
    document["endpoint"]["listen_addresses"] = Json::array({1});
    ExpectError(document, "/endpoint/listen_addresses/0", "string");
    document["endpoint"]["listen_addresses"] =
        Json::array({"2001:db8::1", "127.0.0.1"});
    Check(Parse(document).role() == Role::Server,
          "valid server IP literals were rejected");

    // event_loops: a server's own choice, 1 to 64, absent by default.
    document = ServerDocument();
    Check(!std::get<ServerEndpoint>(Parse(document).endpoint()).event_loops(),
          "event_loops appeared unasked");
    for (const std::uint32_t loops : {1U, 4U, kMaxEventLoops}) {
        document["endpoint"]["event_loops"] = loops;
        const auto parsed = Parse(document);
        Check(
            std::get<ServerEndpoint>(parsed.endpoint()).event_loops() == loops,
            "a valid event_loops was not kept");
    }
    document["endpoint"]["event_loops"] = 0;
    ExpectError(document, "/endpoint/event_loops");
    document["endpoint"]["event_loops"] = kMaxEventLoops + 1U;
    ExpectError(document, "/endpoint/event_loops");
    document["endpoint"]["event_loops"] = "4";
    ExpectError(document, "/endpoint/event_loops", "integer");
    // A circuit relays cells between sessions and a packet adapter serves
    // one device to one session, so both stay on one loop.
    document = ServerDocument();
    document["endpoint"]["event_loops"] = 2;
    document["adapters"].push_back({{"kind", "packet"},
                                    {"service", "packet"},
                                    {"interface_name", "yume0"},
                                    {"mtu", 1420},
                                    {"network", TunNetworkDocument()}});
    ExpectError(document, "/endpoint/event_loops", "packet adapter");
    document["endpoint"]["event_loops"] = 1;
    Check(Parse(document).role() == Role::Server,
          "one loop was refused with a packet adapter");
    document = ClientDocument();
    document["endpoint"]["event_loops"] = 2;
    ExpectError(document, "/endpoint/event_loops", "unknown key");

    document = ClientDocument();
    document["endpoint"] = 1;
    ExpectError(document, "/endpoint", "object");
}

void TestClientConnectAddress() {
    Json document = ClientDocument();
    Check(!std::get<ClientEndpoint>(Parse(document).endpoint())
               .connect_address()
               .has_value(),
          "connect_address appeared without configuration");
    for (const char* address : {"10.77.77.1", "::1"}) {
        document["endpoint"]["connect_address"] = address;
        Check(std::get<ClientEndpoint>(Parse(document).endpoint())
                      .connect_address() == std::optional<std::string>(address),
              "connect_address was not retained");
    }
    document["endpoint"]["connect_address"] = "server.example.test";
    ExpectError(document, "/endpoint/connect_address", "IP literal");
    document["endpoint"]["connect_address"] = "10.077.77.1";
    ExpectError(document, "/endpoint/connect_address", "IP literal");
    document["endpoint"]["connect_address"] = 10;
    ExpectError(document, "/endpoint/connect_address", "string");
    document = ServerDocument();
    document["endpoint"]["connect_address"] = "10.77.77.1";
    ExpectError(document, "/endpoint/connect_address", "unknown key");
}

// A client may reach its server through a SOCKS5 proxy at a numeric address,
// with an optional protected credentials file.
void TestClientSocks5Proxy() {
    Json document = ClientDocument();
    Check(!std::get<ClientEndpoint>(Parse(document).endpoint()).socks5_proxy(),
          "a SOCKS5 proxy appeared without configuration");
    document["endpoint"]["socks5_proxy"] = {{"address", "127.0.0.1"}, {"port", 1080}};
    const Config parsed = Parse(document);
    const auto& plain = std::get<ClientEndpoint>(parsed.endpoint()).socks5_proxy();
    Check(plain && plain->address() == "127.0.0.1" && plain->port() == 1080 &&
              !plain->credentials(),
          "a SOCKS5 proxy without credentials was not retained");
    document["endpoint"]["socks5_proxy"]["address"] = "fd00::10";
    document["endpoint"]["socks5_proxy"]["credentials"] = {{"file", "socks5-proxy"}};
    const Config with_credentials = Parse(document);
    const auto& secured = std::get<ClientEndpoint>(with_credentials.endpoint()).socks5_proxy();
    Check(secured && secured->address() == "fd00::10" && secured->credentials() &&
              secured->credentials()->path() == "socks5-proxy",
          "SOCKS5 proxy credentials were not retained");
    // The client's own connection goes to the proxy, then to connect_address,
    // then to host.
    Check(std::get<ClientEndpoint>(with_credentials.endpoint()).first_hop() == "fd00::10",
          "the first hop is not the proxy");
    Json direct = ClientDocument();
    const Config by_host = Parse(direct);
    Check(std::get<ClientEndpoint>(by_host.endpoint()).first_hop() ==
              std::get<ClientEndpoint>(by_host.endpoint()).host(),
          "the first hop is not the host");
    direct["endpoint"]["connect_address"] = "10.77.77.1";
    const Config by_address = Parse(direct);
    Check(std::get<ClientEndpoint>(by_address.endpoint()).first_hop() == "10.77.77.1",
          "the first hop is not connect_address");
    direct["endpoint"]["socks5_proxy"] = {{"address", "192.0.2.5"}, {"port", 1080}};
    const Config by_proxy = Parse(direct);
    Check(std::get<ClientEndpoint>(by_proxy.endpoint()).first_hop() == "192.0.2.5",
          "connect_address took the proxy's place as the first hop");

    const auto with_proxy = [](Json proxy) {
        Json changed = ClientDocument();
        changed["endpoint"]["socks5_proxy"] = std::move(proxy);
        return changed;
    };
    const std::string pointer = "/endpoint/socks5_proxy";
    ExpectError(with_proxy("127.0.0.1:1080"), pointer, "object");
    ExpectError(with_proxy({{"port", 1080}}), pointer + "/address", "required key");
    ExpectError(with_proxy({{"address", "127.0.0.1"}}), pointer + "/port", "required key");
    ExpectError(with_proxy({{"address", "proxy.example.test"}, {"port", 1080}}), pointer + "/address",
                "IP literal");
    ExpectError(with_proxy({{"address", "127.0.0.1"}, {"port", 0}}), pointer + "/port", "");
    ExpectError(with_proxy({{"address", "127.0.0.1"}, {"port", 1080}, {"user", "x"}}), pointer + "/user",
                "unknown key");
    ExpectError(with_proxy({{"address", "127.0.0.1"}, {"port", 1080}, {"credentials", "socks5-proxy"}}),
                pointer + "/credentials", "object");
    ExpectError(with_proxy({{"address", "127.0.0.1"}, {"port", 1080},
                            {"credentials", {{"file", "../socks5-proxy"}}}}),
                pointer + "/credentials/file", "parent traversal");
    document = ServerDocument();
    document["endpoint"]["socks5_proxy"] = {{"address", "127.0.0.1"}, {"port", 1080}};
    ExpectError(document, pointer, "unknown key");
}

void ExpectRunError(const Json& document, const RunSettings& run,
                    std::string_view pointer, std::string_view detail) {
    try {
        (void)ParseJson(document.dump(), run);
    } catch (const ValidationError& error) {
        if (error.json_pointer() != pointer ||
            error.detail().find(detail) == std::string::npos) {
            TestFailure("expected a run setting error at '" +
                        std::string(pointer) + "', got '" +
                        error.json_pointer() + "': " + error.detail());
        }
        return;
    }
    TestFailure("an invalid run setting was accepted at " +
                std::string(pointer));
}

// Command-line values replace one key each before validation, fail at that
// key's pointer with a note, and leave the file's own first error and a
// server document alone.
void TestRunSettings() {
    RunSettings run;
    run.connect_address = "192.0.2.7";
    run.socks5_listen_address = "::1";
    run.socks5_listen_port = "1081";
    const Config config = ParseJson(ClientDocument().dump(), run);
    Check(std::get<ClientEndpoint>(config.endpoint()).connect_address() ==
              std::optional<std::string>("192.0.2.7"),
          "the connect address run setting was not applied");
    const auto& socks5 = std::get<Socks5Adapter>(config.adapters().at(0));
    Check(socks5.listen_address() == "::1" && socks5.listen_port() == 1081,
          "the SOCKS5 run settings were not applied");
    Check(
        !std::get<ClientEndpoint>(ParseJson(ClientDocument().dump()).endpoint())
             .connect_address(),
        "a run setting applied without a value");

    RunSettings host;
    host.connect_address = "origin.example.com";
    ExpectRunError(ClientDocument(), host, "/endpoint/connect_address",
                   "IP literal (set on the command line)");
    RunSettings wildcard;
    wildcard.socks5_listen_address = "0.0.0.0";
    ExpectRunError(ClientDocument(), wildcard, "/adapters/0/listen_address",
                   "127.0.0.1 or ::1 (set on the command line)");
    for (const char* port :
         {"0", "65536", "99999", "http", "", "1080x", "123456"}) {
        RunSettings bad;
        bad.socks5_listen_port = port;
        ExpectRunError(ClientDocument(), bad, "/adapters/0/listen_port",
                       "(set on the command line)");
    }

    RunSettings port;
    port.socks5_listen_port = "1081";
    Json none = ClientDocument();
    none["adapters"] = Json::array();
    ExpectRunError(none, port, "/adapters", "needs a socks5 adapter");
    Json two = ClientDocument();
    two["adapters"].push_back({{"kind", "socks5"},
                               {"service", "tcp"},
                               {"listen_address", "127.0.0.1"},
                               {"listen_port", 1082}});
    ExpectRunError(two, port, "/adapters", "exactly one socks5 adapter");
    two["schema"] = 2;
    ExpectRunError(two, port, "/schema", "");
    Json misspelled = ClientDocument();
    misspelled["endpoint"]["hots"] = "origin.example.com";
    ExpectRunError(misspelled, host, "/endpoint/hots", "unknown key");

    // The control socket setting adds the control object or replaces the
    // file's, and its path meets the file's rules.
    RunSettings control;
    control.control_socket = "/run/user/1000/yume/work.sock";
    const Config added = ParseJson(ClientDocument().dump(), control);
    Check(added.control() &&
              added.control()->socket_path == "/run/user/1000/yume/work.sock",
          "the control socket run setting was not applied");
    Json with_control = ClientDocument();
    with_control["control"] = {{"socket", "/run/user/1000/yume/file.sock"}};
    Check(ParseJson(with_control.dump(), control).control()->socket_path ==
                  "/run/user/1000/yume/work.sock" &&
              ParseJson(with_control.dump()).control()->socket_path ==
                  "/run/user/1000/yume/file.sock",
          "the control socket run setting did not replace the file's");
    for (const char* path : {"relative.sock", "/run/../x.sock", ""}) {
        RunSettings bad;
        bad.control_socket = path;
        ExpectRunError(ClientDocument(), bad, "/control/socket",
                       "(set on the command line)");
    }

    RunSettings everything = run;
    everything.control_socket = "/run/user/1000/yume/work.sock";
    const Config server = ParseJson(ServerDocument().dump(), everything);
    Check(server.role() == Role::Server && !server.control(),
          "run settings changed a server document");
}

void TestMandatorySuite() {
    constexpr std::array<std::pair<std::string_view, std::string_view>, 5>
        fields{{
            {"id", "ytp1-tls13-h2"},
            {"secure_channel", "tls13-native"},
            {"front_door", "h2-web"},
            {"carrier", "h2-duplex"},
            {"session", "ytp1-hybrid"},
        }};
    for (const auto& [key, required] : fields) {
        Json document = ClientDocument();
        document["suite"].erase(key);
        ExpectError(document, "/suite/" + std::string(key), "required key");

        document = ClientDocument();
        document["suite"][key] = "fallback-provider";
        ExpectError(document, "/suite/" + std::string(key), required);

        document["suite"][key] = 1;
        ExpectError(document, "/suite/" + std::string(key), "string");
    }
    Json document = ClientDocument();
    document["suite"]["fallback"] = "legacy";
    ExpectError(document, "/suite/fallback", "unknown key");
    document = ClientDocument();
    document["suite"] = Json::array();
    ExpectError(document, "/suite", "object");
}

void TestCredentialReferences() {
    constexpr std::array<std::string_view, 6> client_keys{{
        "composite_key", "access_psk", "admission_key", "server_trust",
        "server_identity", "server_mlkem"}};
    for (const auto key : client_keys) {
        Json document = ClientDocument();
        document["credentials"].erase(key);
        ExpectError(document, "/credentials/" + std::string(key),
                    "required key");
    }
    constexpr std::array<std::string_view, 7> server_keys{{
        "composite_key", "authorized_keys", "admin_keys", "tls_certificate",
        "tls_key", "admission_key", "mlkem_key"}};
    for (const auto key : server_keys) {
        Json document = ServerDocument();
        document["credentials"].erase(key);
        ExpectError(document, "/credentials/" + std::string(key),
                    "required key");
    }

    Json document = ClientDocument();
    document["credentials"]["tls_key"] = File("private.pem");
    ExpectError(document, "/credentials/tls_key", "unknown key");
    document = ServerDocument();
    document["credentials"]["access_psk"] = File("secret.psk");
    ExpectError(document, "/credentials/access_psk", "unknown key");

    // The traffic store and the second-factor store must stay physically
    // separate; collapsing them is how an admin factor gets granted by
    // accident to an ordinary key.
    document = ServerDocument();
    document["credentials"]["admin_keys"] =
        document["credentials"]["authorized_keys"];
    ExpectError(document, "/credentials/admin_keys",
                "different file from authorized_keys");

    document = ClientDocument();
    document["credentials"]["access_psk"] =
        std::string(64, 'a');
    ExpectError(document, "/credentials/access_psk", "object");
    document["credentials"]["access_psk"] =
        {{"inline", std::string(64, 'a')}};
    ExpectError(document, "/credentials/access_psk/inline", "unknown key");
    document["credentials"]["access_psk"] =
        File(std::string(64, 'a'));
    ExpectError(document, "/credentials/access_psk/file", "inline");

    constexpr std::array<std::pair<std::string_view, std::string_view>, 7>
        unsafe_paths{{
            {"", "empty"},
            {" credentials/key", "whitespace"},
            {"credentials/key\n", "control"},
            {"~/credentials/key", "home"},
            {"secret://credential", "URI"},
            {"credentials/../key", "traversal"},
            {"-----BEGIN PRIVATE KEY-----", "inline"},
        }};
    for (const auto& [path, reason] : unsafe_paths) {
        document = ClientDocument();
        document["credentials"]["composite_key"] = File(std::string(path));
        ExpectError(document, "/credentials/composite_key/file", reason);
    }
    document = ClientDocument();
    document["credentials"]["composite_key"] =
        File(std::string(kMaxFileReferenceBytes + 1, 'p'));
    ExpectError(document, "/credentials/composite_key/file", "4096");
    document = ClientDocument();
    document["credentials"]["composite_key"] = {{"file", 1}};
    ExpectError(document, "/credentials/composite_key/file", "string");
    document = ClientDocument();
    document["credentials"] = "credentials";
    ExpectError(document, "/credentials", "object");
}

void TestCoverValidation() {
    Json document = ClientDocument();
    document["cover"]["root"] = File("cover-site");
    ExpectError(document, "/cover/root", "unknown key");
    document = ClientDocument();
    document["cover"]["profile"] = "bad profile";
    ExpectError(document, "/cover/profile", "profile identifier");
    document["cover"]["profile"] = 1;
    ExpectError(document, "/cover/profile", "string");
    document = ClientDocument();
    document["cover"]["profile"] = "firefox-unqualified-v1";
    ExpectError(document, "/cover/profile", "not qualified by this build");
    document = ServerDocument();
    document["cover"]["profile"] = "firefox-unqualified-v1";
    ExpectError(document, "/cover/profile", "not qualified by this build");

    document = ServerDocument();
    document["cover"].erase("root");
    ExpectError(document, "/cover", "exactly one");
    document = ServerDocument();
    document["cover"]["reverse_proxy"] =
        {{"url", "http://127.0.0.1:3000"}};
    ExpectError(document, "/cover/reverse_proxy", "cannot be combined");

    document = ServerDocument();
    document["cover"].erase("root");
    document["cover"]["reverse_proxy"] =
        {{"url", "http://192.0.2.1:3000"}};
    ExpectError(document, "/cover/reverse_proxy/url", "127.0.0.1");
    document["cover"]["reverse_proxy"] =
        {{"url", "https://127.0.0.1:3000"}};
    ExpectError(document, "/cover/reverse_proxy/url");
    document["cover"]["reverse_proxy"] =
        {{"url", "http://127.0.0.1:0"}};
    ExpectError(document, "/cover/reverse_proxy/url");
    document["cover"]["reverse_proxy"] =
        {{"url", "http://127.0.0.1:3000"}, {"fallback", true}};
    ExpectError(document, "/cover/reverse_proxy/fallback", "unknown key");
    document["cover"]["reverse_proxy"] = "http://127.0.0.1:3000";
    ExpectError(document, "/cover/reverse_proxy", "object");

    document = ServerDocument();
    document["cover"]["root"] = {{"inline", "<html>secret</html>"}};
    ExpectError(document, "/cover/root/inline", "unknown key");
    document = ServerDocument();
    document["cover"] = Json::array();
    ExpectError(document, "/cover", "object");
}

void TestServiceValidation() {
    Json document = ClientDocument();
    document["services"] = Json::array();
    ExpectError(document, "/services", "1..64");
    document["services"] = "tcp";
    ExpectError(document, "/services", "array");

    document = ClientDocument();
    document["services"][0]["fallback"] = true;
    ExpectError(document, "/services/0/fallback", "unknown key");
    document = ClientDocument();
    document["services"][0].erase("name");
    ExpectError(document, "/services/0/name", "required key");
    document = ClientDocument();
    document["services"][0]["name"] = "bad/service";
    ExpectError(document, "/services/0/name");
    document["services"][0]["name"] = "Bad.Service";
    ExpectError(document, "/services/0/name", "lowercase ASCII");
    document["services"][0]["name"] = "bad.-segment";
    ExpectError(document, "/services/0/name", "namespace segments");
    document["services"][0]["name"] = std::string(129, 'a');
    ExpectError(document, "/services/0/name", "128");
    document["services"][0]["name"] = std::string(128, 'a');
    document["adapters"][0]["service"] = std::string(128, 'a');
    Check(Parse(document).services().front().name().size() == 128,
          "the maximum canonical service name was rejected");
    document["services"][0]["name"] = 1;
    ExpectError(document, "/services/0/name", "string");
    document = ClientDocument();
    document["services"][0]["kind"] = "datagram";
    ExpectError(document, "/services/0/kind");
    document["services"][0]["kind"] = 1;
    ExpectError(document, "/services/0/kind", "string");
    document = ClientDocument();
    document["services"][0].erase("max_concurrent_streams");
    ExpectError(document, "/services/0/max_concurrent_streams", "required key");
    document = ClientDocument();
    document["services"][0]["max_concurrent_streams"] = 0;
    ExpectError(document, "/services/0/max_concurrent_streams", "1..65535");
    document["services"][0]["max_concurrent_streams"] = 65536;
    ExpectError(document, "/services/0/max_concurrent_streams", "1..65535");
    document["services"][0]["max_concurrent_streams"] = "256";
    ExpectError(document, "/services/0/max_concurrent_streams", "integer");
    document = ClientDocument();
    document["services"].push_back(document["services"][0]);
    ExpectError(document, "/services/2/name", "duplicate");
    document = ClientDocument();
    document["services"].push_back(
        {{"name", "tcp"},
         {"kind", "packet"},
         {"max_concurrent_streams", 32}});
    Check(Parse(document).services().size() == 3,
          "the same service name with a distinct kind was rejected");

    document = ClientDocument();
    document["services"] = Json::array();
    for (std::size_t index = 0; index < kMaxServices + 1; ++index) {
        document["services"].push_back(
            {{"name", "svc" + std::to_string(index)},
             {"kind", "stream"},
             {"max_concurrent_streams", 1}});
    }
    ExpectError(document, "/services", "64");
}

void TestAdapterValidation() {
    Json document = ClientDocument();
    document["adapters"] = "socks5";
    ExpectError(document, "/adapters", "array");
    document = ClientDocument();
    document["adapters"][0]["fallback"] = "legacy";
    ExpectError(document, "/adapters/0/fallback", "unknown key");
    document = ClientDocument();
    document["adapters"][0].erase("kind");
    ExpectError(document, "/adapters/0/kind", "required key");
    document = ClientDocument();
    document["adapters"][0]["kind"] = "http_proxy";
    ExpectError(document, "/adapters/0/kind");
    document["adapters"][0]["kind"] = 1;
    ExpectError(document, "/adapters/0/kind", "string");

    document = ServerDocument();
    document["adapters"] = ClientDocument()["adapters"];
    ExpectError(document, "/adapters/0/kind", "client-only");
    document = ClientDocument();
    document["adapters"] =
        Json::array({{{"kind", "direct_tcp"},
                      {"service", "tcp"},
                      {"destinations", PublicDestinations()}}});
    ExpectError(document, "/adapters/0/kind", "server-only");

    document = ClientDocument();
    document["adapters"][0]["listen_address"] = "0.0.0.0";
    ExpectError(document, "/adapters/0/listen_address", "127.0.0.1");
    document = ClientDocument();
    document["adapters"][0]["listen_port"] = 0;
    ExpectError(document, "/adapters/0/listen_port");
    document = ClientDocument();
    document["adapters"][0]["service"] = "missing";
    ExpectError(document, "/adapters/0/service", "undeclared");
    document["adapters"][0]["service"] = "packet";
    ExpectError(document, "/adapters/0/service", "stream service");

    document = ClientDocument();
    document["adapters"] = Json::array(
        {{{"kind", "packet"},
          {"service", "packet"},
          {"interface_name", "bad/interface"},
          {"mtu", 1420}, {"network", TunNetworkDocument()}}});
    ExpectError(document, "/adapters/0/interface_name");
    document["adapters"][0]["interface_name"] = "yume0";
    document["adapters"][0]["mtu"] = 575;
    ExpectError(document, "/adapters/0/mtu");
    document["adapters"][0]["mtu"] = 70000;
    ExpectError(document, "/adapters/0/mtu");
    document["adapters"][0]["mtu"] = 2000;
    document["limits"]["max_packet_bytes"] = 1500;
    ExpectError(document, "/adapters/0/mtu", "max_packet_bytes");

    document = ServerDocument();
    document["adapters"][1]["service"] = "tcp";
    ExpectError(document, "/adapters/1/service", "packet service");
    document = ServerDocument();
    document["adapters"].push_back(document["adapters"][0]);
    ExpectError(document, "/adapters/2/service", "duplicate");

    document = ServerDocument();
    document["services"].push_back(
        {{"name", "admin"},
         {"kind", "stream"},
         {"max_concurrent_streams", 8}});
    document["adapters"].push_back(
        {{"kind", "direct_tcp"},
         {"service", "admin"},
         {"destinations", PublicDestinations()}});
    Check(Parse(document).adapters().size() == 3,
          "distinct direct adapters of the same kind were rejected");

    document = ClientDocument();
    document["services"].push_back(
        {{"name", "admin"},
         {"kind", "stream"},
         {"max_concurrent_streams", 8}});
    document["adapters"].push_back(
        {{"kind", "socks5"},
         {"service", "admin"},
         {"listen_address", "127.0.0.1"},
         {"listen_port", 1081}});
    Check(Parse(document).adapters().size() == 2,
          "distinct SOCKS5 adapters were rejected");
    document["adapters"][1]["listen_port"] = 1080;
    ExpectError(document, "/adapters/1/listen_port", "duplicate");

    document = ClientDocument();
    document["adapters"] = Json::array({
        {{"kind", "packet"},
         {"service", "packet"},
         {"interface_name", "yume0"},
         {"mtu", 1420}, {"network", TunNetworkDocument()}},
        {{"kind", "packet"},
         {"service", "packet"},
         {"interface_name", "yume0"},
         {"mtu", 1420}, {"network", TunNetworkDocument()}},
    });
    ExpectError(document, "/adapters/1/interface_name", "duplicate");

    document = ClientDocument();
    document["adapters"] = Json::array();
    for (std::size_t index = 0; index < kMaxAdapters + 1; ++index) {
        document["adapters"].push_back(Json::object());
    }
    ExpectError(document, "/adapters", "16");
}

void TestDirectAdapterDestinations() {
    Json document = ServerDocument();
    document["adapters"][0].erase("destinations");
    ExpectError(document, "/adapters/0/destinations", "required key");
    document = ServerDocument();
    document["adapters"][0]["destinations"] = true;
    ExpectError(document, "/adapters/0/destinations", "object");
    document = ServerDocument();
    document["adapters"][0]["destinations"]["hosts"] = Json::array();
    ExpectError(document, "/adapters/0/destinations/hosts", "unknown key");
    document = ServerDocument();
    document["adapters"][0]["destinations"]["public"] = 1;
    ExpectError(document, "/adapters/0/destinations/public", "boolean");
    document = ServerDocument();
    document["adapters"][0]["destinations"]["networks"] = "10.0.0.0/8";
    ExpectError(document, "/adapters/0/destinations/networks", "array");
    document = ServerDocument();
    document["adapters"][0]["destinations"]["public"] = false;
    ExpectError(document, "/adapters/0/destinations", "at least one network");

    for (const char* text : {"10.0.0.1/8", "2001:DB8::/32", "localhost/32",
                             "::ffff:10.0.0.0/104"}) {
        document = ServerDocument();
        document["adapters"][1]["destinations"]["networks"] =
            Json::array({"192.168.0.0/16", text});
        ExpectError(document, "/adapters/1/destinations/networks/1", "canonical");
    }
    document = ServerDocument();
    document["adapters"][0]["destinations"]["networks"] = Json::array({1});
    ExpectError(document, "/adapters/0/destinations/networks/0", "string");
    for (const char* text : {"0.0.0.0/8", "224.0.0.0/4", "255.255.255.255/32",
                             "::/128", "ff02::1/128", "::ffff:0:0/96",
                             "::ffff:a00:0/120"}) {
        document = ServerDocument();
        document["adapters"][0]["destinations"]["networks"] = Json::array({text});
        ExpectError(document, "/adapters/0/destinations/networks/0", "never");
    }
    document = ServerDocument();
    document["adapters"][0]["destinations"]["networks"] =
        Json::array({"10.0.0.0/8", "10.0.0.0/8"});
    ExpectError(document, "/adapters/0/destinations/networks/1", "duplicate");
    document = ServerDocument();
    for (std::size_t index = 0; index <= kMaxDestinationNetworks; ++index) {
        document["adapters"][0]["destinations"]["networks"].push_back(
            "10." + std::to_string(index) + ".0.0/16");
    }
    ExpectError(document, "/adapters/0/destinations/networks", "64");

    document = ServerDocument();
    document["adapters"][0]["destinations"] = {
        {"public", false},
        {"networks", Json::array({"127.0.0.1/32", "fd00::/8", "0.0.0.0/7"})}};
    const Config parsed = Parse(document);
    const auto* tcp = std::get_if<DirectTcpAdapter>(&parsed.adapters()[0]);
    Check(tcp != nullptr && !tcp->destinations().public_addresses() &&
              tcp->destinations().networks().size() == 3,
          "direct TCP destinations were not retained");
    Check(tcp->destinations().networks()[1] ==
              *yume::common::parse_canonical_ip_network("fd00::/8"),
          "IPv6 destination network changed");
    const auto* udp = std::get_if<DirectUdpAdapter>(&parsed.adapters()[1]);
    Check(udp != nullptr && udp->destinations().public_addresses() &&
              udp->destinations().networks().empty(),
          "direct UDP destinations were not retained");
}

// Egress list files and the country database are references. The runtime
// reads them, so the parser checks only their shape.
void TestDestinationLists() {
    const Json deny = {{"action", "deny"}, {"format", "vpdb"}, {"file", "lists/vpn_db.bin"}};
    const auto with_lists = [](Json lists) {
        Json document = ServerDocument();
        document["adapters"][0]["destinations"]["lists"] = std::move(lists);
        return document;
    };
    const auto with_item = [&](const std::function<void(Json&)>& change) {
        Json item = deny;
        change(item);
        return with_lists(Json::array({item}));
    };
    const std::string item = "/adapters/0/destinations/lists/0";
    ExpectError(with_lists(true), "/adapters/0/destinations/lists", "array");
    ExpectError(with_lists(Json::array({"lists/vpn_db.bin"})), item, "object");
    ExpectError(with_item([](Json& entry) { entry["action"] = "block"; }), item + "/action",
                "'allow' or 'deny'");
    ExpectError(with_item([](Json& entry) { entry["action"] = "Deny"; }), item + "/action",
                "'allow' or 'deny'");
    ExpectError(with_item([](Json& entry) { entry["format"] = "tar.xz"; }), item + "/format",
                "'json' or 'vpdb'");
    ExpectError(with_item([](Json& entry) { entry.erase("format"); }), item + "/format",
                "required key");
    ExpectError(with_item([](Json& entry) { entry["path"] = "x"; }), item + "/path", "unknown key");
    ExpectError(with_item([](Json& entry) { entry["file"] = 7; }), item + "/file", "string");
    ExpectError(with_item([](Json& entry) { entry["file"] = "../vpn_db.bin"; }), item + "/file",
                "parent traversal");
    ExpectError(with_item([](Json& entry) { entry["file"] = "https://example.net/list.json"; }),
                item + "/file", "URI");
    ExpectError(with_lists(Json::array({deny, deny})), "/adapters/0/destinations/lists/1/file",
                "duplicate list file");
    Json many = Json::array();
    for (std::size_t index = 0; index <= kMaxDestinationLists; ++index) {
        Json entry = deny;
        entry["file"] = "lists/" + std::to_string(index) + ".bin";
        many.push_back(entry);
    }
    ExpectError(with_lists(many), "/adapters/0/destinations/lists", "16");

    const Json database = {{"file", "GeoLite2-Country.mmdb"}};
    Json document = ServerDocument();
    document["adapters"][0]["destinations"]["country_database"] = database;
    ExpectError(document, "/adapters/0/destinations/country_database", "needs a list");
    document = with_lists(Json::array());
    document["adapters"][0]["destinations"]["country_database"] = database;
    ExpectError(document, "/adapters/0/destinations/country_database", "needs a list");
    document = with_lists(Json::array({deny}));
    document["adapters"][0]["destinations"]["country_database"] = {{"path", "x"}};
    ExpectError(document, "/adapters/0/destinations/country_database/path", "unknown key");
    document = with_lists(Json::array({deny}));
    document["adapters"][0]["destinations"]["country_database"] = "GeoLite2-Country.mmdb";
    ExpectError(document, "/adapters/0/destinations/country_database", "object");

    document = with_lists(Json::array(
        {deny, {{"action", "allow"}, {"format", "json"}, {"file", "/etc/yume/allow.json"}}}));
    document["adapters"][0]["destinations"]["country_database"] = database;
    const Config parsed = Parse(document);
    const auto* tcp = std::get_if<DirectTcpAdapter>(&parsed.adapters()[0]);
    Check(tcp != nullptr && tcp->destinations().lists().size() == 2,
          "egress lists were not retained");
    const auto& lists = tcp->destinations().lists();
    Check(lists[0].action() == DestinationListAction::Deny &&
              lists[0].format() == DestinationListFormat::Vpdb &&
              lists[0].file().path() == "lists/vpn_db.bin",
          "the first egress list changed");
    Check(lists[1].action() == DestinationListAction::Allow &&
              lists[1].format() == DestinationListFormat::Json &&
              lists[1].file().path() == "/etc/yume/allow.json",
          "the second egress list changed");
    Check(tcp->destinations().country_database() &&
              tcp->destinations().country_database()->path() == "GeoLite2-Country.mmdb",
          "the country database reference was not retained");
    const Config plain = Parse(ServerDocument());
    const auto* bare = std::get_if<DirectTcpAdapter>(&plain.adapters()[0]);
    Check(bare != nullptr && bare->destinations().lists().empty() &&
              !bare->destinations().country_database(),
          "a policy without lists gained some");
}

Json ForwardAdapterDocument(Json listener) {
    Json adapter = {{"kind", "forward"}, {"service", "tcp"}};
    adapter.update(listener);
    return adapter;
}

// A client forward listens on loopback TCP or an absolute UNIX path and may
// name a fixed TCP destination.
void TestForwardAdapters() {
    Json document = ClientDocument();
    document["adapters"].push_back(ForwardAdapterDocument(
        {{"listen_address", "::1"},
         {"listen_port", 2222},
         {"destination", {{"host", "Git.Example.net"}, {"port", 22}}}}));
    document["adapters"].push_back(ForwardAdapterDocument(
        {{"listen_path", "/run/user/1000/yume/chat.sock"}}));
    const Config parsed = Parse(document);
    const auto* tcp = std::get_if<ForwardAdapter>(&parsed.adapters()[1]);
    Check(tcp != nullptr && tcp->service() == "tcp", "the TCP forward was not retained");
    const auto* loopback = std::get_if<LoopbackListener>(&tcp->listener());
    Check(loopback != nullptr && loopback->address == "::1" && loopback->port == 2222,
          "the TCP forward listener changed");
    Check(tcp->destination() && tcp->destination()->host == "git.example.net" &&
              tcp->destination()->port == 22,
          "the forward destination was not kept in lowercase");
    const auto* local = std::get_if<ForwardAdapter>(&parsed.adapters()[2]);
    Check(local != nullptr && !local->destination(), "the UNIX forward was not retained");
    const auto* path = std::get_if<UnixListener>(&local->listener());
    Check(path != nullptr && path->path == "/run/user/1000/yume/chat.sock",
          "the UNIX forward path changed");

    const auto rejects = [](Json adapter, const std::string& suffix, std::string_view detail) {
        Json candidate = ClientDocument();
        candidate["adapters"].push_back(std::move(adapter));
        ExpectError(candidate, "/adapters/1" + suffix, detail);
    };
    rejects(ForwardAdapterDocument(Json::object()), "/listen_address", "required key");
    rejects(ForwardAdapterDocument({{"listen_address", "127.0.0.1"}}), "/listen_port",
            "required key");
    rejects(ForwardAdapterDocument({{"listen_address", "0.0.0.0"}, {"listen_port", 2222}}),
            "/listen_address", "127.0.0.1 or ::1");
    rejects(ForwardAdapterDocument({{"listen_address", "127.0.0.1"}, {"listen_port", 1080}}),
            "/listen_port", "duplicate local listen");
    rejects(ForwardAdapterDocument({{"listen_path", "/run/a.sock"}, {"listen_port", 22}}),
            "/listen_port", "absent with listen_path");
    for (const char* path : {"relative.sock", "/", "/run/", "/run//a.sock", "/run/./a.sock",
                             "/run/../a.sock", "/run/a\nb.sock"}) {
        rejects(ForwardAdapterDocument({{"listen_path", path}}), "/listen_path",
                "normalized absolute path");
    }
    rejects(ForwardAdapterDocument({{"listen_path", "/" + std::string(107U, 'a')}}),
            "/listen_path", "at most 107 bytes");
    rejects(ForwardAdapterDocument({{"listen_address", "127.0.0.1"}, {"listen_port", 2222},
                                    {"destination", {{"host", "bad host"}, {"port", 22}}}}),
            "/destination/host", "IP literal or DNS host name");
    rejects(ForwardAdapterDocument({{"listen_address", "127.0.0.1"}, {"listen_port", 2222},
                                    {"destination", {{"host", "example.net"}}}}),
            "/destination/port", "required key");
    rejects(ForwardAdapterDocument({{"listen_address", "127.0.0.1"}, {"listen_port", 2222},
                                    {"fallback", true}}),
            "/fallback", "unknown key");
    Json packet_service = ForwardAdapterDocument({{"listen_path", "/run/a.sock"}});
    packet_service["service"] = "packet";
    rejects(packet_service, "/service", "");

    Json twice = ClientDocument();
    twice["adapters"].push_back(ForwardAdapterDocument({{"listen_path", "/run/a.sock"}}));
    twice["adapters"].push_back(ForwardAdapterDocument({{"listen_path", "/run/a.sock"}}));
    ExpectError(twice, "/adapters/2/listen_path", "duplicate local listen path");

    Json server = ServerDocument();
    server["adapters"].push_back(ForwardAdapterDocument({{"listen_path", "/run/a.sock"}}));
    ExpectError(server, "/adapters/2/kind", "client-only");
}

// A server module runs one program for a stream service, with optional
// arguments, and no other adapter may serve that service.
// control.socket is an optional absolute UNIX socket path, for yume and
// yumed, that no forward listens on.
void TestControlSocket() {
    Check(!Parse(ClientDocument()).control(),
          "a control socket appeared unasked");
    Json document = ClientDocument();
    document["control"] = {{"socket", "/run/user/1000/yume/control.sock"}};
    const auto control = Parse(document).control();
    Check(control && control->socket_path == "/run/user/1000/yume/control.sock",
          "the control socket path was not retained");
    for (const Json& path :
         {Json("relative/control.sock"), Json("/run/user/1000/../x.sock"),
          Json("/run/user/1000/yume/"), Json(""), Json(7),
          Json("/" + std::string(107, 'a'))}) {
        document = ClientDocument();
        document["control"] = {{"socket", path}};
        ExpectError(document, "/control/socket");
    }
    document = ClientDocument();
    document["control"] = Json::object();
    ExpectError(document, "/control/socket", "required key");
    document = ClientDocument();
    document["control"] = {{"socket", "/run/yume.sock"}, {"commands", true}};
    ExpectError(document, "/control/commands", "unknown key");
    document = ClientDocument();
    document["control"] = "/run/yume.sock";
    ExpectError(document, "/control", "object");
    document = ServerDocument();
    document["control"] = {{"socket", "/run/yumed/control.sock"}};
    const auto server = Parse(document).control();
    Check(server && server->socket_path == "/run/yumed/control.sock",
          "a server's control socket path was not retained");
    document = ClientDocument();
    document["adapters"].push_back(ForwardAdapterDocument(
        {{"listen_path", "/run/user/1000/yume/chat.sock"}}));
    document["control"] = {{"socket", "/run/user/1000/yume/chat.sock"}};
    ExpectError(document, "/control/socket", "duplicate local listen path");
}

// cluster is a server-only object of seven file references and an optional
// exit, which must follow a direct_tcp adapter's destinations.
void TestClusterSection() {
    Check(!Parse(ServerDocument()).cluster(), "a cluster appeared unasked");
    const Json cluster = {
        {"operator_key", {{"file", "cluster/operator.pub.pem"}}},
        {"list", {{"file", "cluster/cluster-list.json"}}},
        {"signature", {{"file", "cluster/cluster-list.sig"}}},
        {"peers", {{"file", "cluster/peers.json"}}},
        {"state", {{"file", "/var/lib/yume/cluster-state.json"}}},
        {"routes", {{"file", "cluster/cluster-routes.json"}}},
        {"routes_signature", {{"file", "cluster/cluster-routes.sig"}}}};
    Json document = ServerDocument();
    document["cluster"] = cluster;
    document["endpoint"]["event_loops"] = 2;
    ExpectError(document, "/endpoint/event_loops", "cluster");
    document["endpoint"]["event_loops"] = 1;
    Check(Parse(document).cluster().has_value(),
          "one loop was refused with a cluster");
    document["endpoint"].erase("event_loops");
    const auto parsed = Parse(document).cluster();
    Check(parsed && parsed->operator_key.path() == "cluster/operator.pub.pem" &&
              parsed->list.path() == "cluster/cluster-list.json" &&
              parsed->signature.path() == "cluster/cluster-list.sig" &&
              parsed->peers.path() == "cluster/peers.json" &&
              parsed->state.path() == "/var/lib/yume/cluster-state.json" &&
              parsed->routes.path() == "cluster/cluster-routes.json" &&
              parsed->routes_signature.path() == "cluster/cluster-routes.sig" &&
              !parsed->exit_service,
          "the cluster references were not retained");
    for (const char* key : {"operator_key", "list", "signature", "peers",
                            "state", "routes", "routes_signature"}) {
        document = ServerDocument();
        document["cluster"] = cluster;
        document["cluster"].erase(key);
        ExpectError(document, "/cluster/" + std::string(key), "required key");
    }
    document = ServerDocument();
    document["cluster"] = cluster;
    document["cluster"]["nodes"] = Json::array();
    ExpectError(document, "/cluster/nodes", "unknown key");
    document = ServerDocument();
    document["cluster"] = cluster;
    document["cluster"]["list"] = {{"file", "../outside.json"}};
    ExpectError(document, "/cluster/list/file");
    document = ClientDocument();
    document["cluster"] = cluster;
    ExpectError(document, "/cluster", "server-only");

    document = ServerDocument();
    document["cluster"] = cluster;
    document["cluster"]["exit"] = {{"service", "tcp"}};
    const auto exit = Parse(document).cluster();
    Check(exit && exit->exit_service == "tcp",
          "the exit service was not retained");
    for (const char* service : {"udp", "missing"}) {
        document["cluster"]["exit"] = {{"service", service}};
        ExpectError(document, "/cluster/exit/service", "direct_tcp adapter");
    }
    document["cluster"]["exit"] = {{"service", "tcp"},
                                   {"ports", Json::array()}};
    ExpectError(document, "/cluster/exit/ports", "unknown key");
    document["cluster"]["exit"] = Json::object();
    ExpectError(document, "/cluster/exit/service", "required key");
}

// circuits is a client-only object: hops 2 or 3, min_hops from 1 to hops
// with hops as the default, plain_http refuse or allow with refuse as the
// default, and four file references. Circuits carry TCP only, so a packet
// adapter beside them is refused.
void TestCircuitsSection() {
    Check(!Parse(ClientDocument()).circuits(), "circuits appeared unasked");
    const Json circuits = {
        {"hops", 3},
        {"operator_key", {{"file", "circuits/operator.pub.pem"}}},
        {"routes", {{"file", "circuits/cluster-routes.json"}}},
        {"routes_signature", {{"file", "circuits/cluster-routes.sig"}}},
        {"state", {{"file", "circuits/state.json"}}}};
    Json document = ClientDocument();
    document["circuits"] = circuits;
    const auto parsed = Parse(document).circuits();
    Check(
        parsed && parsed->hops == 3U && parsed->min_hops == 3U &&
            !parsed->plain_http_allowed &&
            parsed->operator_key.path() == "circuits/operator.pub.pem" &&
            parsed->routes.path() == "circuits/cluster-routes.json" &&
            parsed->routes_signature.path() == "circuits/cluster-routes.sig" &&
            parsed->state.path() == "circuits/state.json",
        "the circuits settings were not retained");
    document["circuits"]["hops"] = 2;
    document["circuits"]["min_hops"] = 1;
    document["circuits"]["plain_http"] = "allow";
    const auto two = Parse(document).circuits();
    Check(two && two->hops == 2U && two->min_hops == 1U &&
              two->plain_http_allowed,
          "hops, min_hops or plain_http were not retained");
    document["circuits"]["plain_http"] = "refuse";
    Check(!Parse(document).circuits()->plain_http_allowed,
          "plain_http refuse was ignored");

    const auto refused = [&](const std::function<void(Json&)>& change,
                             const std::string& pointer,
                             std::string_view detail) {
        Json candidate = ClientDocument();
        candidate["circuits"] = circuits;
        change(candidate);
        ExpectError(candidate, pointer, detail);
    };
    for (const int hops : {0, 1, 4}) {
        refused([&](Json& value) { value["circuits"]["hops"] = hops; },
                "/circuits/hops", "");
    }
    refused([](Json& value) { value["circuits"]["min_hops"] = 0; },
            "/circuits/min_hops", "");
    refused([](Json& value) { value["circuits"]["min_hops"] = 4; },
            "/circuits/min_hops", "");
    refused(
        [](Json& value) {
            value["circuits"]["hops"] = 2;
            value["circuits"]["min_hops"] = 3;
        },
        "/circuits/min_hops", "");
    refused([](Json& value) { value["circuits"]["plain_http"] = "sometimes"; },
            "/circuits/plain_http", "'refuse' or 'allow'");
    refused([](Json& value) { value["circuits"]["plain_http"] = true; },
            "/circuits/plain_http", "string");
    for (const char* key :
         {"hops", "operator_key", "routes", "routes_signature", "state"}) {
        refused([&](Json& value) { value["circuits"].erase(key); },
                "/circuits/" + std::string(key), "required key");
    }
    refused([](Json& value) { value["circuits"]["exit"] = true; },
            "/circuits/exit", "unknown key");
    refused(
        [](Json& value) {
            value["circuits"]["state"] = {{"file", "../state.json"}};
        },
        "/circuits/state/file", "");
    refused(
        [](Json& value) {
            value["adapters"].push_back({{"kind", "packet"},
                                         {"service", "packet"},
                                         {"interface_name", "yume0"},
                                         {"mtu", 1420},
                                         {"network", TunNetworkDocument()}});
        },
        "/adapters/1", "carry TCP only");
    document = ServerDocument();
    document["circuits"] = circuits;
    ExpectError(document, "/circuits", "client-only");
}

// Names whose first segment is yume belong to the daemon's own services.
void TestReservedServiceNames() {
    for (const char* name :
         {"yume", "yume.circuit", "yume.routes", "yume.other"}) {
        Json document = ServerDocument();
        document["services"].push_back({{"name", name},
                                        {"kind", "stream"},
                                        {"max_concurrent_streams", 4}});
        ExpectError(document, "/services/3/name", "reserved");
    }
    Json document = ServerDocument();
    document["services"].push_back({{"name", "yumechat"},
                                    {"kind", "stream"},
                                    {"max_concurrent_streams", 4}});
    document["adapters"].push_back({{"kind", "direct_tcp"},
                                    {"service", "yumechat"},
                                    {"destinations", PublicDestinations()}});
    Check(Parse(document).services().size() == 4U,
          "a name that only starts with the letters yume was refused");
}

void TestModuleAdapters() {
    const std::string socket = "/run/yume-modules/chat.sock";
    const auto module_document = [&socket] {
        Json document = ServerDocument();
        document["services"].push_back(
            {{"name", "chat"}, {"kind", "stream"}, {"max_concurrent_streams", 16}});
        document["adapters"].push_back(
            {{"kind", "module"}, {"service", "chat"}, {"socket", socket}});
        return document;
    };
    const Config parsed = Parse(module_document());
    const auto* module = std::get_if<ModuleAdapter>(&parsed.adapters().back());
    Check(module != nullptr && module->service() == "chat" && module->socket() == socket,
          "the module adapter was not retained");

    const auto rejects = [&module_document](const std::function<void(Json&)>& change,
                                            const std::string& pointer, std::string_view detail) {
        Json candidate = module_document();
        change(candidate);
        ExpectError(candidate, pointer, detail);
    };
    rejects([](Json& value) { value["adapters"][2]["socket"] = "chat.sock"; },
            "/adapters/2/socket", "normalized absolute path");
    rejects([](Json& value) { value["adapters"][2]["socket"] = "/run/../tmp/chat.sock"; },
            "/adapters/2/socket", "normalized absolute path");
    rejects([](Json& value) { value["adapters"][2]["socket"] = "/" + std::string(107U, 'a'); },
            "/adapters/2/socket", "at most 107 bytes");
    rejects([](Json& value) { value["adapters"][2].erase("socket"); },
            "/adapters/2/socket", "required key");
    // A module is no longer a program the daemon starts.
    rejects([](Json& value) { value["adapters"][2]["program"] = "/usr/libexec/yume/yume-chat"; },
            "/adapters/2/program", "unknown key");
    rejects([](Json& value) { value["adapters"][2]["service"] = "udp"; },
            "/adapters/2/service", "");
    rejects([](Json& value) { value["adapters"][2]["fallback"] = true; },
            "/adapters/2/fallback", "unknown key");
    rejects([](Json& value) { value["adapters"][2]["service"] = "tcp"; },
            "/adapters/2/service", "already has an adapter");
    rejects([](Json& value) {
                value["adapters"].push_back({{"kind", "direct_tcp"}, {"service", "chat"},
                                             {"destinations", PublicDestinations()}});
            },
            "/adapters/3/service", "already has an adapter");
    rejects([&socket](Json& value) { value["control"] = {{"socket", socket}}; },
            "/control/socket", "module's socket");

    Json client = ClientDocument();
    client["adapters"].push_back({{"kind", "module"}, {"service", "tcp"}, {"socket", socket}});
    ExpectError(client, "/adapters/1/kind", "server-only");
}

// The egress rate is optional and server-only.
void TestEgressRate() {
    Check(!Parse(ServerDocument()).limits().max_egress_mbps(),
          "an absent egress rate was reported");
    for (const std::uint32_t mbps : {1U, 250U, 1'000'000U}) {
        Json document = ServerDocument();
        document["limits"]["max_egress_mbps"] = mbps;
        Check(Parse(document).limits().max_egress_mbps() == mbps,
              "a valid egress rate was not retained");
    }
    for (const Json& value : {Json(0), Json(1'000'001), Json(-1)}) {
        Json document = ServerDocument();
        document["limits"]["max_egress_mbps"] = value;
        ExpectError(document, "/limits/max_egress_mbps");
    }
    for (const Json& value : {Json(1.5), Json("100"), Json(true), Json(nullptr)}) {
        Json document = ServerDocument();
        document["limits"]["max_egress_mbps"] = value;
        ExpectError(document, "/limits/max_egress_mbps", "integer");
    }
    Json client = ClientDocument();
    client["limits"]["max_egress_mbps"] = 100;
    ExpectError(client, "/limits/max_egress_mbps", "server-only");
}

void TestResourceLimits() {
    struct Bound {
        const char* key;
        std::uint64_t minimum;
        std::uint64_t maximum;
    };
    constexpr std::array<Bound, 8> bounds{{
        {"max_frame_bytes", 1676, 1048576},
        {"max_streams", 1, 65535},
        {"max_queued_bytes", 65536, 67108864},
        {"max_pending_opens", 1, 1024},
        {"max_rekey_jobs", 2, 64},
        {"max_control_messages", 8, 4096},
        {"max_packet_bytes", 576, 65535},
        {"max_packet_batch", 1, 256},
    }};
    for (const auto& bound : bounds) {
        Json document = ClientDocument();
        document["limits"].erase(bound.key);
        ExpectError(document, "/limits/" + std::string(bound.key),
                    "required key");

        document = ClientDocument();
        document["limits"][bound.key] = bound.minimum - 1;
        ExpectError(document, "/limits/" + std::string(bound.key));

        document = ClientDocument();
        document["limits"][bound.key] = bound.maximum + 1;
        ExpectError(document, "/limits/" + std::string(bound.key));

        document = ClientDocument();
        document["limits"][bound.key] = "bounded";
        ExpectError(document, "/limits/" + std::string(bound.key), "integer");

        document = ClientDocument();
        document["limits"][bound.key] = 1.5;
        ExpectError(document, "/limits/" + std::string(bound.key), "integer");
    }

    Json minimum = ClientDocument();
    minimum["limits"] = {
        {"max_frame_bytes", 1676},
        {"max_streams", 1},
        {"max_queued_bytes", 65536},
        {"max_pending_opens", 1},
        {"max_rekey_jobs", 2},
        {"max_control_messages", 8},
        {"max_packet_bytes", 576},
        {"max_packet_batch", 1},
    };
    Check(Parse(minimum).limits().max_streams() == 1,
          "minimum resource bounds were rejected");

    Json maximum = ClientDocument();
    maximum["limits"] = {
        {"max_frame_bytes", 1048576},
        {"max_streams", 65535},
        {"max_queued_bytes", 67108864},
        {"max_pending_opens", 1024},
        {"max_rekey_jobs", 64},
        {"max_control_messages", 4096},
        {"max_packet_bytes", 65535},
        {"max_packet_batch", 256},
    };
    Check(Parse(maximum).limits().max_rekey_jobs() == 64,
          "maximum resource bounds were rejected");

    // max_epoch_bytes is optional, 1 MiB by default, and a power of two from
    // 1 MiB through 64 MiB.
    Check(Parse(ClientDocument()).limits().max_epoch_bytes() == kMinEpochBytes,
          "the default epoch size is not 1 MiB");
    for (const std::uint32_t epoch :
         {kMinEpochBytes, 4U << 20, kMaxEpochBytes}) {
        Json epochs = ClientDocument();
        epochs["limits"]["max_epoch_bytes"] = epoch;
        Check(Parse(epochs).limits().max_epoch_bytes() == epoch,
              "a valid epoch size was rejected");
    }
    for (const std::uint64_t epoch :
         {std::uint64_t{kMinEpochBytes} / 2U, std::uint64_t{3U << 20},
          std::uint64_t{kMaxEpochBytes} * 2U}) {
        Json epochs = ClientDocument();
        epochs["limits"]["max_epoch_bytes"] = epoch;
        ExpectError(epochs, "/limits/max_epoch_bytes");
    }

    // min_epoch_bytes is optional, 1 MiB by default, a power of two in the
    // same range, and at most max_epoch_bytes.
    Check(Parse(ClientDocument()).limits().min_epoch_bytes() == kMinEpochBytes,
          "the default minimum epoch is not 1 MiB");
    {
        Json pinned = ClientDocument();
        pinned["limits"]["max_epoch_bytes"] = kMaxEpochBytes;
        pinned["limits"]["min_epoch_bytes"] = kMaxEpochBytes;
        Check(Parse(pinned).limits().min_epoch_bytes() == kMaxEpochBytes,
              "a minimum equal to the maximum was rejected");
    }
    for (const std::uint64_t epoch :
         {std::uint64_t{kMinEpochBytes} / 2U, std::uint64_t{3U << 20},
          std::uint64_t{kMaxEpochBytes} * 2U}) {
        Json epochs = ClientDocument();
        epochs["limits"]["max_epoch_bytes"] = kMaxEpochBytes;
        epochs["limits"]["min_epoch_bytes"] = epoch;
        ExpectError(epochs, "/limits/min_epoch_bytes");
    }
    {
        // Absent, the maximum is 1 MiB, so any larger minimum exceeds it.
        Json inverted = ClientDocument();
        inverted["limits"]["min_epoch_bytes"] = 2U << 20;
        ExpectError(inverted, "/limits/min_epoch_bytes");
    }

    // credit_returns_per_window is optional, 2 by default, and 2, 4 or 8.
    Check(Parse(ClientDocument()).limits().credit_returns_per_window() ==
              kDefaultCreditReturns,
          "the default credit returns are not two per window");
    for (const std::uint32_t returns : {2U, 4U, kMaxCreditReturns}) {
        Json credit = ClientDocument();
        credit["limits"]["credit_returns_per_window"] = returns;
        Check(Parse(credit).limits().credit_returns_per_window() == returns,
              "valid credit returns were rejected");
    }
    for (const std::uint32_t returns : {1U, 3U, 6U, 16U}) {
        Json credit = ClientDocument();
        credit["limits"]["credit_returns_per_window"] = returns;
        ExpectError(credit, "/limits/credit_returns_per_window");
    }

    // idle_epoch_rotation is optional, off by default, and a Boolean.
    Check(!Parse(ClientDocument()).limits().idle_epoch_rotation(),
          "idle epoch rotation is on by default");
    for (const bool enabled : {false, true}) {
        Json rotation = ClientDocument();
        rotation["limits"]["idle_epoch_rotation"] = enabled;
        Check(Parse(rotation).limits().idle_epoch_rotation() == enabled,
              "a valid idle epoch rotation setting was rejected");
    }
    for (const Json& value : {Json(1), Json("true"), Json(nullptr)}) {
        Json rotation = ClientDocument();
        rotation["limits"]["idle_epoch_rotation"] = value;
        ExpectError(rotation, "/limits/idle_epoch_rotation");
    }

    Json document = ClientDocument();
    document["limits"]["fallback"] = true;
    ExpectError(document, "/limits/fallback", "unknown key");
    document = ClientDocument();
    document["limits"]["max_frame_bytes"] = 1048576;
    document["limits"]["max_queued_bytes"] = 65536;
    ExpectError(document, "/limits/max_frame_bytes", "max_queued_bytes");
    document = ClientDocument();
    document["limits"]["max_streams"] = 10;
    document["limits"]["max_pending_opens"] = 11;
    ExpectError(document, "/limits/max_pending_opens", "max_streams");
    document = ClientDocument();
    document["limits"]["max_frame_bytes"] = 1676;
    document["limits"]["max_packet_bytes"] = 1677;
    ExpectError(document, "/limits/max_packet_bytes", "max_frame_bytes");
    document = ClientDocument();
    document["limits"] = Json::array();
    ExpectError(document, "/limits", "object");
}

void test_managed_tun_network() {
    auto document = ClientDocument();
    document["adapters"] = Json::array({{{"kind", "packet"}, {"service", "packet"},
        {"interface_name", "yume0"}, {"mtu", 1420}, {"network", TunNetworkDocument()}}});
    const auto baseline = document;
    const auto valid = Parse(document);
    const auto& network = std::get<PacketAdapter>(valid.adapters().front()).network();
    Check(network.addresses.front().address[3] == 1U && network.routes.front().address[3] == 2U,
          "TUN parser lost interface host address");
    document["adapters"][0].erase("network");
    ExpectError(document, "/adapters/0/network");
    for (const char* field : {"addresses", "local_networks", "peer_networks"}) {
        document = baseline;
        document["adapters"][0]["network"][field] = Json::array();
        ExpectError(document, std::string("/adapters/0/network/") + field);
    }
    for (const char* address : {"10.71.0.3/32", "127.0.0.1/32", "224.0.0.1/32", "0.0.0.0/32", "10.071.0.1/32"}) {
        document = baseline;
        document["adapters"][0]["network"]["addresses"][0] = address;
        ExpectError(document, "/adapters/0/network/addresses/0");
    }
    document = baseline;
    document["adapters"][0]["network"]["dns"] = {{"servers", Json::array({"10.71.0.2"})}, {"domains", Json::array({"."})}};
    (void)Parse(document);
    document["adapters"][0]["network"]["routes"] = Json::array();
    ExpectError(document, "/adapters/0/network/dns/servers/0");
    document = baseline;
    document["adapters"][0]["network"]["local_networks"] = Json::array({"fd71::/64"});
    document["adapters"][0]["network"]["addresses"] = Json::array({"fd71::1/64"});
    (void)Parse(document);
    document["adapters"][0]["mtu"] = 1200;
    ExpectError(document, "/adapters/0/network");
    document = baseline;
    document["adapters"][0]["interface_name"] = "1234567890123456";
    ExpectError(document, "/adapters/0/interface_name");
}

void TestTextBoundsAndSyntax() {
    ExpectJsonError("{", "", "invalid JSON syntax");
    ExpectJsonError("", "", "invalid JSON syntax");
    for (const char* overflow : {"1e999", "-1e999", R"({"schema":1e999})",
                                 R"({"endpoint":{"port":-1e999}})"}) {
        ExpectJsonError(overflow, "", "number exceeds the supported range");
    }
    ExpectJsonError(std::string(kMaxDocumentBytes + 1, ' '), "", "1 MiB");
    ExpectJsonError(R"({"schema":1,"schema":1})", "/schema", "duplicate");
    ExpectJsonError(
        R"({"endpoint":{"host":"first.example","host":"second.example"}})",
        "/endpoint/host", "duplicate");
    ExpectJsonError(R"({"a/b~c":1,"a/b~c":2})", "/a~1b~0c", "duplicate");

    std::string nested;
    for (std::size_t index = 0; index < kMaxNestingDepth + 3; ++index) {
        nested.push_back('[');
    }
    nested.push_back('0');
    for (std::size_t index = 0; index < kMaxNestingDepth + 3; ++index) {
        nested.push_back(']');
    }
    ExpectJsonError(nested, "", "nesting");

    try {
        (void)ParseJson("{");
    } catch (const ValidationError& error) {
        Check(std::string_view(error.what()).find("JSON pointer \"\"") !=
                  std::string_view::npos,
              "root syntax error omitted the empty RFC6901 pointer");
        return;
    }
    TestFailure("malformed JSON did not fail");
}

// The JSON pointer of every object in a document, the root included.
void CollectObjects(const Json& value, const std::string& pointer,
                    std::vector<std::string>& pointers) {
    if (value.is_object()) {
        pointers.push_back(pointer);
        for (auto it = value.begin(); it != value.end(); ++it) {
            CollectObjects(it.value(), pointer + "/" + it.key(), pointers);
        }
    } else if (value.is_array()) {
        for (std::size_t index = 0; index < value.size(); ++index) {
            CollectObjects(value.at(index), pointer + "/" + std::to_string(index),
                           pointers);
        }
    }
}

// Every object of a complete document is closed: a key the parser does not
// know fails at that object, whichever object it is. The documents together
// use every key the parser accepts, which tests/test_config_reference.py
// checks, so a new object that forgets its closure check fails here.
void CheckEveryObjectIsClosed(const std::string& path) {
    std::ifstream stream(path, std::ios::binary);
    if (!stream) TestFailure("cannot read " + path);
    const std::string text((std::istreambuf_iterator<char>(stream)), {});
    const Json document = Json::parse(text);
    (void)ParseJson(text);
    std::vector<std::string> pointers;
    CollectObjects(document, "", pointers);
    for (const auto& pointer : pointers) {
        Json probe = document;
        probe[Json::json_pointer(pointer)]["zz_unknown_probe"] = true;
        ExpectError(probe, pointer + "/zz_unknown_probe", "unknown key");
    }
    std::cout << path << ": " << pointers.size() << " objects are closed\n";
}

}  // namespace

int main(int argc, char** argv) {
    try {
        TestValidDocumentsAndTypedValues();
        TestTopLevelClosureAndVersion();
        TestAliasesAreRejected();
        TestEndpointValidation();
    TestClientConnectAddress();
    TestClientSocks5Proxy();
        TestRunSettings();
        TestMandatorySuite();
        TestCredentialReferences();
        TestCoverValidation();
        TestServiceValidation();
        TestAdapterValidation();
    TestDirectAdapterDestinations();
    TestDestinationLists();
        TestResourceLimits();
        TestForwardAdapters();
        TestControlSocket();
        TestClusterSection();
        TestReservedServiceNames();
        TestCircuitsSection();
        TestModuleAdapters();
        TestEgressRate();
        test_managed_tun_network();
        TestTextBoundsAndSyntax();
        if (argc >= 2 && std::string_view(argv[1]) == "--closure") {
            if (argc == 2) TestFailure("--closure needs at least one document");
            for (int index = 2; index < argc; ++index) {
                CheckEveryObjectIsClosed(argv[index]);
            }
        } else if (argc == 2) {
            const std::string mode(argv[1]);
            if (mode != "--stdin-client" && mode != "--stdin-server") {
                TestFailure("usage: config-v1-test [--stdin-client|--stdin-server|--closure FILE...]");
            }
            const std::string text(std::istreambuf_iterator<char>(std::cin), {});
            const Config config = ParseJson(text);
            const Role expected = mode == "--stdin-client" ? Role::Client
                                                             : Role::Server;
            Check(config.role() == expected,
                  "checked-in example has the wrong role");
        } else if (argc != 1) {
            TestFailure("usage: config-v1-test [--stdin-client|--stdin-server|--closure FILE...]");
        }
    } catch (const std::exception& error) {
        std::cerr << "config v1 test failure: " << error.what() << '\n';
        return EXIT_FAILURE;
    }
    std::cout << "config v1 tests passed\n";
    return EXIT_SUCCESS;
}
