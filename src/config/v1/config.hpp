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
#include <utility>
#include <variant>
#include <vector>

#include <nlohmann/json_fwd.hpp>

#include "common/ip_network.hpp"

namespace yume::config::v1 {

inline constexpr std::uint32_t kSchema = 1;
inline constexpr std::size_t kMaxDocumentBytes = 1024U * 1024U;
inline constexpr std::size_t kMaxNestingDepth = 16;
inline constexpr std::size_t kMaxFileReferenceBytes = 4096;
inline constexpr std::size_t kMaxServices = 64;
inline constexpr std::size_t kMaxAdapters = 16;
inline constexpr std::size_t kMaxListenAddresses = 16;
// Threads a server may serve sessions on (endpoint.event_loops).
inline constexpr std::uint32_t kMaxEventLoops = 64U;
inline constexpr std::size_t kMaxDestinationNetworks = 64;
inline constexpr std::size_t kMaxDestinationLists = 16;
// A UNIX socket path must fit sockaddr_un with its terminator.
inline constexpr std::size_t kMaxUnixSocketPathBytes = 107;
// limits.max_queued_bytes bounds one session's queued bytes. The session
// engine refuses a larger budget at start, and the runtime checks at compile
// time that this bound stays within the engine's.
inline constexpr std::uint32_t kMaxQueuedBytes = 64U * 1024U * 1024U;
// limits.max_egress_mbps: the largest server egress rate, in Mbit/s, that
// clients share by weight. yume-setup's --max-egress-mbps takes the same bound.
inline constexpr std::uint32_t kMaxEgressMbps = 1'000'000U;
// limits.max_epoch_bytes, a power of two: the most traffic one key epoch
// carries in one direction. A session uses the smaller of the two sides'
// values. limits.min_epoch_bytes, in the same range and at most the maximum,
// is the smallest session epoch this side accepts. YTP/1 fixes the range, and
// the runtime checks at compile time that these bounds match it.
inline constexpr std::uint32_t kMinEpochBytes = 1U << 20;
inline constexpr std::uint32_t kMaxEpochBytes = 1U << 26;
// limits.credit_returns_per_window, 2, 4 or 8: how many credit updates a
// receive window sends per window once it has reached its maximum. More let a
// far sender use more of the window each round trip and send more small
// records upstream. The session engine accepts the same values.
inline constexpr std::uint32_t kDefaultCreditReturns = 2U;
inline constexpr std::uint32_t kMaxCreditReturns = 8U;
inline constexpr bool kDefaultIdleEpochRotation = false;
// limits.idle_epoch_rotation, false by default: whether this side rotates a
// key epoch that has carried records once it is 250 ms old, without waiting
// for its next send. That saves the first send after a pause a round trip,
// and sends a rekey exchange after every burst of traffic, which a browser
// session does not show.

inline constexpr std::string_view kSuiteId = "ytp1-tls13-h2";
inline constexpr std::string_view kSecureChannelProvider = "tls13-native";
inline constexpr std::string_view kFrontDoorProvider = "h2-web";
inline constexpr std::string_view kCarrierProvider = "h2-duplex";
inline constexpr std::string_view kSessionComponent = "ytp1-hybrid";

enum class Role {
    Client,
    Server,
};

enum class ServiceKind {
    Stream,
    Packet,
};

enum class AdapterKind {
    Socks5,
    Packet,
    DirectTcp,
    DirectUdp,
    Forward,
    Module,
};

class ValidationError final : public std::runtime_error {
public:
    ValidationError(std::string json_pointer, std::string detail);

    const std::string& json_pointer() const noexcept { return json_pointer_; }
    const std::string& detail() const noexcept { return detail_; }

private:
    std::string json_pointer_;
    std::string detail_;
};

class FileReference final {
public:
    explicit FileReference(std::string path) : path_(std::move(path)) {}

    const std::string& path() const noexcept { return path_; }

private:
    std::string path_;
};

// A SOCKS5 proxy that the client reaches its server through. The proxy
// resolves host, or connects to connect_address when that is set. TLS and
// admission still authenticate host.
class Socks5Proxy final {
public:
    Socks5Proxy(std::string address,
                std::uint16_t port,
                std::optional<FileReference> credentials)
        : address_(std::move(address)),
          port_(port),
          credentials_(std::move(credentials)) {}

    // An IP literal. The client never resolves the proxy's own name.
    const std::string& address() const noexcept { return address_; }
    std::uint16_t port() const noexcept { return port_; }
    // A protected file: the username on the first line and the password on
    // the second. Without it the client offers no authentication.
    const std::optional<FileReference>& credentials() const noexcept {
        return credentials_;
    }

private:
    std::string address_;
    std::uint16_t port_;
    std::optional<FileReference> credentials_;
};

class ClientEndpoint final {
public:
    ClientEndpoint(std::string host,
                   std::uint16_t port,
                   std::optional<std::string> connect_address,
                   std::optional<Socks5Proxy> socks5_proxy = std::nullopt)
        : host_(std::move(host)),
          port_(port),
          connect_address_(std::move(connect_address)),
          socks5_proxy_(std::move(socks5_proxy)) {}

    const std::string& host() const noexcept { return host_; }
    std::uint16_t port() const noexcept { return port_; }
    // A numeric address dialled instead of resolving host. TLS and admission
    // still authenticate host.
    const std::optional<std::string>& connect_address() const noexcept {
        return connect_address_;
    }
    const std::optional<Socks5Proxy>& socks5_proxy() const noexcept {
        return socks5_proxy_;
    }
    // Where the client's own TCP connection goes: the proxy when one is set,
    // else connect_address, else host. A managed TUN keeps it out of the
    // tunnel.
    const std::string& first_hop() const noexcept {
        if (socks5_proxy_) return socks5_proxy_->address();
        return connect_address_ ? *connect_address_ : host_;
    }

private:
    std::string host_;
    std::uint16_t port_;
    std::optional<std::string> connect_address_;
    std::optional<Socks5Proxy> socks5_proxy_;
};

class ServerEndpoint final {
public:
    ServerEndpoint(std::vector<std::string> listen_addresses,
                   std::uint16_t port,
                   std::optional<std::uint32_t> event_loops = std::nullopt)
        : listen_addresses_(std::move(listen_addresses)),
          port_(port),
          event_loops_(event_loops) {}

    const std::vector<std::string>& listen_addresses() const noexcept {
        return listen_addresses_;
    }
    std::uint16_t port() const noexcept { return port_; }
    // Threads that serve sessions, 1 to kMaxEventLoops, or empty for the
    // runtime's default. Above 1 only without a cluster or packet adapter.
    const std::optional<std::uint32_t>& event_loops() const noexcept {
        return event_loops_;
    }

private:
    std::vector<std::string> listen_addresses_;
    std::uint16_t port_;
    std::optional<std::uint32_t> event_loops_;
};

using Endpoint = std::variant<ClientEndpoint, ServerEndpoint>;

class Suite final {
public:
    Suite(std::string id,
          std::string secure_channel,
          std::string front_door,
          std::string carrier,
          std::string session)
        : id_(std::move(id)),
          secure_channel_(std::move(secure_channel)),
          front_door_(std::move(front_door)),
          carrier_(std::move(carrier)),
          session_(std::move(session)) {}

    const std::string& id() const noexcept { return id_; }
    const std::string& secure_channel() const noexcept {
        return secure_channel_;
    }
    const std::string& front_door() const noexcept { return front_door_; }
    const std::string& carrier() const noexcept { return carrier_; }
    const std::string& session() const noexcept { return session_; }

private:
    std::string id_;
    std::string secure_channel_;
    std::string front_door_;
    std::string carrier_;
    std::string session_;
};

class ClientCredentials final {
public:
    ClientCredentials(FileReference composite_key,
                      FileReference access_psk,
                      FileReference admission_key,
                      FileReference server_trust,
                      FileReference server_identity,
                      FileReference server_mlkem)
        : composite_key_(std::move(composite_key)),
          access_psk_(std::move(access_psk)),
          admission_key_(std::move(admission_key)),
          server_trust_(std::move(server_trust)),
          server_identity_(std::move(server_identity)),
          server_mlkem_(std::move(server_mlkem)) {}

    const FileReference& composite_key() const noexcept {
        return composite_key_;
    }
    const FileReference& access_psk() const noexcept {
        return access_psk_;
    }
    const FileReference& admission_key() const noexcept {
        return admission_key_;
    }
    const FileReference& server_trust() const noexcept {
        return server_trust_;
    }
    const FileReference& server_identity() const noexcept {
        return server_identity_;
    }
    const FileReference& server_mlkem() const noexcept {
        return server_mlkem_;
    }

private:
    FileReference composite_key_;
    FileReference access_psk_;
    FileReference admission_key_;
    FileReference server_trust_;
    FileReference server_identity_;
    FileReference server_mlkem_;
};

class ServerCredentials final {
public:
    ServerCredentials(FileReference composite_key,
                      FileReference authorized_keys,
                      FileReference admin_keys,
                      FileReference tls_certificate,
                      FileReference tls_key,
                      FileReference admission_key,
                      FileReference mlkem_key)
        : composite_key_(std::move(composite_key)),
          authorized_keys_(std::move(authorized_keys)),
          admin_keys_(std::move(admin_keys)),
          tls_certificate_(std::move(tls_certificate)),
          tls_key_(std::move(tls_key)),
          admission_key_(std::move(admission_key)),
          mlkem_key_(std::move(mlkem_key)) {}

    const FileReference& composite_key() const noexcept {
        return composite_key_;
    }
    // Ordinary traffic identities.
    const FileReference& authorized_keys() const noexcept {
        return authorized_keys_;
    }
    // Distinct second-factor identities, carrying no policy metadata. Keeping
    // this a separate mandatory store is what stops administrative capability
    // from ever becoming a field an operator can flip inside authorized_keys.
    const FileReference& admin_keys() const noexcept { return admin_keys_; }
    const FileReference& tls_certificate() const noexcept {
        return tls_certificate_;
    }
    const FileReference& tls_key() const noexcept { return tls_key_; }
    const FileReference& admission_key() const noexcept {
        return admission_key_;
    }
    const FileReference& mlkem_key() const noexcept { return mlkem_key_; }

private:
    FileReference composite_key_;
    FileReference authorized_keys_;
    FileReference admin_keys_;
    FileReference tls_certificate_;
    FileReference tls_key_;
    FileReference admission_key_;
    FileReference mlkem_key_;
};

using Credentials = std::variant<ClientCredentials, ServerCredentials>;

class ClientCover final {
public:
    explicit ClientCover(std::string profile)
        : profile_(std::move(profile)) {}

    const std::string& profile() const noexcept { return profile_; }

private:
    std::string profile_;
};

class StaticCover final {
public:
    StaticCover(std::string profile, FileReference root)
        : profile_(std::move(profile)), root_(std::move(root)) {}

    const std::string& profile() const noexcept { return profile_; }
    const FileReference& root() const noexcept { return root_; }

private:
    std::string profile_;
    FileReference root_;
};

class ReverseProxyCover final {
public:
    ReverseProxyCover(std::string profile, std::string url)
        : profile_(std::move(profile)), url_(std::move(url)) {}

    const std::string& profile() const noexcept { return profile_; }
    const std::string& url() const noexcept { return url_; }

private:
    std::string profile_;
    std::string url_;
};

using Cover = std::variant<ClientCover, StaticCover, ReverseProxyCover>;

class Service final {
public:
    Service(std::string name,
            ServiceKind kind,
            std::uint32_t max_concurrent_streams)
        : name_(std::move(name)),
          kind_(kind),
          max_concurrent_streams_(max_concurrent_streams) {}

    const std::string& name() const noexcept { return name_; }
    ServiceKind kind() const noexcept { return kind_; }
    std::uint32_t max_concurrent_streams() const noexcept {
        return max_concurrent_streams_;
    }

private:
    std::string name_;
    ServiceKind kind_;
    std::uint32_t max_concurrent_streams_;
};

class Socks5Adapter final {
public:
    Socks5Adapter(std::string service,
                  std::string listen_address,
                  std::uint16_t listen_port,
                  std::optional<std::string> udp_service = std::nullopt)
        : service_(std::move(service)),
          listen_address_(std::move(listen_address)),
          listen_port_(listen_port),
          udp_service_(std::move(udp_service)) {}

    const std::string& service() const noexcept { return service_; }
    const std::string& listen_address() const noexcept {
        return listen_address_;
    }
    std::uint16_t listen_port() const noexcept { return listen_port_; }
    // The packet service UDP ASSOCIATE opens. Without one, the adapter
    // refuses UDP ASSOCIATE.
    const std::optional<std::string>& udp_service() const noexcept {
        return udp_service_;
    }

private:
    std::string service_;
    std::string listen_address_;
    std::uint16_t listen_port_;
    std::optional<std::string> udp_service_;
};

struct TunNetwork final {
    std::vector<common::IpInterfaceAddress> addresses;
    std::vector<common::IpNetwork> routes;
    // Packet source and destination authorization, reversed on receive.
    std::vector<common::IpNetwork> local_networks;
    std::vector<common::IpNetwork> peer_networks;
    std::vector<common::IpInterfaceAddress> dns_servers;
    // Routing domains only. "." routes all DNS queries through this link.
    std::vector<std::string> dns_domains;
};

class PacketAdapter final {
public:
    PacketAdapter(std::string service,
                  std::string interface_name,
                  std::uint16_t mtu,
                  TunNetwork network)
        : service_(std::move(service)),
          interface_name_(std::move(interface_name)),
          mtu_(mtu), network_(std::move(network)) {}

    const std::string& service() const noexcept { return service_; }
    const std::string& interface_name() const noexcept {
        return interface_name_;
    }
    std::uint16_t mtu() const noexcept { return mtu_; }
    const TunNetwork& network() const noexcept { return network_; }

private:
    std::string service_;
    std::string interface_name_;
    std::uint16_t mtu_;
    TunNetwork network_;
};

enum class DestinationListAction : std::uint8_t {
    Allow,
    Deny,
};

enum class DestinationListFormat : std::uint8_t {
    // {"ips": [...], "countries": [...]}
    Json,
    // The binary VPN provider database, format 1.
    Vpdb,
};

// An egress list file. The runtime reads it when the policy is built.
class DestinationList final {
public:
    DestinationList(DestinationListAction action,
                    DestinationListFormat format,
                    FileReference file)
        : action_(action), format_(format), file_(std::move(file)) {}

    DestinationListAction action() const noexcept { return action_; }
    DestinationListFormat format() const noexcept { return format_; }
    const FileReference& file() const noexcept { return file_; }

private:
    DestinationListAction action_;
    DestinationListFormat format_;
    FileReference file_;
};

// Destinations a direct adapter may reach. Public addresses are globally
// reachable unicast addresses. Each network also permits its explicit prefix,
// including private or loopback space. Unspecified, multicast and reserved
// addresses are never reachable. A policy permits at least one destination.
// Egress lists only narrow that: a destination their most specific entry
// denies is refused. Countries in lists need a MaxMind country database.
class DestinationPolicy final {
public:
    DestinationPolicy(bool public_addresses,
                      std::vector<common::IpNetwork> networks,
                      std::vector<DestinationList> lists = {},
                      std::optional<FileReference> country_database = std::nullopt)
        : public_addresses_(public_addresses),
          networks_(std::move(networks)),
          lists_(std::move(lists)),
          country_database_(std::move(country_database)) {}

    bool public_addresses() const noexcept { return public_addresses_; }
    const std::vector<common::IpNetwork>& networks() const noexcept {
        return networks_;
    }
    const std::vector<DestinationList>& lists() const noexcept { return lists_; }
    const std::optional<FileReference>& country_database() const noexcept {
        return country_database_;
    }

private:
    bool public_addresses_;
    std::vector<common::IpNetwork> networks_;
    std::vector<DestinationList> lists_;
    std::optional<FileReference> country_database_;
};

class DirectTcpAdapter final {
public:
    DirectTcpAdapter(std::string service, DestinationPolicy destinations)
        : service_(std::move(service)), destinations_(std::move(destinations)) {}

    const std::string& service() const noexcept { return service_; }
    const DestinationPolicy& destinations() const noexcept {
        return destinations_;
    }

private:
    std::string service_;
    DestinationPolicy destinations_;
};

class DirectUdpAdapter final {
public:
    DirectUdpAdapter(std::string service, DestinationPolicy destinations)
        : service_(std::move(service)), destinations_(std::move(destinations)) {}

    const std::string& service() const noexcept { return service_; }
    const DestinationPolicy& destinations() const noexcept {
        return destinations_;
    }

private:
    std::string service_;
    DestinationPolicy destinations_;
};

// Where a client forward listens: a loopback TCP address and port, or an
// absolute UNIX socket path.
struct LoopbackListener final {
    std::string address;
    std::uint16_t port;
};

struct UnixListener final {
    std::string path;
};

using ForwardListener = std::variant<LoopbackListener, UnixListener>;

// The TCP destination each of a forward's streams names. The server's
// direct_tcp destinations decide whether it is reachable.
struct ForwardDestination final {
    std::string host;
    std::uint16_t port;
};

// Every local connection becomes one byte-stream OPEN on the service. With a
// destination the OPEN carries it. Without one, the server's handler for the
// service decides where the stream goes.
class ForwardAdapter final {
public:
    ForwardAdapter(std::string service,
                   ForwardListener listener,
                   std::optional<ForwardDestination> destination)
        : service_(std::move(service)),
          listener_(std::move(listener)),
          destination_(std::move(destination)) {}

    const std::string& service() const noexcept { return service_; }
    const ForwardListener& listener() const noexcept { return listener_; }
    const std::optional<ForwardDestination>& destination() const noexcept {
        return destination_;
    }

private:
    std::string service_;
    ForwardListener listener_;
    std::optional<ForwardDestination> destination_;
};

// A server module: a program that serves one stream service. A service
// manager runs it and owns its listening UNIX socket, and the daemon connects
// to that socket once for each authorized stream of the service.
class ModuleAdapter final {
public:
    ModuleAdapter(std::string service, std::string socket)
        : service_(std::move(service)), socket_(std::move(socket)) {}

    const std::string& service() const noexcept { return service_; }
    // The absolute path of the module's listening socket.
    const std::string& socket() const noexcept { return socket_; }

private:
    std::string service_;
    std::string socket_;
};

using Adapter = std::variant<Socks5Adapter,
                             PacketAdapter,
                             DirectTcpAdapter,
                             DirectUdpAdapter,
                             ForwardAdapter,
                             ModuleAdapter>;

class ResourceLimits final {
public:
    ResourceLimits(
        std::uint32_t max_frame_bytes, std::uint32_t max_streams,
        std::uint32_t max_queued_bytes, std::uint32_t max_pending_opens,
        std::uint32_t max_rekey_jobs, std::uint32_t max_control_messages,
        std::uint32_t max_packet_bytes, std::uint32_t max_packet_batch,
        std::optional<std::uint32_t> max_egress_mbps = std::nullopt,
        std::uint32_t max_epoch_bytes = kMinEpochBytes,
        std::uint32_t credit_returns_per_window = kDefaultCreditReturns,
        bool idle_epoch_rotation = false,
        std::uint32_t min_epoch_bytes = kMinEpochBytes)
        : max_frame_bytes_(max_frame_bytes),
          max_streams_(max_streams),
          max_queued_bytes_(max_queued_bytes),
          max_pending_opens_(max_pending_opens),
          max_rekey_jobs_(max_rekey_jobs),
          max_control_messages_(max_control_messages),
          max_packet_bytes_(max_packet_bytes),
          max_packet_batch_(max_packet_batch),
          max_egress_mbps_(max_egress_mbps),
          max_epoch_bytes_(max_epoch_bytes),
          credit_returns_per_window_(credit_returns_per_window),
          idle_epoch_rotation_(idle_epoch_rotation),
          min_epoch_bytes_(min_epoch_bytes) {}

    std::uint32_t max_frame_bytes() const noexcept {
        return max_frame_bytes_;
    }
    std::uint32_t max_streams() const noexcept { return max_streams_; }
    std::uint32_t max_queued_bytes() const noexcept {
        return max_queued_bytes_;
    }
    std::uint32_t max_pending_opens() const noexcept {
        return max_pending_opens_;
    }
    std::uint32_t max_rekey_jobs() const noexcept {
        return max_rekey_jobs_;
    }
    std::uint32_t max_control_messages() const noexcept {
        return max_control_messages_;
    }
    std::uint32_t max_packet_bytes() const noexcept {
        return max_packet_bytes_;
    }
    std::uint32_t max_packet_batch() const noexcept {
        return max_packet_batch_;
    }
    // Server only: the rate, in megabits per second, that stream payload
    // shares across authenticated identities by weight. Absent means
    // unlimited.
    const std::optional<std::uint32_t>& max_egress_mbps() const noexcept {
        return max_egress_mbps_;
    }
    std::uint32_t max_epoch_bytes() const noexcept { return max_epoch_bytes_; }
    // The smallest session epoch this side accepts. A peer that accepts only
    // smaller ones is refused after AUTH as incompatible.
    std::uint32_t min_epoch_bytes() const noexcept { return min_epoch_bytes_; }
    std::uint32_t credit_returns_per_window() const noexcept {
        return credit_returns_per_window_;
    }
    bool idle_epoch_rotation() const noexcept { return idle_epoch_rotation_; }

private:
    std::uint32_t max_frame_bytes_;
    std::uint32_t max_streams_;
    std::uint32_t max_queued_bytes_;
    std::uint32_t max_pending_opens_;
    std::uint32_t max_rekey_jobs_;
    std::uint32_t max_control_messages_;
    std::uint32_t max_packet_bytes_;
    std::uint32_t max_packet_batch_;
    std::optional<std::uint32_t> max_egress_mbps_;
    std::uint32_t max_epoch_bytes_;
    std::uint32_t credit_returns_per_window_;
    bool idle_epoch_rotation_;
    std::uint32_t min_epoch_bytes_;
};

// cluster: a server's membership in its operator's cluster. The list names
// the cluster's nodes and the operator signs it with the key in
// operator_key. peers is the node's private store of pairwise link secrets.
// state is the file where yumed keeps the highest list serial it has loaded,
// which it creates and replaces itself, so it must be somewhere yumed may
// write. routes is the operator-signed view of the cluster that clients get
// to choose routes. exit_service, when set, names the direct_tcp service
// whose destinations circuits may reach through this node. yumed verifies
// the list, the view and the store when it starts.
struct ClusterSettings final {
    FileReference operator_key;
    FileReference list;
    FileReference signature;
    FileReference peers;
    FileReference state;
    FileReference routes;
    FileReference routes_signature;
    std::optional<std::string> exit_service;
};

// control.socket: the owner-only control socket of yume or yumed, a
// normalized absolute UNIX socket path. Only processes of the same user can
// connect, and they can read the program's status. Absent means no control
// socket.
struct ControlSettings final {
    std::string socket_path;
};

// A client's circuits: every connection leaves through a circuit of hops
// servers of its operator's cluster (docs/protocol/CIRCUIT_1.md), 2 or 3,
// the entry being the server this kit reaches. min_hops, from 1 to hops, is
// the shortest route the user accepts without being asked, and 1 lets
// connections leave through the direct session. plain_http_allowed lets
// cleartext HTTP through circuits, which are refused it by default. The
// operator key verifies the routes view, of which routes and
// routes_signature are the kit's copy. state is where the client keeps the
// highest serial and newest view it has verified, so it must be writable.
// With circuits a packet adapter is refused, and SOCKS5 refuses UDP
// ASSOCIATE, since circuits carry TCP only.
struct CircuitSettings final {
    std::uint32_t hops;
    std::uint32_t min_hops;
    bool plain_http_allowed;
    FileReference operator_key;
    FileReference routes;
    FileReference routes_signature;
    FileReference state;
};

class Config final {
public:
    Config(const Config&) = default;
    Config(Config&&) = default;
    Config& operator=(const Config&) = delete;
    Config& operator=(Config&&) = delete;

    std::uint32_t schema() const noexcept { return kSchema; }
    Role role() const noexcept { return role_; }
    const Endpoint& endpoint() const noexcept { return endpoint_; }
    const Suite& suite() const noexcept { return suite_; }
    const Credentials& credentials() const noexcept { return credentials_; }
    const Cover& cover() const noexcept { return cover_; }
    const std::vector<Service>& services() const noexcept { return services_; }
    const std::vector<Adapter>& adapters() const noexcept { return adapters_; }
    const ResourceLimits& limits() const noexcept { return limits_; }
    const std::optional<ControlSettings>& control() const noexcept {
        return control_;
    }
    const std::optional<ClusterSettings>& cluster() const noexcept {
        return cluster_;
    }
    const std::optional<CircuitSettings>& circuits() const noexcept {
        return circuits_;
    }

private:
    Config(Role role, Endpoint endpoint, Suite suite, Credentials credentials,
           Cover cover, std::vector<Service> services,
           std::vector<Adapter> adapters, ResourceLimits limits,
           std::optional<ControlSettings> control,
           std::optional<ClusterSettings> cluster,
           std::optional<CircuitSettings> circuits)
        : role_(role),
          endpoint_(std::move(endpoint)),
          suite_(std::move(suite)),
          credentials_(std::move(credentials)),
          cover_(std::move(cover)),
          services_(std::move(services)),
          adapters_(std::move(adapters)),
          limits_(std::move(limits)),
          control_(std::move(control)),
          cluster_(std::move(cluster)),
          circuits_(std::move(circuits)) {}

    Role role_;
    Endpoint endpoint_;
    Suite suite_;
    Credentials credentials_;
    Cover cover_;
    std::vector<Service> services_;
    std::vector<Adapter> adapters_;
    ResourceLimits limits_;
    std::optional<ControlSettings> control_;
    std::optional<ClusterSettings> cluster_;
    std::optional<CircuitSettings> circuits_;

    friend Config Parse(const nlohmann::json& document);
};

// Parses an already materialized JSON value. The returned object owns only
// validated typed values; it retains no JSON representation.
Config Parse(const nlohmann::json& document);

// Values a client takes from its command line for one run. Each replaces one
// key before Parse validates the document, so it meets the same checks as a
// value in the file, and an error at its JSON pointer says the value came
// from the command line. Only keys whose values cannot change the wire image,
// authentication, encryption, admission, destination policy or leak
// protection are here: the numeric address dialled instead of resolving the
// host, which TLS and admission still authenticate, the loopback SOCKS5
// listener and the path of the owner-only control socket. The SOCKS5 values
// need exactly one socks5 adapter. A server
// document, or one too malformed to hold a key, keeps its own content, so
// Parse and the caller report the file's error.
struct RunSettings final {
    std::optional<std::string> connect_address;
    std::optional<std::string> socks5_listen_address;
    // Decimal text. Anything else reaches Parse as a string and fails there.
    std::optional<std::string> socks5_listen_port;
    // Replaces the control object, so a program that starts the client
    // chooses where its control socket lives.
    std::optional<std::string> control_socket;
};

// Host syntax: an IP literal or a DNS name of at most 253 bytes. Endpoint
// and cluster parsers additionally refuse IPv6 literals as server names
// because admission authenticates a DNS-form name. Numeric addresses remain
// valid in connect_address and cluster address.
bool IsEndpointHost(std::string_view value);
// An IPv4 or IPv6 literal, as endpoint.connect_address takes.
bool IsIpAddressLiteral(std::string_view value);
// One family's literal: a dotted quad without leading zeros, or IPv6 text in
// either case with at most one "::" and an optional dotted IPv4 tail. The C
// ABI checks a destination of a declared family by the same rule.
bool IsIpv4Literal(std::string_view value) noexcept;
bool IsIpv6Literal(std::string_view value) noexcept;

// Why value is no file reference, or null when it is one: a path of at most
// kMaxFileReferenceBytes without control characters, surrounding whitespace,
// home expansion, a URI scheme, a ".." component or inline key material.
// Every reader of a reference applies this rule, the identity stores' too.
const char* FileReferenceProblem(std::string_view value) noexcept;

// Bounds input and nesting, applies the run settings and delegates to Parse.
// No path is opened and no credential material is read by either entry
// point.
Config ParseJson(std::string_view text, const RunSettings& run = {});

}  // namespace yume::config::v1
