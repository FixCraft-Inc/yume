/*
 * YUME - Yume Universal Multiprotocol Engine
 * Copyright (C) 2026  FixCraft Inc.
 * Licensed under the GNU Affero General Public License v3.0 or later.
 */

#include "engine/session_engine.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cstring>
#include <deque>
#include <iterator>
#include <limits>
#include <mutex>
#include <new>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>

#include "common/bench_probe.hpp"
#include "engine/secure_erase.hpp"
#include "ytp/protocol.hpp"
#include "ytp/security.hpp"

namespace yume::engine {
namespace {

Status copy_failure(const Status& reason) noexcept {
    return Status::diagnostic(reason.code(), reason.message());
}

constexpr std::uint8_t kProtectedEnvelopeVersion = 1U;
constexpr std::size_t kClosePayloadBytes = 1U;
constexpr std::size_t kRekeyEpochBytes = 4U;
constexpr std::size_t kPingPayloadBytes = 8U;
// The round-trip estimate is the smallest sample of this window, so it
// follows a path that became slower. BBR keeps its minimum RTT the same way.
constexpr auto kRoundTripWindow = std::chrono::seconds(10);
// An outbound rotation starts once the epoch has used half of any of its
// limits: its bytes, its records or its send lifetime. The epoch keeps
// carrying records while REKEY_ACK is on its way, so on a path where half an
// epoch lasts longer than a round trip the sender never pauses. The limits
// themselves are unchanged and still end the epoch.
constexpr auto kRotationStartAge = ytp1::kEpochSendLifetime / 2;

std::size_t rekey_queue_reserve(const SessionLimits& limits) noexcept {
    return 2U * (ytp1::kFrameHeaderSize + kRekeyEpochBytes) +
           kProtectedEnvelopeBytes + limits.max_security_overhead +
           ytp1::kRekeyInitMessageBytes + ytp1::kRekeyAckMessageBytes;
}

std::size_t engine_control_reserve(const SessionLimits& limits) noexcept {
    // CREDIT is the largest engine obligation; CLOSE carries only one byte.
    return ytp1::kFrameHeaderSize + kProtectedEnvelopeBytes +
           limits.max_security_overhead + sizeof(std::uint32_t);
}

enum class StreamCloseCode : std::uint8_t {
    Normal = 0U,
    Unauthorized = 1U,
    Unsupported = 2U,
    HandlerFailure = 3U,
    Aborted = 4U,
    Settled = 5U,
};

EndpointRole peer_role(EndpointRole local_role) noexcept {
    return local_role == EndpointRole::Client ? EndpointRole::Server
                                               : EndpointRole::Client;
}

Result<EndpointRole> from_ytp_role(ytp1::EndpointRole role) {
    switch (role) {
    case ytp1::EndpointRole::Client:
        return Result<EndpointRole>(EndpointRole::Client);
    case ytp1::EndpointRole::Server:
        return Result<EndpointRole>(EndpointRole::Server);
    }
    return Result<EndpointRole>(Status(
        StatusCode::InvalidArgument, "unknown YTP/1 endpoint role"));
}

Result<ytp1::ServiceKind> to_ytp_service_kind(ServiceKind kind) {
    switch (kind) {
    case ServiceKind::ByteStream:
        return Result<ytp1::ServiceKind>(ytp1::ServiceKind::ByteStream);
    case ServiceKind::PacketChannel:
        return Result<ytp1::ServiceKind>(ytp1::ServiceKind::Packet);
    }
    return Result<ytp1::ServiceKind>(Status(
        StatusCode::InvalidArgument, "unknown engine service kind"));
}

Result<ServiceKind> from_ytp_service_kind(ytp1::ServiceKind kind) {
    switch (kind) {
    case ytp1::ServiceKind::ByteStream:
        return Result<ServiceKind>(ServiceKind::ByteStream);
    case ytp1::ServiceKind::Packet:
        return Result<ServiceKind>(ServiceKind::PacketChannel);
    }
    return Result<ServiceKind>(Status(
        StatusCode::InvalidArgument, "unknown YTP/1 service kind"));
}

Result<RouteDestination> from_ytp_destination(
    const ytp1::Destination& destination) {
    NetworkProtocol protocol = NetworkProtocol::Tcp;
    switch (destination.transport) {
    case ytp1::TransportProtocol::Tcp:
        protocol = NetworkProtocol::Tcp;
        break;
    case ytp1::TransportProtocol::Udp:
        protocol = NetworkProtocol::Udp;
        break;
    case ytp1::TransportProtocol::None:
        return Result<RouteDestination>(Status(
            StatusCode::InvalidArgument,
            "absent YTP destination cannot become a route destination"));
    default:
        return Result<RouteDestination>(Status(
            StatusCode::InvalidArgument,
            "YTP destination has an unknown transport"));
    }

    switch (destination.address_kind) {
    case ytp1::AddressKind::Ipv4: {
        std::array<std::uint8_t, 4> address{};
        std::copy_n(destination.address.begin(), address.size(),
                    address.begin());
        return RouteDestination::ipv4(protocol, address, destination.port);
    }
    case ytp1::AddressKind::Ipv6:
        return RouteDestination::ipv6(protocol, destination.address,
                                      destination.port);
    case ytp1::AddressKind::Dns:
        try {
            return RouteDestination::dns_name(
                protocol, destination.dns_name, destination.port);
        } catch (const std::bad_alloc&) {
            return Result<RouteDestination>(Status(
                StatusCode::ResourceExhausted,
                "route destination allocation failed"));
        }
    case ytp1::AddressKind::None:
        break;
    }
    return Result<RouteDestination>(Status(
        StatusCode::InvalidArgument,
        "YTP destination has an unknown address kind"));
}

Result<ytp1::Destination> to_ytp_destination(
    const RouteDestination& destination) {
    ytp1::Destination encoded;
    switch (destination.protocol()) {
    case NetworkProtocol::Tcp:
        encoded.transport = ytp1::TransportProtocol::Tcp;
        break;
    case NetworkProtocol::Udp:
        encoded.transport = ytp1::TransportProtocol::Udp;
        break;
    default:
        return Result<ytp1::Destination>(Status(
            StatusCode::InvalidArgument,
            "route destination has an unknown transport"));
    }
    encoded.port = destination.port();
    switch (destination.address_kind()) {
    case RouteAddressKind::Ipv4:
        encoded.address_kind = ytp1::AddressKind::Ipv4;
        encoded.address_length = 4U;
        std::copy(destination.address_bytes().begin(),
                  destination.address_bytes().end(), encoded.address.begin());
        break;
    case RouteAddressKind::Ipv6:
        encoded.address_kind = ytp1::AddressKind::Ipv6;
        encoded.address_length = 16U;
        std::copy(destination.address_bytes().begin(),
                  destination.address_bytes().end(), encoded.address.begin());
        break;
    case RouteAddressKind::DnsName:
        encoded.address_kind = ytp1::AddressKind::Dns;
        try {
            encoded.dns_name.assign(destination.dns_name());
        } catch (const std::bad_alloc&) {
            return Result<ytp1::Destination>(Status(
                StatusCode::ResourceExhausted,
                "route destination allocation failed"));
        }
        break;
    }
    return Result<ytp1::Destination>(std::move(encoded));
}

Result<AuthenticationMessageKind> from_ytp_auth_kind(
    ytp1::AuthMessageType kind) {
    switch (kind) {
    case ytp1::AuthMessageType::Challenge:
        return Result<AuthenticationMessageKind>(
            AuthenticationMessageKind::Challenge);
    case ytp1::AuthMessageType::Response:
        return Result<AuthenticationMessageKind>(
            AuthenticationMessageKind::Response);
    case ytp1::AuthMessageType::Accepted:
        return Result<AuthenticationMessageKind>(
            AuthenticationMessageKind::Accepted);
    case ytp1::AuthMessageType::RekeyInit:
    case ytp1::AuthMessageType::RekeyAck:
        return Result<AuthenticationMessageKind>(Status(
            StatusCode::FailedPrecondition,
            "rekey message is not valid in the AUTH exchange"));
    }
    return Result<AuthenticationMessageKind>(Status(
        StatusCode::InvalidArgument, "unknown YTP/1 AUTH message kind"));
}

ytp1::RecordType auth_record_type(AuthenticationMessageKind kind) noexcept {
    switch (kind) {
    case AuthenticationMessageKind::Challenge:
    case AuthenticationMessageKind::Response:
        return ytp1::RecordType::Auth;
    case AuthenticationMessageKind::Accepted:
        return ytp1::RecordType::AuthResult;
    }
    return ytp1::RecordType::Auth;
}

std::span<const std::uint8_t> as_u8(
    std::span<const std::byte> input) noexcept {
    return {reinterpret_cast<const std::uint8_t*>(input.data()), input.size()};
}

std::span<const std::byte> as_bytes(
    std::span<const std::uint8_t> input) noexcept {
    return {reinterpret_cast<const std::byte*>(input.data()), input.size()};
}

std::span<const std::byte> text_bytes(std::string_view input) noexcept {
    return {reinterpret_cast<const std::byte*>(input.data()), input.size()};
}

std::uint32_t read_u32(std::span<const std::byte> input,
                       std::size_t offset) noexcept {
    return (static_cast<std::uint32_t>(input[offset]) << 24U) |
           (static_cast<std::uint32_t>(input[offset + 1U]) << 16U) |
           (static_cast<std::uint32_t>(input[offset + 2U]) << 8U) |
           static_cast<std::uint32_t>(input[offset + 3U]);
}

std::uint64_t read_u64(std::span<const std::byte> input,
                       std::size_t offset) noexcept {
    std::uint64_t value = 0U;
    for (std::size_t index = 0U; index < 8U; ++index) {
        value = (value << 8U) |
                static_cast<std::uint64_t>(input[offset + index]);
    }
    return value;
}

void write_u32(std::span<std::byte> output,
               std::size_t offset,
               std::uint32_t value) noexcept {
    output[offset] = static_cast<std::byte>(value >> 24U);
    output[offset + 1U] = static_cast<std::byte>(value >> 16U);
    output[offset + 2U] = static_cast<std::byte>(value >> 8U);
    output[offset + 3U] = static_cast<std::byte>(value);
}

void write_u64(std::span<std::byte> output,
               std::size_t offset,
               std::uint64_t value) noexcept {
    for (std::size_t index = 0U; index < 8U; ++index) {
        const std::size_t shift = (7U - index) * 8U;
        output[offset + index] = static_cast<std::byte>(value >> shift);
    }
}

Status protocol_failure(std::string_view message) {
    return Status(StatusCode::FailedPrecondition, message);
}

// Neither side can raise the other's maximum, so limits that leave no common
// key epoch end the session. Both sides reach the same decision from the same
// two manifests, so neither needs a refusal message.
Status epoch_overlap(const ytp1::CapabilityManifest& local,
                     const ytp1::CapabilityManifest& peer) {
    const std::uint32_t session_epoch =
        std::min(local.max_epoch_bytes, peer.max_epoch_bytes);
    if (session_epoch < local.min_epoch_bytes) {
        return Status(StatusCode::Incompatible,
                      "the peer accepts only key epochs smaller than this "
                      "side's minimum");
    }
    if (session_epoch < peer.min_epoch_bytes) {
        return Status(StatusCode::Incompatible,
                      "the peer requires key epochs larger than this side "
                      "accepts");
    }
    return Status::success();
}

// The capability manifest in a canonical AUTH message, if it carries one.
std::optional<ytp1::CapabilityManifest> auth_capability_manifest(
    std::span<const std::byte> message) {
    const auto decoded = ytp1::DecodeAuthRecord(as_u8(message));
    if (!decoded.ok()) return std::nullopt;
    for (const ytp1::AuthField& field : decoded.value->fields) {
        if (field.id !=
            static_cast<std::uint16_t>(ytp1::AuthFieldId::CapabilityManifest)) {
            continue;
        }
        auto manifest = ytp1::DecodeCapabilityManifest(field.value);
        if (!manifest.ok()) return std::nullopt;
        return std::move(*manifest.value);
    }
    return std::nullopt;
}

Status validate_limits(const SessionLimits& limits) {
    if (limits.max_frame_payload <
            kRekeyEpochBytes + ytp1::kRekeyInitMessageBytes ||
        limits.max_frame_payload > ytp1::kDefaultMaxFramePayload ||
        limits.max_frame_payload > ytp1::kMinEpochPayloadBytes) {
        return Status(StatusCode::InvalidArgument,
                      "session frame limit is outside the YTP/1 bound");
    }
    if (limits.max_streams == 0U ||
        limits.max_streams > ytp1::kMaxCapabilityConcurrentStreams ||
        limits.max_pending_opens == 0U ||
        limits.max_pending_opens > limits.max_streams) {
        return Status(StatusCode::InvalidArgument,
                      "session stream or pending-open limit is invalid");
    }
    if (limits.max_control_messages < 3U || limits.max_queued_bytes == 0U ||
        limits.max_queued_bytes > kMaxSessionQueuedBytes ||
        limits.max_stream_queued_bytes == 0U ||
        limits.max_stream_queued_bytes > limits.max_queued_bytes) {
        return Status(StatusCode::InvalidArgument,
                      "session queue limits are invalid");
    }
    if (limits.max_packet_size == 0U ||
        limits.max_packet_size > limits.max_frame_payload) {
        return Status(StatusCode::InvalidArgument,
                      "session packet limit exceeds the frame limit");
    }
    if (limits.initial_connection_credit == 0U ||
        limits.initial_connection_credit > limits.max_connection_credit ||
        limits.max_connection_credit > ytp1::kMaxCreditIncrement ||
        limits.max_connection_credit > limits.max_queued_bytes ||
        limits.initial_stream_credit == 0U ||
        limits.initial_stream_credit > limits.max_stream_credit ||
        limits.max_stream_credit > limits.max_connection_credit ||
        limits.credit_returns_per_window < 2U ||
        limits.credit_returns_per_window > kMaxSessionCreditReturns ||
        (limits.credit_returns_per_window &
         (limits.credit_returns_per_window - 1U)) != 0U) {
        return Status(StatusCode::InvalidArgument,
                      "session flow-credit limits are invalid");
    }
    if (!ytp1::IsValidEpochPayloadBytes(limits.max_epoch_bytes) ||
        !ytp1::IsValidEpochPayloadBytes(limits.min_epoch_bytes)) {
        return Status(StatusCode::InvalidArgument,
                      "session epoch size is not a power of two from 1 MiB "
                      "through 64 MiB");
    }
    if (limits.min_epoch_bytes > limits.max_epoch_bytes) {
        return Status(StatusCode::InvalidArgument,
                      "session minimum epoch exceeds its maximum");
    }
    if (limits.max_concurrent_rekeys < 2U ||
        limits.max_concurrent_rekeys > kMaxSessionConcurrentRekeys ||
        limits.max_rekey_payload < ytp1::kRekeyInitMessageBytes ||
        limits.max_rekey_payload > kMaxSessionRekeyPayloadBytes ||
        limits.max_security_overhead >
            kMaxSessionSecurityOverheadBytes) {
        return Status(StatusCode::InvalidArgument,
                      "session rekey or security-overhead limit is invalid");
    }
    if (limits.max_queued_bytes <=
        rekey_queue_reserve(limits) + engine_control_reserve(limits)) {
        return Status(StatusCode::InvalidArgument,
                      "session queue cannot reserve rekey and engine controls");
    }
    if (limits.rekey_ack_timeout <= std::chrono::milliseconds::zero() ||
        limits.rekey_ack_timeout > kMaxRekeyAckTimeout) {
        return Status(StatusCode::InvalidArgument,
                      "session rekey acknowledgement timeout is invalid");
    }
    return Status::success();
}

template <typename Completion, typename... Args>
void invoke_noexcept(Completion& completion, Args&&... args) noexcept {
    if (!completion) {
        return;
    }
    try {
        completion(std::forward<Args>(args)...);
    } catch (...) {
        // Application callbacks are containment boundaries.
    }
}

}  // namespace

Status validate_session_limits(const SessionLimits& limits) {
    return validate_limits(limits);
}

class EngineStreamResponder final : public StreamResponder {
public:
    EngineStreamResponder(std::weak_ptr<SessionEngine> engine,
                          StreamId stream_id,
                          ServiceKind service_kind,
                          ExecutorAffinity affinity,
                          std::size_t max_write_size) noexcept
        : engine_(std::move(engine)),
          stream_id_(stream_id),
          service_kind_(service_kind),
          affinity_(affinity),
          max_write_size_(max_write_size) {}

    ExecutorAffinity executor_affinity() const noexcept override {
        return affinity_;
    }
    ServiceKind service_kind() const noexcept override {
        return service_kind_;
    }
    std::size_t max_write_size() const noexcept override {
        return max_write_size_;
    }
    bool terminated() const noexcept override;

    void async_read(CancellationToken cancellation,
                    ReadCompletion completion) override;
    void async_write(Buffer payload,
                     CancellationToken cancellation,
                     WriteCompletion completion) override;
    Status shutdown_write() noexcept override;
    void close(Status reason) noexcept override;

    // Called under the engine lock when the peer FIN has been reached with no
    // undelivered inbound record. The engine may retire the stream entry
    // before the application's next read, so the responder keeps this outcome.
    void mark_end_of_stream() noexcept {
        end_of_stream_.store(true, std::memory_order_release);
    }
    void mark_terminated() noexcept {
        terminated_.store(true, std::memory_order_release);
    }

private:
    std::weak_ptr<SessionEngine> engine_;
    StreamId stream_id_;
    ServiceKind service_kind_;
    ExecutorAffinity affinity_;
    std::size_t max_write_size_{0U};
    std::atomic<bool> end_of_stream_{false};
    std::atomic<bool> terminated_{false};
};

class SessionEngine::Impl final {
public:
    Impl(std::shared_ptr<const EngineGraph> graph,
         std::unique_ptr<Carrier> carrier,
         std::unique_ptr<SessionSecurityProvider> security,
         SessionLimits limits,
         std::vector<std::byte> local_capabilities,
         ytp1::CapabilityManifest local_manifest)
        : graph_(std::move(graph)),
          carrier_(std::move(carrier)),
          security_(std::move(security)),
          limits_(limits),
          local_capabilities_(std::move(local_capabilities)),
          local_manifest_(std::move(local_manifest)),
          next_local_stream_id_(graph_->local_role() == EndpointRole::Client
                                    ? 1U
                                    : 2U),
          affinity_(carrier_->executor_affinity()) {}

    void bind(SessionEngine* owner) noexcept { owner_ = owner; }

    ExecutorAffinity executor_affinity() const noexcept { return affinity_; }

    SessionState state() const noexcept {
        std::lock_guard<std::mutex> lock(mutex_);
        return state_;
    }

    SessionTraffic traffic() const noexcept {
        SessionTraffic counts;
        counts.payload_bytes_sent = payload_bytes_sent_.load(std::memory_order_relaxed);
        counts.payload_bytes_received = payload_bytes_received_.load(std::memory_order_relaxed);
        counts.record_bytes_sent = record_bytes_sent_.load(std::memory_order_relaxed);
        counts.record_bytes_received = record_bytes_received_.load(std::memory_order_relaxed);
        return counts;
    }

    std::optional<std::uint32_t> epoch_bytes() const noexcept {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!epoch_negotiated_) return std::nullopt;
        return epoch_payload_bytes_;
    }

    Status terminal_status() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return terminal_status_;
    }

    Result<PeerEvidence> authenticated_peer() const;

    void async_start(StartCompletion completion);
    Status notify_when_closed(ClosedCompletion completion);
    void async_open(std::string_view service_name,
                    ServiceKind service_kind,
                    std::optional<RouteDestination> destination,
                    CancellationToken cancellation,
                    OpenCompletion completion);
    Status initiate_rekey();
    std::optional<std::chrono::steady_clock::time_point> rekey_deadline() const noexcept;
    bool expire_rekey(std::chrono::steady_clock::time_point now) noexcept;
    std::optional<std::chrono::steady_clock::time_point> rotation_deadline()
        const noexcept;
    Status rotate_aged_epoch(
        std::chrono::steady_clock::time_point now) noexcept;
    Status notify_on_epoch_start(std::function<void()> observer);
    void stop(Status reason, bool failed) noexcept;

    void stream_read(StreamId stream_id,
                     CancellationToken cancellation,
                     StreamResponder::ReadCompletion completion);
    void stream_write(StreamId stream_id,
                      Buffer payload,
                      CancellationToken cancellation,
                      StreamResponder::WriteCompletion completion);
    Status stream_shutdown(StreamId stream_id) noexcept;
    void stream_close(StreamId stream_id, Status reason) noexcept;

private:
    struct PendingWrite final {
        PendingWrite(std::uint64_t operation_id_value,
                     Buffer value,
                     StreamResponder::WriteCompletion callback) noexcept
            : operation_id(operation_id_value),
              payload(std::move(value)),
              completion(std::move(callback)) {}

        std::uint64_t operation_id{0U};
        Buffer payload;
        StreamResponder::WriteCompletion completion;
        CancellationRegistration cancellation;
    };

    struct PendingRead final {
        PendingRead(std::uint64_t operation_id_value,
                    StreamResponder::ReadCompletion callback) noexcept
            : operation_id(operation_id_value),
              completion(std::move(callback)) {}

        std::uint64_t operation_id{0U};
        StreamResponder::ReadCompletion completion;
        CancellationRegistration cancellation;
    };

    // Receive credit for the connection or one stream. The peer may hold
    // `size` less what this side holds or has consumed without returning.
    struct ReceiveWindow final {
        std::uint64_t size{0U};
        std::uint64_t unreturned{0U};
        // Returned or grown credit that no grant record carries yet.
        std::uint64_t owed{0U};
        // Credit carried by grant records behind the rekey barrier. It joins
        // inbound credit when its record enters the wire queue.
        std::uint64_t granting{0U};
        // Grant records accepted but not yet sent. While
        // credit_returns_per_window of them wait, later returns coalesce.
        std::uint32_t grants_queued{0U};
        std::optional<std::chrono::steady_clock::time_point> last_return;
    };

    enum class ControlKind { None, Credit, Fin, Terminal, Settlement };

    struct EngineControl final {
        ControlKind kind{ControlKind::None};
        StreamId stream_id{StreamId::control()};
        std::uint32_t increment{0U};
        // A deferred record retains its stream slot across rekey flushing.
        bool reserved{false};
    };

    enum class QueueAdmission { Unattempted, Refused, Accepted };
    // Room in the outbound budget taken for one record before it is queued.
    // The record takes it over, so nothing else can use the room first. What
    // it does not take is returned here. Destroy it without holding mutex_.
    struct RecordReservation final {
        Impl& owner;
        std::size_t bytes;
        ~RecordReservation() noexcept {
            if (bytes == 0U) return;
            std::lock_guard<std::mutex> lock(owner.mutex_);
            // stop() resets all queue accounting.
            if (!owner.terminal_locked()) owner.queued_wire_bytes_ -= bytes;
        }
    };

    struct StreamStateData final {
        StreamStateData(StreamId value,
                        std::string name,
                        ServiceKind kind_value,
                        bool opened_by_peer_value)
            : id(value),
              service_name(std::move(name)),
              kind(kind_value),
              opened_by_peer(opened_by_peer_value) {}

        bool expects_peer_settlement() const noexcept {
            // A terminal CLOSE cannot discharge the peer's settlement after
            // both FINs. The FIN flags retain that obligation across abort.
            return terminal_sent || (local_write_closed && peer_write_closed);
        }

        StreamId id;
        std::string service_name;
        ServiceKind kind;
        bool opened_by_peer{false};
        bool closed{false};
        bool opening{true};
        bool open_published{false};
        bool acceptance_ready{false};
        bool terminal_sent{false};
        bool terminal_received{false};
        bool settlement_sent{false};
        bool settlement_received{false};
        bool fin_owed{false};
        std::optional<StreamCloseCode> terminal_owed;
        bool settlement_owed{false};
        bool fin_queued{false};
        bool terminal_queued{false};
        bool settlement_queued{false};
        std::size_t queued_controls{0U};
        OpenCompletion open_completion;
        CancellationRegistration open_cancellation;
        bool local_write_shutdown_requested{false};
        bool local_write_closed{false};
        bool peer_write_closed{false};
        std::uint64_t outbound_credit{0U};
        std::uint64_t inbound_credit{0U};
        // The largest receive window this stream may grow to: the session's
        // stream maximum, or a service's lower cap for a stream the peer
        // opened.
        std::uint32_t max_receive_credit{0U};
        ReceiveWindow receive_window;
        // The largest packet the peer has sent on a packet channel. A packet
        // cannot be split to spend the last of the stream's credit.
        std::uint64_t largest_packet{0U};
        std::size_t inbound_queued_bytes{0U};
        std::size_t outbound_queued_bytes{0U};
        std::size_t outbound_publications{0U};
        std::deque<ReceivedRecord> inbound;
        std::optional<PendingRead> pending_read;
        std::deque<PendingWrite> pending_writes;
        // The last pending write found the session's outbound budget full and
        // waits for room. No byte count includes it until it is admitted.
        bool write_waiting{false};
        std::shared_ptr<EngineStreamResponder> responder;
    };

    struct OutboundItem final {
        OutboundItem(Buffer value, bool is_control_value,
                     std::size_t completion_bytes_value,
                     Carrier::SendCompletion callback,
                     EngineControl control_value) noexcept
            : wire(std::move(value)),
              is_control(is_control_value),
              completion_bytes(completion_bytes_value),
              completion(std::move(callback)),
              control(control_value) {}

        Buffer wire;
        bool is_control{false};
        std::size_t completion_bytes{0U};
        Carrier::SendCompletion completion;
        EngineControl control;
    };

    struct ActiveSend final {
        bool is_control{false};
        std::size_t wire_bytes{0U};
        std::size_t completion_bytes{0U};
        Carrier::SendCompletion completion;
        EngineControl control;
    };

    struct DeferredRecord final {
        DeferredRecord(ytp1::RecordType type_value, StreamId stream_id_value,
                       Buffer value, bool is_control_value,
                       std::size_t completion_bytes_value,
                       Carrier::SendCompletion callback,
                       EngineControl control_value) noexcept
            : type(type_value),
              stream_id(stream_id_value),
              payload(std::move(value)),
              is_control(is_control_value),
              completion_bytes(completion_bytes_value),
              completion(std::move(callback)),
              control(control_value) {}

        ytp1::RecordType type;
        StreamId stream_id;
        Buffer payload;
        bool is_control{false};
        std::size_t completion_bytes{0U};
        Carrier::SendCompletion completion;
        EngineControl control;
    };

    Status initialize_security();
    Status handle_start_output(AuthenticationOutput output);
    Status handle_authentication_record(ytp1::RecordType outer_type,
                                        std::span<const std::byte> payload);
    Status validate_auth_message(AuthenticationMessageKind expected_kind,
                                 EndpointRole expected_sender,
                                 std::span<const std::byte> encoded) const;
    Status accept_established_output(AuthenticationOutput& output);
    Status advertise_post_authentication_state();

    Status enqueue_record(ytp1::RecordType type, StreamId stream_id,
                          std::span<const std::byte> payload, bool protect,
                          bool is_control, std::size_t completion_bytes = 0U,
                          Carrier::SendCompletion completion = {},
                          bool bypass_rekey_barrier = false,
                          QueueAdmission* admission = nullptr,
                          EngineControl control = {ControlKind::None,
                                                   StreamId::control(), 0U,
                                                   false},
                          RecordReservation* reserved = nullptr);
    Status defer_record(ytp1::RecordType type, StreamId stream_id,
                        std::span<const std::byte> payload, bool is_control,
                        std::size_t completion_bytes,
                        Carrier::SendCompletion completion,
                        QueueAdmission* admission, EngineControl control,
                        RecordReservation* reserved);
    Status flush_deferred_records();
    std::size_t outbound_queue_limit() const noexcept {
        return limits_.max_queued_bytes - rekey_queue_reserve(limits_);
    }
    std::size_t application_queue_limit() const noexcept {
        return outbound_queue_limit() - engine_control_reserve(limits_);
    }
    std::size_t protected_record_overhead() const noexcept {
        return ytp1::kFrameHeaderSize + kProtectedEnvelopeBytes +
               security_->max_sealed_overhead();
    }
    // An admitted write is charged its storage and its record's overhead, so
    // its record always fits in what the write held.
    std::size_t write_charge(std::size_t storage_bytes) const noexcept {
        return storage_bytes + protected_record_overhead();
    }
    bool write_fits_locked(std::size_t storage_bytes) const noexcept;
    void admit_waiting_writes_locked() noexcept;
    template <typename Predicate>
    std::shared_ptr<StreamStateData> next_stream_locked(
        std::uint32_t after, Predicate eligible) const noexcept;
    bool grant_slot_free(const ReceiveWindow& window) const noexcept {
        return window.grants_queued < limits_.credit_returns_per_window;
    }
    Status reserve_control_locked(EngineControl& control) noexcept;
    Status admit_control_locked(const EngineControl& control) noexcept;
    void complete_control_locked(const EngineControl& control,
                                 bool admitted) noexcept;
    bool select_owed_control_locked(EngineControl& control,
                                    StreamCloseCode& close) noexcept;
    Status drain_owed_controls() noexcept;
    void complete_local_acceptance(StreamId stream_id) noexcept;
    bool retire_stream_locked(StreamId stream_id) noexcept;
    void collect_stream_credit_locked(StreamStateData& stream) noexcept;
    Result<Buffer> encode_frame(ytp1::RecordType type,
                                StreamId stream_id,
                                std::span<const std::byte> payload) const;
    Result<Buffer> protect_frame(Buffer plaintext,
                                 RecordKeyToken token);
    void request_send_pump() noexcept;
    void on_send_complete(Status status, std::size_t transferred) noexcept;

    void request_receive_pump() noexcept;
    void on_receive(Result<ReceivedRecord> result) noexcept;
    Status process_received(ReceivedRecord record);
    Status process_protected_record(ReceivedRecord record);
    Status process_decoded_record(const ytp1::RecordView& record,
                                  CarrierCredit outer_credit);

    Status process_capabilities(std::span<const std::byte> payload);
    Status process_open(const ytp1::RecordView& record);
    Status process_application_data(const ytp1::RecordView& record,
                                    CarrierCredit outer_credit);
    Status process_close(const ytp1::RecordView& record);
    Status process_connection_credit(std::span<const std::byte> payload);
    Status process_stream_credit(const ytp1::RecordView& record);
    void complete_peer_open(StreamId stream_id, Status status) noexcept;
    Status abort_stream(StreamId stream_id, StreamCloseCode code, Status reason);
    Status settle_handshake(StreamId stream_id);
    void cancel_open(StreamId stream_id) noexcept;
    Status process_rekey_init(std::span<const std::byte> payload);
    Status process_rekey_ack(std::span<const std::byte> payload);

    void return_receive_credit(StreamId stream_id,
                               std::size_t bytes) noexcept;
    void take_connection_credit_locked(bool due, std::uint64_t growth) noexcept;
    std::uint64_t return_threshold(std::uint64_t window, std::uint64_t packet,
                                   std::uint64_t maximum) const noexcept;
    void note_packet_locked(StreamStateData& stream,
                            std::size_t bytes) noexcept;
    std::uint64_t grow_window_locked(
        ReceiveWindow& window, std::uint64_t maximum,
        std::chrono::steady_clock::time_point now) const noexcept;
    void sample_round_trip_locked(
        std::chrono::steady_clock::time_point sent,
        std::chrono::steady_clock::time_point now) noexcept;
    void drain_pending_writes() noexcept;
    Status finish_stream_shutdown_if_ready(StreamId stream_id) noexcept;
    void remove_stream(StreamId stream_id, Status reason) noexcept;
    void cancel_pending_read(StreamId stream_id,
                             std::uint64_t operation_id,
                             Status reason) noexcept;
    void cancel_pending_write(StreamId stream_id,
                              std::uint64_t operation_id,
                              Status reason) noexcept;

    const ytp1::Capability* local_capability(
        std::string_view name,
        ServiceKind kind) const noexcept;
    const ytp1::Capability* peer_capability(
        std::string_view name,
        ServiceKind kind) const noexcept;
    std::size_t service_stream_count_locked(std::string_view name,
                                            ServiceKind kind) const noexcept;
    void fail(Status status) noexcept;
    void notify_if_teardown_complete() noexcept;
    bool terminal_locked() const noexcept {
        return state_ == SessionState::Closing ||
               state_ == SessionState::Closed ||
               state_ == SessionState::Failed;
    }

    std::weak_ptr<SessionEngine> weak_owner() const noexcept {
        return owner_ ? owner_->weak_from_this()
                      : std::weak_ptr<SessionEngine>{};
    }

    SessionEngine* owner_{nullptr};
    std::shared_ptr<const EngineGraph> graph_;
    std::unique_ptr<Carrier> carrier_;
    std::unique_ptr<SessionSecurityProvider> security_;
    SessionLimits limits_;
    std::vector<std::byte> local_capabilities_;
    ytp1::CapabilityManifest local_manifest_;

    mutable std::mutex mutex_;
    std::mutex security_mutex_;
    // Serializes protected token allocation, one-use sealing, and queue
    // publication so concurrent callers cannot put sequence N+1 on the
    // carrier before sequence N. ACK settlement takes this lock before
    // security_mutex_ or mutex_ so deferred publication cannot miss its flush.
    std::mutex outbound_record_mutex_;
    SessionState state_{SessionState::Created};
    Status terminal_status_{};
    StartCompletion start_completion_;
    ClosedCompletion closed_completion_;
    // Shared so a sender can take it under the lock without allocating and
    // run it after releasing the lock.
    std::shared_ptr<const std::function<void()>> epoch_observer_;
    bool epoch_observer_registered_{false};
    Status deferred_closed_status_;
    bool closed_observer_registered_{false};
    bool teardown_drained_{false};
    bool teardown_complete_{false};
    std::optional<AuthenticationMessageKind> expected_auth_kind_;
    std::optional<PeerEvidence> authenticated_peer_;
    std::vector<std::byte> authenticated_peer_capabilities_;
    ytp1::CapabilityManifest peer_manifest_;

    std::unordered_map<std::uint32_t, std::shared_ptr<StreamStateData>>
        streams_;
    std::uint32_t next_local_stream_id_{0U};
    bool local_stream_ids_exhausted_{false};
    std::uint32_t last_peer_stream_id_{0U};
    std::uint32_t pending_opens_{0U};
    std::uint64_t next_operation_id_{1U};
    bool operation_ids_exhausted_{false};
    std::size_t pending_write_bytes_{0U};
    // One publisher gives every credit-ready stream one record per turn.
    // The cursor survives credit/rekey stalls and callback re-entry.
    std::uint32_t last_scheduled_stream_id_{0U};
    bool pending_writes_draining_{false};
    // Waiting writes are admitted in the same turn order.
    std::uint32_t last_admitted_stream_id_{0U};
    bool writes_await_room_{false};
    std::size_t inbound_queued_bytes_{0U};

    std::uint64_t outbound_connection_credit_{0U};
    std::uint64_t inbound_connection_credit_{0U};
    ReceiveWindow connection_window_;
    bool controls_draining_{false};
    bool controls_drain_again_{false};
    // Set whenever a stream obligation may have become sendable and cleared
    // by a scan that finds none, so a drain per record need not visit every
    // stream.
    bool stream_controls_owed_{false};
    // Round trips timed locally from this side's AUTH flight to the peer's
    // answer and from each REKEY_INIT to its ACK. Neither adds a record.
    std::optional<std::chrono::steady_clock::duration> round_trip_;
    std::chrono::steady_clock::time_point round_trip_expiry_{};
    std::optional<std::chrono::steady_clock::time_point> auth_flight_sent_;

    std::uint32_t outbound_epoch_{0U};
    std::uint32_t inbound_epoch_{0U};
    std::uint64_t next_outbound_sequence_{0U};
    std::uint64_t next_inbound_sequence_{0U};
    bool outbound_sequence_exhausted_{false};
    bool inbound_sequence_exhausted_{false};
    bool outbound_rekey_pending_{false};
    bool outbound_rekey_expired_{false};
    std::chrono::steady_clock::time_point outbound_rekey_started_{};
    std::chrono::steady_clock::time_point outbound_rekey_deadline_{};
    std::uint64_t outbound_epoch_bytes_{0U};
    std::uint64_t outbound_epoch_records_{0U};
    std::uint64_t inbound_epoch_bytes_{0U};
    std::uint64_t inbound_epoch_records_{0U};
    // After the peer's REKEY_INIT the peer may keep sending in the epoch it
    // is leaving until its first record of the new one, which closes it.
    bool inbound_previous_open_{false};
    std::uint64_t inbound_previous_bytes_{0U};
    std::uint64_t inbound_previous_records_{0U};
    std::uint32_t epoch_payload_bytes_{ytp1::kMinEpochPayloadBytes};
    std::uint64_t epoch_record_limit_{
        ytp1::EpochRecordLimit(ytp1::kMinEpochPayloadBytes)};
    bool epoch_negotiated_{false};
    std::chrono::steady_clock::time_point outbound_epoch_first_send_{};
    std::uint32_t outbound_rekey_epoch_{0U};
    std::uint32_t rekey_work_{0U};
#if YUME_ENABLE_DEV_DIAGNOSTICS
    // Benchmark probes only (common/bench_probe.hpp), guarded by mutex_.
    bench_probe::Count probe_rotation_reason_{bench_probe::Count::RotationAged};
    bench_probe::Stamp probe_rotation_started_;
    bench_probe::Stamp probe_deferred_since_;
#endif

    std::deque<OutboundItem> outbound_queue_;
    std::deque<DeferredRecord> deferred_records_;
    std::optional<ActiveSend> active_send_;
    std::size_t queued_wire_bytes_{0U};
    std::uint32_t queued_control_messages_{0U};
    // Independent monotonic counters for SessionTraffic. No invariant spans
    // them, so relaxed ordering suffices.
    std::atomic<std::uint64_t> payload_bytes_sent_{0U};
    std::atomic<std::uint64_t> payload_bytes_received_{0U};
    std::atomic<std::uint64_t> record_bytes_sent_{0U};
    std::atomic<std::uint64_t> record_bytes_received_{0U};
    bool send_in_progress_{false};
    std::size_t send_completions_in_progress_{0U};
    bool send_pump_running_{false};
    bool send_pump_again_{false};

    bool receive_in_progress_{false};
    bool receive_pump_running_{false};
    bool receive_pump_again_{false};
    CancellationSource cancellation_;
    ExecutorAffinity affinity_;
};

Result<std::shared_ptr<SessionEngine>> SessionEngine::create(
    std::shared_ptr<const EngineGraph> graph,
    std::unique_ptr<Carrier> carrier,
    SessionLimits limits) try {
    if (!graph || !carrier) {
        return Result<std::shared_ptr<SessionEngine>>(Status(
            StatusCode::InvalidArgument,
            "session graph and carrier are required"));
    }
    const Status limit_status = validate_session_limits(limits);
    if (!limit_status.ok()) {
        return Result<std::shared_ptr<SessionEngine>>(limit_status);
    }
    if (graph->suite().wire_protocol() != "YTP/1") {
        return Result<std::shared_ptr<SessionEngine>>(Status(
            StatusCode::ProviderMismatch,
            "engine graph is not an exact YTP/1 composition"));
    }
    const ProviderRequirement* secure_requirement =
        graph->suite().provider_requirement(ProviderKind::SecureChannel);
    const ProviderRequirement* carrier_requirement =
        graph->suite().provider_requirement(ProviderKind::Carrier);
    if (!secure_requirement || !carrier_requirement ||
        !secure_requirement->required_capabilities().contains(
            Capability::Tls13)) {
        return Result<std::shared_ptr<SessionEngine>>(Status(
            StatusCode::ProviderMismatch,
            "YTP/1 requires exact TLS 1.3 and carrier provenance"));
    }
    const auto descriptor_matches = [](
        const ProviderDescriptor& descriptor,
        const ProviderRequirement& requirement) noexcept {
        return descriptor.kind() == requirement.kind() &&
               descriptor.provider_id() == requirement.provider_id() &&
               descriptor.api_version() == requirement.api_version() &&
               descriptor.capabilities().contains_all(
                   requirement.required_capabilities());
    };
    if (!descriptor_matches(carrier->descriptor(), *carrier_requirement) ||
        !descriptor_matches(carrier->secure_channel().descriptor(),
                            *secure_requirement)) {
        return Result<std::shared_ptr<SessionEngine>>(Status(
            StatusCode::ProviderMismatch,
            "carrier or secure-channel instance does not match the frozen graph"));
    }
    const auto factory = graph->session_security_provider_factory();
    if (!factory) {
        return Result<std::shared_ptr<SessionEngine>>(Status(
            StatusCode::FailedPrecondition,
            "frozen engine graph lacks its security-provider factory"));
    }
    Result<std::unique_ptr<SessionSecurityProvider>> created_security(Status(
        StatusCode::Internal,
        "security-provider factory did not return an instance"));
    try {
        created_security = factory->create(graph->local_role());
    } catch (const std::bad_alloc&) {
        return Result<std::shared_ptr<SessionEngine>>(Status(
            StatusCode::ResourceExhausted,
            "security-provider factory allocation failed"));
    } catch (...) {
        return Result<std::shared_ptr<SessionEngine>>(Status(
            StatusCode::Internal,
            "security-provider factory threw"));
    }
    if (!created_security.ok()) {
        return Result<std::shared_ptr<SessionEngine>>(
            created_security.status());
    }
    std::unique_ptr<SessionSecurityProvider> security_provider =
        std::move(created_security).take_value();
    if (!security_provider ||
        security_provider->provider_id() !=
            factory->descriptor().provider_id() ||
        security_provider->suite_id() != ytp1::kSuiteId) {
        return Result<std::shared_ptr<SessionEngine>>(Status(
            StatusCode::ProviderMismatch,
            "security provider ID or YTP/1 suite does not match"));
    }
    const auto required_parameters =
        as_bytes(ytp1::RequiredSecurityParameters());
    const auto provider_parameters =
        security_provider->security_parameters();
    if (!std::equal(required_parameters.begin(), required_parameters.end(),
                    provider_parameters.begin(), provider_parameters.end())) {
        return Result<std::shared_ptr<SessionEngine>>(Status(
            StatusCode::ProviderMismatch,
            "security provider parameters do not exactly match YTP/1"));
    }
    if (security_provider->max_sealed_overhead() >
            limits.max_security_overhead ||
        security_provider->max_sealed_overhead() >
            kMaxSessionSecurityOverheadBytes) {
        return Result<std::shared_ptr<SessionEngine>>(Status(
            StatusCode::ProviderMismatch,
            "security provider overhead exceeds the configured bound"));
    }
    if (!carrier->executor_affinity().valid() ||
        carrier->secure_channel().executor_affinity() !=
            carrier->executor_affinity()) {
        return Result<std::shared_ptr<SessionEngine>>(Status(
            StatusCode::ProviderMismatch,
            "carrier and secure-channel executor affinity do not match"));
    }
    if (carrier->secure_channel().peer_evidence().peer_role() !=
        peer_role(graph->local_role())) {
        return Result<std::shared_ptr<SessionEngine>>(Status(
            StatusCode::ProviderMismatch,
            "secure-channel peer role does not match the endpoint role"));
    }

    const std::size_t maximum_plaintext = ytp1::kFrameHeaderSize +
                                          limits.max_frame_payload;
    if (maximum_plaintext > kAbsoluteMaxBufferBytes ||
        maximum_plaintext >
            kAbsoluteMaxBufferBytes - kProtectedEnvelopeBytes ||
        security_provider->max_sealed_overhead() >
            kAbsoluteMaxBufferBytes - maximum_plaintext -
                kProtectedEnvelopeBytes) {
        return Result<std::shared_ptr<SessionEngine>>(Status(
            StatusCode::InvalidArgument,
            "session record limits exceed the engine buffer bound"));
    }
    const std::size_t maximum_wire = maximum_plaintext +
        kProtectedEnvelopeBytes + security_provider->max_sealed_overhead();
    if (carrier->max_record_size() < maximum_wire) {
        return Result<std::shared_ptr<SessionEngine>>(Status(
            StatusCode::ProviderMismatch,
            "carrier record bound is smaller than the session composition"));
    }

    try {
        ytp1::CapabilityManifest local_manifest;
        local_manifest.max_epoch_bytes = limits.max_epoch_bytes;
        local_manifest.min_epoch_bytes = limits.min_epoch_bytes;
        local_manifest.entries.reserve(graph->suite().services().size());
        for (const ServiceRequirement& service :
             graph->suite().services()) {
            auto kind = to_ytp_service_kind(service.service_kind());
            if (!kind.ok()) {
                return Result<std::shared_ptr<SessionEngine>>(kind.status());
            }
            local_manifest.entries.push_back(ytp1::Capability{
                service.service_name(),
                std::move(kind).take_value(),
                std::min(service.max_concurrent_streams(),
                         limits.max_streams)});
        }
        auto encoded = ytp1::EncodeCapabilityManifest(local_manifest);
        if (!encoded.ok()) {
            return Result<std::shared_ptr<SessionEngine>>(Status(
                StatusCode::InvalidArgument,
                "engine graph cannot be encoded as YTP/1 capabilities"));
        }
        std::vector<std::byte> local_capabilities(
            encoded.value->size());
        std::memcpy(local_capabilities.data(), encoded.value->data(),
                    encoded.value->size());

        auto impl = std::make_unique<Impl>(
            std::move(graph), std::move(carrier),
            std::move(security_provider), limits,
            std::move(local_capabilities), std::move(local_manifest));
        auto engine = std::shared_ptr<SessionEngine>(
            new SessionEngine(std::move(impl)));
        engine->impl_->bind(engine.get());
        return Result<std::shared_ptr<SessionEngine>>(std::move(engine));
    } catch (const std::bad_alloc&) {
        return Result<std::shared_ptr<SessionEngine>>(
            Status::diagnostic(StatusCode::ResourceExhausted,
                               "session construction allocation failed"));
    } catch (...) {
        return Result<std::shared_ptr<SessionEngine>>(Status::diagnostic(
            StatusCode::Internal, "session construction failed unexpectedly"));
    }
} catch (const std::bad_alloc&) {
    return Result<std::shared_ptr<SessionEngine>>(
        Status::diagnostic(StatusCode::ResourceExhausted));
} catch (...) {
    return Result<std::shared_ptr<SessionEngine>>(
        Status::diagnostic(StatusCode::Internal));
}

SessionEngine::SessionEngine(std::unique_ptr<Impl> impl) noexcept
    : impl_(std::move(impl)) {}

AuthorizedRouteRequest SessionEngine::make_authorized_route_request(
    StreamId stream_id,
    std::string service_name,
    PeerEvidence peer_evidence,
    RouteDestination destination) {
    return AuthorizedRouteRequest(
        stream_id, std::move(service_name), std::move(peer_evidence),
        std::move(destination));
}

SessionEngine::~SessionEngine() noexcept {
    if (impl_) {
        impl_->stop(Status::diagnostic(StatusCode::Closed), false);
    }
}

ExecutorAffinity SessionEngine::executor_affinity() const noexcept {
    return impl_->executor_affinity();
}

SessionState SessionEngine::state() const noexcept {
    return impl_->state();
}

SessionTraffic SessionEngine::traffic() const noexcept {
    return impl_->traffic();
}

std::optional<std::uint32_t> SessionEngine::epoch_bytes() const noexcept {
    return impl_->epoch_bytes();
}

Status SessionEngine::terminal_status() const {
    return impl_->terminal_status();
}

Result<PeerEvidence> SessionEngine::authenticated_peer() const {
    return impl_->authenticated_peer();
}

Result<PeerEvidence> SessionEngine::Impl::authenticated_peer() const try {
    std::lock_guard<std::mutex> lock(mutex_);
    if (state_ != SessionState::Active || !authenticated_peer_) {
        return Result<PeerEvidence>(Status(
            StatusCode::FailedPrecondition,
            "session has no active authenticated peer"));
    }
    return Result<PeerEvidence>(*authenticated_peer_);
} catch (const std::bad_alloc&) {
    return Result<PeerEvidence>(
        Status::diagnostic(StatusCode::ResourceExhausted));
}

void SessionEngine::async_start(StartCompletion completion) {
    const auto keepalive = weak_from_this().lock();
    impl_->async_start(std::move(completion));
}

Status SessionEngine::notify_when_closed(ClosedCompletion completion) {
    const auto keepalive = weak_from_this().lock();
    return impl_->notify_when_closed(std::move(completion));
}

Status SessionEngine::Impl::notify_when_closed(ClosedCompletion completion) {
    if (!completion) return Status(StatusCode::InvalidArgument);
    Status reason;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (closed_observer_registered_) return Status(StatusCode::AlreadyExists);
        closed_observer_registered_ = true;
        if (!teardown_complete_) {
            closed_completion_ = std::move(completion);
            return Status::success();
        }
        reason = copy_failure(terminal_status_);
    }
    invoke_noexcept(completion, std::move(reason));
    return Status::success();
}

void SessionEngine::async_open(std::string_view service_name,
                               ServiceKind service_kind,
                               OpenCompletion completion) {
    const auto keepalive = weak_from_this().lock();
    impl_->async_open(service_name, service_kind, std::nullopt, {},
                      std::move(completion));
}

void SessionEngine::async_open(
    std::string_view service_name, ServiceKind service_kind,
    std::optional<RouteDestination> destination, CancellationToken cancellation,
    OpenCompletion completion) {
    const auto keepalive = weak_from_this().lock();
    impl_->async_open(service_name, service_kind, std::move(destination),
                      std::move(cancellation), std::move(completion));
}

Status SessionEngine::initiate_rekey() {
    const auto keepalive = weak_from_this().lock();
    return impl_->initiate_rekey();
}

std::optional<std::chrono::steady_clock::time_point>
SessionEngine::rekey_deadline() const noexcept {
    return impl_->rekey_deadline();
}

bool SessionEngine::expire_rekey(std::chrono::steady_clock::time_point now) noexcept {
    const auto keepalive = weak_from_this().lock();
    return impl_->expire_rekey(now);
}

std::optional<std::chrono::steady_clock::time_point>
SessionEngine::rotation_deadline() const noexcept {
    return impl_->rotation_deadline();
}

Status SessionEngine::rotate_aged_epoch(
    std::chrono::steady_clock::time_point now) noexcept {
    const auto keepalive = weak_from_this().lock();
    return impl_->rotate_aged_epoch(now);
}

Status SessionEngine::notify_on_epoch_start(std::function<void()> observer) {
    const auto keepalive = weak_from_this().lock();
    return impl_->notify_on_epoch_start(std::move(observer));
}

void SessionEngine::stop(Status reason) noexcept {
    // A drained user callback may release the final external owner. Retain
    // the implementation until all queues and completion owners are settled.
    const auto keepalive = weak_from_this().lock();
    impl_->stop(std::move(reason), false);
}

bool EngineStreamResponder::terminated() const noexcept {
    if (terminated_.load(std::memory_order_acquire)) return true;
    const auto engine = engine_.lock();
    if (!engine) return true;
    const auto state = engine->state();
    return state == SessionState::Closing || state == SessionState::Closed ||
           state == SessionState::Failed;
}

void EngineStreamResponder::async_read(CancellationToken cancellation,
                                       ReadCompletion completion) {
    // Normal settlement may retire the stream entry, so retain EOF there.
    // A later abort or session termination still takes precedence over it.
    if (completion && !cancellation.is_cancelled()) {
        if (terminated()) {
            invoke_noexcept(completion,
                            Result<ReceivedRecord>(Status::diagnostic(
                                StatusCode::Closed, "stream terminated")));
            return;
        }
        if (end_of_stream_.load(std::memory_order_acquire)) {
            invoke_noexcept(completion,
                            Result<ReceivedRecord>(Status::diagnostic(
                                StatusCode::EndOfStream,
                                "peer shut down the stream write side")));
            return;
        }
    }
    if (auto engine = engine_.lock()) {
        engine->impl_->stream_read(stream_id_, std::move(cancellation),
                                   std::move(completion));
        return;
    }
    auto result = Result<ReceivedRecord>(
        Status::diagnostic(StatusCode::Closed, "session no longer exists"));
    invoke_noexcept(completion, std::move(result));
}

void EngineStreamResponder::async_write(Buffer payload,
                                        CancellationToken cancellation,
                                        WriteCompletion completion) {
    if (auto engine = engine_.lock()) {
        engine->impl_->stream_write(stream_id_, std::move(payload),
                                    std::move(cancellation),
                                    std::move(completion));
        return;
    }
    invoke_noexcept(
        completion,
        Status::diagnostic(StatusCode::Closed, "session no longer exists"), 0U);
}

Status EngineStreamResponder::shutdown_write() noexcept {
    if (auto engine = engine_.lock()) {
        return engine->impl_->stream_shutdown(stream_id_);
    }
    return Status::diagnostic(StatusCode::Closed, "session no longer exists");
}

void EngineStreamResponder::close(Status reason) noexcept {
    mark_terminated();
    if (auto engine = engine_.lock()) {
        engine->impl_->stream_close(stream_id_, std::move(reason));
    }
}

void SessionEngine::Impl::async_start(StartCompletion completion) {
    if (!completion) {
        return;
    }
    Status rejection = Status::success();
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (state_ != SessionState::Created) {
            rejection = Status(
                StatusCode::FailedPrecondition,
                "session start is accepted exactly once");
        } else {
            state_ = SessionState::Authenticating;
            start_completion_ = std::move(completion);
        }
    }
    if (!rejection.ok()) {
        invoke_noexcept(completion, std::move(rejection));
        return;
    }

    const Status initialization = initialize_security();
    if (!initialization.ok()) {
        fail(initialization);
        return;
    }

    Result<AuthenticationOutput> output(
        Status::diagnostic(StatusCode::Internal));
    try {
        std::lock_guard<std::mutex> security_lock(security_mutex_);
        output = security_->start_authentication();
    } catch (const std::bad_alloc&) {
        fail(Status(StatusCode::ResourceExhausted,
                    "authentication provider allocation failed"));
        return;
    } catch (...) {
        fail(Status(StatusCode::Internal,
                    "authentication provider threw during start"));
        return;
    }
    if (!output.ok()) {
        fail(output.status());
        return;
    }
    const Status output_status =
        handle_start_output(std::move(output).take_value());
    if (!output_status.ok()) {
        fail(output_status);
        return;
    }
    request_receive_pump();
}

Status SessionEngine::Impl::initialize_security() {
    Result<Buffer> exporter(Status::diagnostic(StatusCode::Internal));
    try {
        exporter = carrier_->secure_channel().export_keying_material(
            ytp1::kExporterLabel, text_bytes(ytp1::kSuiteId),
            kSessionExporterBytes);
    } catch (const std::bad_alloc&) {
        return Status(StatusCode::ResourceExhausted,
                      "secure-channel exporter allocation failed");
    } catch (...) {
        return Status(StatusCode::Internal,
                      "secure-channel exporter threw");
    }
    if (!exporter.ok()) {
        return exporter.status();
    }
    Buffer exporter_bytes = std::move(exporter).take_value();
    ScopedByteWipe exporter_wipe(exporter_bytes.mutable_bytes());
    if (exporter_bytes.size() != kSessionExporterBytes) {
        return Status(StatusCode::ProviderMismatch,
                      "secure-channel exporter returned the wrong size");
    }

    const SessionAuthenticationContext context{
        graph_->local_role(),
        ytp1::kSuiteId,
        as_bytes(ytp1::RequiredSecurityParameters()),
        exporter_bytes.bytes(),
        carrier_->secure_channel().peer_evidence(),
        local_capabilities_};
    try {
        std::lock_guard<std::mutex> security_lock(security_mutex_);
        return security_->initialize(context);
    } catch (const std::bad_alloc&) {
        return Status(StatusCode::ResourceExhausted,
                      "security-provider initialization allocation failed");
    } catch (...) {
        return Status(StatusCode::Internal,
                      "security provider threw during initialization");
    }
}

Status SessionEngine::Impl::handle_start_output(
    AuthenticationOutput output) {
    const EndpointRole local_role = graph_->local_role();
    if (output.established || output.authenticated_peer.has_value() ||
        !output.authenticated_peer_capability_manifest.empty()) {
        return protocol_failure(
            "security provider established before the peer AUTH exchange");
    }

    if (local_role == EndpointRole::Client) {
        if (output.outbound_kind.has_value() ||
            output.outbound_message.has_value()) {
            return protocol_failure(
                "client security provider sent before AUTH challenge");
        }
        std::lock_guard<std::mutex> lock(mutex_);
        expected_auth_kind_ = AuthenticationMessageKind::Challenge;
        return Status::success();
    }

    if (!output.outbound_kind.has_value() ||
        !output.outbound_message.has_value() ||
        *output.outbound_kind != AuthenticationMessageKind::Challenge) {
        return protocol_failure(
            "server security provider did not produce one AUTH challenge");
    }
    const Status validation = validate_auth_message(
        AuthenticationMessageKind::Challenge, local_role,
        output.outbound_message->bytes());
    if (!validation.ok()) {
        return validation;
    }
    const Status send = enqueue_record(
        ytp1::RecordType::Auth, StreamId::control(),
        output.outbound_message->bytes(), false, true);
    if (!send.ok()) {
        return send;
    }
    std::lock_guard<std::mutex> lock(mutex_);
    expected_auth_kind_ = AuthenticationMessageKind::Response;
    auth_flight_sent_ = std::chrono::steady_clock::now();
    return Status::success();
}

Status SessionEngine::Impl::validate_auth_message(
    AuthenticationMessageKind expected_kind,
    EndpointRole expected_sender,
    std::span<const std::byte> encoded) const {
    if (encoded.empty() || encoded.size() > ytp1::kMaxAuthRecordSize ||
        encoded.size() > limits_.max_frame_payload) {
        return protocol_failure("AUTH message exceeds its exact bound");
    }
    const auto decoded = ytp1::DecodeAuthRecord(as_u8(encoded));
    if (!decoded.ok()) {
        return protocol_failure("AUTH message is malformed or mismatched");
    }
    auto decoded_kind = from_ytp_auth_kind(decoded.value->type);
    auto decoded_role = from_ytp_role(decoded.value->sender_role);
    if (!decoded_kind.ok() || !decoded_role.ok() ||
        decoded_kind.value() != expected_kind ||
        decoded_role.value() != expected_sender) {
        return protocol_failure("AUTH message kind or sender role is wrong");
    }
    return Status::success();
}

Status SessionEngine::Impl::handle_authentication_record(
    ytp1::RecordType outer_type,
    std::span<const std::byte> payload) {
    std::optional<AuthenticationMessageKind> expected;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (state_ != SessionState::Authenticating ||
            !expected_auth_kind_.has_value()) {
            return protocol_failure("unexpected AUTH record");
        }
        expected = expected_auth_kind_;
        if (auth_flight_sent_.has_value()) {
            sample_round_trip_locked(*auth_flight_sent_,
                                     std::chrono::steady_clock::now());
            auth_flight_sent_.reset();
        }
    }
    if (auth_record_type(*expected) != outer_type) {
        return protocol_failure("AUTH outer record type is wrong");
    }
    const Status validation = validate_auth_message(
        *expected, peer_role(graph_->local_role()), payload);
    if (!validation.ok()) {
        return validation;
    }

    Result<AuthenticationOutput> provider_result(
        Status::diagnostic(StatusCode::Internal));
    try {
        std::lock_guard<std::mutex> security_lock(security_mutex_);
        provider_result = security_->process_authentication(*expected,
                                                             payload);
    } catch (const std::bad_alloc&) {
        return Status(StatusCode::ResourceExhausted,
                      "authentication provider allocation failed");
    } catch (...) {
        return Status(StatusCode::Internal,
                      "authentication provider threw while processing AUTH");
    }
    if (!provider_result.ok()) {
        return provider_result.status();
    }
    AuthenticationOutput output =
        std::move(provider_result).take_value();

    if (*expected == AuthenticationMessageKind::Challenge) {
        if (graph_->local_role() != EndpointRole::Client ||
            output.established ||
            output.authenticated_peer.has_value() ||
            !output.authenticated_peer_capability_manifest.empty() ||
            output.outbound_kind != AuthenticationMessageKind::Response ||
            !output.outbound_message.has_value()) {
            return protocol_failure(
                "client provider produced an invalid AUTH response state");
        }
        const Status outgoing = validate_auth_message(
            AuthenticationMessageKind::Response, graph_->local_role(),
            output.outbound_message->bytes());
        if (!outgoing.ok()) {
            return outgoing;
        }
        // The server's manifest is in its signed CHALLENGE, which the provider
        // has just verified. A client whose limits leave no common epoch stops
        // here, before RESPONSE sends its identity. The server would refuse
        // the RESPONSE anyway, but closing before ACCEPTED would leave this
        // client unable to tell a refusal from a lost connection.
        if (const auto server_manifest = auth_capability_manifest(payload)) {
            const Status epochs = epoch_overlap(local_manifest_, *server_manifest);
            if (!epochs.ok()) {
                return epochs;
            }
        }
        const Status send = enqueue_record(
            ytp1::RecordType::Auth, StreamId::control(),
            output.outbound_message->bytes(), false, true);
        if (!send.ok()) {
            return send;
        }
        std::lock_guard<std::mutex> lock(mutex_);
        expected_auth_kind_ = AuthenticationMessageKind::Accepted;
        auth_flight_sent_ = std::chrono::steady_clock::now();
        return Status::success();
    }

    if (*expected == AuthenticationMessageKind::Response) {
        if (graph_->local_role() != EndpointRole::Server ||
            output.outbound_kind != AuthenticationMessageKind::Accepted ||
            !output.outbound_message.has_value() || !output.established) {
            return protocol_failure(
                "server provider produced an invalid AUTH acceptance state");
        }
        const Status outgoing = validate_auth_message(
            AuthenticationMessageKind::Accepted, graph_->local_role(),
            output.outbound_message->bytes());
        if (!outgoing.ok()) {
            return outgoing;
        }
        const Status send = enqueue_record(
            ytp1::RecordType::AuthResult, StreamId::control(),
            output.outbound_message->bytes(), false, true);
        if (!send.ok()) {
            return send;
        }
        const Status accepted = accept_established_output(output);
        if (!accepted.ok()) {
            return accepted;
        }
        return advertise_post_authentication_state();
    }

    if (graph_->local_role() != EndpointRole::Client ||
        output.outbound_kind.has_value() ||
        output.outbound_message.has_value() || !output.established) {
        return protocol_failure(
            "client provider produced an invalid AUTH accepted state");
    }
    const Status accepted = accept_established_output(output);
    if (!accepted.ok()) {
        return accepted;
    }
    return advertise_post_authentication_state();
}

Status SessionEngine::Impl::accept_established_output(
    AuthenticationOutput& output) {
    if (!output.authenticated_peer.has_value() ||
        output.authenticated_peer->peer_role() !=
            peer_role(graph_->local_role()) ||
        output.authenticated_peer_capability_manifest.empty() ||
        output.authenticated_peer_capability_manifest.size() >
            ytp1::kMaxCapabilityManifestSize) {
        return protocol_failure(
            "established provider output lacks bounded peer evidence");
    }
    const auto decoded = ytp1::DecodeCapabilityManifest(
        as_u8(output.authenticated_peer_capability_manifest));
    if (!decoded.ok()) {
        return protocol_failure(
            "authenticated peer capability manifest is not canonical");
    }
    // Limits that leave no common epoch end the session here, before any
    // protected record. A server decides at this point. A client has already
    // decided on the server's CHALLENGE.
    const Status epochs = epoch_overlap(local_manifest_, *decoded.value);
    if (!epochs.ok()) {
        return epochs;
    }
    const std::uint32_t session_epoch = std::min(
        local_manifest_.max_epoch_bytes, decoded.value->max_epoch_bytes);
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (state_ != SessionState::Authenticating) {
            return protocol_failure("AUTH established in the wrong state");
        }
        authenticated_peer_ = std::move(output.authenticated_peer);
        authenticated_peer_capabilities_ =
            std::move(output.authenticated_peer_capability_manifest);
        peer_manifest_ = *decoded.value;
        // Both directions use the smaller advertised epoch, set before the
        // first protected record either side sends.
        epoch_payload_bytes_ = session_epoch;
        epoch_record_limit_ = ytp1::EpochRecordLimit(epoch_payload_bytes_);
        epoch_negotiated_ = true;
        expected_auth_kind_.reset();
        state_ = SessionState::AwaitingCapabilities;
    }
    return Status::success();
}

Status SessionEngine::Impl::advertise_post_authentication_state() {
    const Status capabilities = enqueue_record(
        ytp1::RecordType::Capabilities, StreamId::control(),
        local_capabilities_, true, true);
    if (!capabilities.ok()) {
        return capabilities;
    }
    {
        std::lock_guard<std::mutex> lock(mutex_);
        connection_window_.size = limits_.initial_connection_credit;
        connection_window_.owed = limits_.initial_connection_credit;
    }
    return drain_owed_controls();
}

Result<Buffer> SessionEngine::Impl::encode_frame(
    ytp1::RecordType type,
    StreamId stream_id,
    std::span<const std::byte> payload) const {
    if (payload.size() > limits_.max_frame_payload ||
        payload.size() > std::numeric_limits<std::uint32_t>::max()) {
        return Result<Buffer>(Status(
            StatusCode::ResourceExhausted,
            "YTP/1 frame payload exceeds the configured bound"));
    }
    const auto ytp_stream = ytp1::StreamId::FromWire(stream_id.value());
    if (!ytp_stream.ok()) {
        return Result<Buffer>(Status(
            StatusCode::InvalidArgument, "engine stream ID is not YTP/1"));
    }
    const ytp1::FrameHeader header{
        type,
        0U,
        *ytp_stream.value,
        static_cast<std::uint32_t>(payload.size())};
    std::array<std::uint8_t, ytp1::kFrameHeaderSize> encoded_header{};
    const ytp1::Status header_status = ytp1::EncodeFrameHeader(
        header, encoded_header, limits_.max_frame_payload);
    if (!header_status.ok()) {
        return Result<Buffer>(Status(
            StatusCode::InvalidArgument,
            "record type and stream class do not form a valid YTP/1 frame"));
    }
    const std::size_t total = ytp1::kFrameHeaderSize + payload.size();
    auto result = Buffer::allocate(total, total);
    if (!result.ok()) {
        return result;
    }
    Buffer output = std::move(result).take_value();
    std::memcpy(output.mutable_bytes().data(), encoded_header.data(),
                encoded_header.size());
    if (!payload.empty()) {
        std::memcpy(output.mutable_bytes().data() + ytp1::kFrameHeaderSize,
                    payload.data(), payload.size());
    }
    return Result<Buffer>(std::move(output));
}

Result<Buffer> SessionEngine::Impl::protect_frame(
    Buffer plaintext,
    RecordKeyToken token) {
    Result<Buffer> sealed(Status::diagnostic(StatusCode::Internal));
    try {
        std::lock_guard<std::mutex> security_lock(security_mutex_);
        sealed = security_->seal_record(token, plaintext.bytes(),
                                        kProtectedEnvelopeBytes);
    } catch (const std::bad_alloc&) {
        return Result<Buffer>(Status(
            StatusCode::ResourceExhausted,
            "security provider allocation failed while sealing"));
    } catch (...) {
        return Result<Buffer>(Status(
            StatusCode::Internal,
            "security provider threw while sealing a record"));
    }
    if (!sealed.ok()) {
        return Result<Buffer>(sealed.status());
    }
    // The provider sealed behind kProtectedEnvelopeBytes of headroom, which
    // the envelope now fills in place.
    Buffer output = std::move(sealed).take_value();
    if (output.size() <= kProtectedEnvelopeBytes ||
        output.size() - kProtectedEnvelopeBytes < plaintext.size() ||
        output.size() - kProtectedEnvelopeBytes - plaintext.size() >
            security_->max_sealed_overhead()) {
        return Result<Buffer>(Status(
            StatusCode::ProviderMismatch,
            "security provider returned an invalid sealed-record size"));
    }
    auto bytes = output.mutable_bytes();
    bytes[0] = static_cast<std::byte>(kProtectedEnvelopeVersion);
    bytes[1] = std::byte{0};
    bytes[2] = std::byte{0};
    bytes[3] = std::byte{0};
    write_u32(bytes, 4U, token.epoch);
    write_u64(bytes, 8U, token.sequence);
    return Result<Buffer>(std::move(output));
}

Status SessionEngine::Impl::reserve_control_locked(
    EngineControl& control) noexcept {
    if (control.kind == ControlKind::None || control.reserved) {
        return Status::success();
    }
    StreamStateData* stream = nullptr;
    if (!control.stream_id.is_control()) {
        const auto it = streams_.find(control.stream_id.value());
        // A stream that closed after its credit was chosen dropped that credit.
        if (it == streams_.end() ||
            (control.kind == ControlKind::Credit && it->second->closed)) {
            return Status::diagnostic(StatusCode::Closed, "stream is closed");
        }
        stream = it->second.get();
    }
    if (control.kind == ControlKind::Credit) {
        auto& window = stream ? stream->receive_window : connection_window_;
        if (control.increment > window.owed) {
            return Status::diagnostic(StatusCode::Internal,
                                      "local credit exceeds what is owed");
        }
        window.owed -= control.increment;
        window.granting += control.increment;
        ++window.grants_queued;
    }
    control.reserved = true;
    if (!stream) return Status::success();
    ++stream->queued_controls;
    switch (control.kind) {
        case ControlKind::None:
        case ControlKind::Credit:
            break;
        case ControlKind::Fin:
            stream->fin_queued = true;
            break;
        case ControlKind::Terminal:
            stream->terminal_queued = true;
            break;
        case ControlKind::Settlement:
            stream->settlement_queued = true;
            break;
    }
    return Status::success();
}

Status SessionEngine::Impl::admit_control_locked(
    const EngineControl& control) noexcept {
    if (control.kind == ControlKind::None) return Status::success();
    StreamStateData* stream = nullptr;
    if (!control.stream_id.is_control()) {
        const auto it = streams_.find(control.stream_id.value());
        if (it == streams_.end()) {
            return Status::diagnostic(StatusCode::Internal,
                                      "engine control lost its stream");
        }
        stream = it->second.get();
    }
    if (control.kind == ControlKind::Credit) {
        auto& window = stream ? stream->receive_window : connection_window_;
        auto& inbound =
            stream ? stream->inbound_credit : inbound_connection_credit_;
        if (control.increment > window.granting || inbound > window.size ||
            control.increment > window.size - inbound) {
            return Status::diagnostic(
                StatusCode::Internal,
                "local credit exceeds its receive window");
        }
        window.granting -= control.increment;
        inbound += control.increment;
        return Status::success();
    }
    switch (control.kind) {
        case ControlKind::None:
        case ControlKind::Credit:
            break;
        case ControlKind::Fin:
            stream->fin_owed = false;
            break;
        case ControlKind::Terminal:
            stream->terminal_owed.reset();
            break;
        case ControlKind::Settlement:
            stream->settlement_owed = false;
            break;
    }
    // Settlement may follow once the FIN or terminal CLOSE is in the queue.
    stream_controls_owed_ = true;
    return Status::success();
}

void SessionEngine::Impl::collect_stream_credit_locked(
    StreamStateData& stream) noexcept {
    auto& window = stream.receive_window;
    if (stream.closed || !grant_slot_free(window) || window.unreturned == 0U ||
        window.unreturned < return_threshold(window.size, stream.largest_packet,
                                             stream.max_receive_credit)) {
        return;
    }
    const auto growth = grow_window_locked(window, stream.max_receive_credit,
                                           std::chrono::steady_clock::now());
    window.owed += std::exchange(window.unreturned, 0U) + growth;
    stream_controls_owed_ = true;
    // Keep the connection window at one and a half times any stream window,
    // as Chromium does, so a stream whose reader stalls leaves credit for the
    // others.
    const auto floor = std::min<std::uint64_t>(window.size + window.size / 2U,
                                               limits_.max_connection_credit);
    if (floor > connection_window_.size) {
        connection_window_.owed += floor - connection_window_.size;
        connection_window_.size = floor;
    }
}

bool SessionEngine::Impl::retire_stream_locked(StreamId stream_id) noexcept {
    const auto it = streams_.find(stream_id.value());
    if (it == streams_.end()) return false;
    const auto& stream = *it->second;
    const bool peer_settled =
        !stream.expects_peer_settlement() || stream.settlement_received;
    const bool local_settled =
        stream.settlement_sent ||
        (stream.terminal_sent && !stream.terminal_received);
    const bool settled = peer_settled && local_settled;
    if (!stream.closed || !settled || stream.queued_controls != 0U ||
        stream.receive_window.owed != 0U || stream.fin_owed ||
        stream.terminal_owed || stream.settlement_owed) {
        return false;
    }
    streams_.erase(it);
    return true;
}

void SessionEngine::Impl::complete_control_locked(const EngineControl& control,
                                                  bool admitted) noexcept {
    if (terminal_locked() || control.kind == ControlKind::None) return;
    if (control.stream_id.is_control()) {
        // The only connection-scope engine control is credit.
        auto& window = connection_window_;
        --window.grants_queued;
        if (!admitted) window.granting -= control.increment;
        const bool due =
            window.unreturned >=
            return_threshold(window.size, 0U, limits_.max_connection_credit);
        const auto growth =
            due ? grow_window_locked(window, limits_.max_connection_credit,
                                     std::chrono::steady_clock::now())
                : 0U;
        take_connection_credit_locked(due, growth);
        return;
    }
    const auto it = streams_.find(control.stream_id.value());
    if (it == streams_.end()) return;
    auto& stream = *it->second;
    --stream.queued_controls;
    stream_controls_owed_ = true;
    switch (control.kind) {
        case ControlKind::None:
            break;
        case ControlKind::Credit:
            --stream.receive_window.grants_queued;
            if (!admitted) stream.receive_window.granting -= control.increment;
            collect_stream_credit_locked(stream);
            break;
        case ControlKind::Fin:
            stream.fin_queued = false;
            break;
        case ControlKind::Terminal:
            stream.terminal_queued = false;
            break;
        case ControlKind::Settlement:
            stream.settlement_queued = false;
            break;
    }
    retire_stream_locked(control.stream_id);
}

bool SessionEngine::Impl::select_owed_control_locked(
    EngineControl& control, StreamCloseCode& close) noexcept {
    // Windows never exceed their validated maxima, which are at most 2^30.
    if (connection_window_.owed != 0U && grant_slot_free(connection_window_)) {
        control.kind = ControlKind::Credit;
        control.increment = static_cast<std::uint32_t>(connection_window_.owed);
        return true;
    }
    if (!stream_controls_owed_) return false;
    // A stream queues at most credit_returns_per_window grants and one
    // record of each close kind, so the stream bound also bounds queued
    // controls. Anything beyond that waits here as owed state.
    for (const auto& [_, stream] : streams_) {
        control.stream_id = stream->id;
        if (stream->terminal_owed && !stream->terminal_queued) {
            control.kind = ControlKind::Terminal;
            close = *stream->terminal_owed;
        } else if (!stream->closed && stream->receive_window.owed != 0U &&
                   grant_slot_free(stream->receive_window)) {
            control.kind = ControlKind::Credit;
            control.increment =
                static_cast<std::uint32_t>(stream->receive_window.owed);
        } else if (stream->fin_owed && !stream->fin_queued) {
            control.kind = ControlKind::Fin;
        } else if (stream->settlement_owed && !stream->settlement_queued &&
                   !stream->terminal_owed && !stream->fin_owed) {
            control.kind = ControlKind::Settlement;
            close = StreamCloseCode::Settled;
        }
        if (control.kind != ControlKind::None) return true;
    }
    // Whatever remains waits for a queued record, whose completion or
    // admission sets the flag again.
    stream_controls_owed_ = false;
    return false;
}

void SessionEngine::Impl::complete_local_acceptance(
    StreamId stream_id) noexcept {
    OpenCompletion completion;
    CancellationRegistration registration;
    std::shared_ptr<StreamResponder> responder;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto it = streams_.find(stream_id.value());
        if (it == streams_.end() || it->second->closed ||
            !it->second->acceptance_ready)
            return;
        auto& stream = *it->second;
        stream.acceptance_ready = false;
        completion = std::exchange(stream.open_completion, nullptr);
        registration = std::move(stream.open_cancellation);
        responder = stream.responder;
    }
    registration.unregister();
    invoke_noexcept(completion, Result<std::shared_ptr<StreamResponder>>(
                                    std::move(responder)));
}

Status SessionEngine::Impl::drain_owed_controls() noexcept {
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (terminal_locked()) return Status::success();
        if (controls_draining_) {
            controls_drain_again_ = true;
            return Status::success();
        }
        controls_draining_ = true;
        controls_drain_again_ = false;
    }
    struct DrainGuard final {
        Impl& owner;
        bool released{false};
        ~DrainGuard() noexcept {
            if (!released) {
                std::lock_guard<std::mutex> lock(owner.mutex_);
                owner.controls_draining_ = false;
            }
            owner.notify_if_teardown_complete();
        }
    } guard{*this};
    try {
        for (;;) {
            EngineControl control;
            StreamCloseCode close = StreamCloseCode::Normal;
            {
                std::lock_guard<std::mutex> lock(mutex_);
                if (terminal_locked()) return Status::success();
                if (!select_owed_control_locked(control, close)) {
                    controls_draining_ = false;
                    guard.released = true;
                    return Status::success();
                }
                controls_drain_again_ = false;
            }
            std::array<std::uint8_t, sizeof(std::uint32_t)> credit{};
            const std::array<std::byte, kClosePayloadBytes> close_payload{
                static_cast<std::byte>(close)};
            std::span<const std::byte> payload = close_payload;
            ytp1::RecordType type = ytp1::RecordType::Close;
            if (control.kind == ControlKind::Credit) {
                const auto encoded =
                    ytp1::EncodeCreditUpdate(control.increment);
                if (!encoded.ok()) {
                    const Status failure =
                        Status::diagnostic(StatusCode::Internal,
                                           "owed credit could not be encoded");
                    fail(copy_failure(failure));
                    return failure;
                }
                credit = *encoded.value;
                payload = as_bytes(credit);
                type = control.stream_id.is_control()
                           ? ytp1::RecordType::ConnectionCredit
                           : ytp1::RecordType::StreamCredit;
            }
            QueueAdmission admission = QueueAdmission::Unattempted;
            const Status status =
                enqueue_record(type, control.stream_id, payload, true, false,
                               0U, {}, false, &admission, control);
            if (admission == QueueAdmission::Refused) {
                std::lock_guard<std::mutex> lock(mutex_);
                if (controls_drain_again_) continue;
                controls_draining_ = false;
                guard.released = true;
                return Status::success();
            }
            if (status.ok() && control.kind == ControlKind::Credit &&
                !control.stream_id.is_control()) {
                complete_local_acceptance(control.stream_id);
            }
            if (!status.ok() && status.code() != StatusCode::Closed) {
                fail(copy_failure(status));
                return status;
            }
        }
    } catch (const std::bad_alloc&) {
        fail(Status::diagnostic(StatusCode::ResourceExhausted));
        return Status::diagnostic(StatusCode::ResourceExhausted);
    } catch (...) {
        fail(Status::diagnostic(StatusCode::Internal));
        return Status::diagnostic(StatusCode::Internal);
    }
}

Status SessionEngine::Impl::defer_record(
    ytp1::RecordType type, StreamId stream_id,
    std::span<const std::byte> payload, bool is_control,
    std::size_t completion_bytes, Carrier::SendCompletion completion,
    QueueAdmission* admission, EngineControl control,
    RecordReservation* reserved) {
    const std::size_t queue_limit = control.kind == ControlKind::None
                                        ? application_queue_limit()
                                        : outbound_queue_limit();
    const std::size_t overhead = protected_record_overhead();
    // Refusals here consume no record token, so their diagnostics must not
    // throw into a caller that would treat the exception as a lost token.
    if (payload.size() > limits_.max_frame_payload ||
        payload.size() > queue_limit ||
        overhead > queue_limit - payload.size()) {
        if (admission) *admission = QueueAdmission::Refused;
        return Status::diagnostic(StatusCode::ResourceExhausted,
                                  "deferred record exceeds the queue bound");
    }
    const std::size_t reservation = overhead + payload.size();
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (terminal_locked()) {
            return Status::diagnostic(StatusCode::Closed, "session is closed");
        }
        if (is_control &&
            queued_control_messages_ >= limits_.max_control_messages - 2U) {
            if (admission) *admission = QueueAdmission::Refused;
            return Status::diagnostic(StatusCode::ResourceExhausted,
                                      "control-message queue is full");
        }
        const std::size_t retained = queued_wire_bytes_ +
                                     pending_write_bytes_;
        if (reserved != nullptr) {
            reserved->bytes = 0U;
        } else if (retained > queue_limit ||
                   reservation > queue_limit - retained) {
            if (admission) *admission = QueueAdmission::Refused;
            return Status::diagnostic(StatusCode::ResourceExhausted,
                                      "session outbound queue is full");
        } else {
            queued_wire_bytes_ += reservation;
        }
        if (is_control) {
            ++queued_control_messages_;
        }
    }

    auto copy = Buffer::copy_from(payload,
                                  std::max<std::size_t>(1U, payload.size()));
    if (!copy.ok()) {
        std::lock_guard<std::mutex> lock(mutex_);
        queued_wire_bytes_ -= reservation;
        if (is_control) {
            --queued_control_messages_;
        }
        return copy_failure(copy.status());
    }
    try {
        std::lock_guard<std::mutex> lock(mutex_);
        if (terminal_locked()) {
            queued_wire_bytes_ -= reservation;
            if (is_control) {
                --queued_control_messages_;
            }
            // A throw here would reach the handler below and release the
            // reservation twice.
            return Status::diagnostic(StatusCode::Closed, "session is closed");
        }
        deferred_records_.emplace_back(
            type, stream_id, std::move(copy).take_value(), is_control,
            completion_bytes, std::move(completion), control);
        Status reserved =
            reserve_control_locked(deferred_records_.back().control);
        if (!reserved.ok()) {
            // Engine controls carry no completion, so nothing is lost here.
            deferred_records_.pop_back();
            queued_wire_bytes_ -= reservation;
            if (is_control) {
                --queued_control_messages_;
            }
            return reserved;
        }
        if (admission) *admission = QueueAdmission::Accepted;
#if YUME_ENABLE_DEV_DIAGNOSTICS
        bench_probe::count(bench_probe::Count::DeferredRecords);
        bench_probe::count(bench_probe::Count::DeferredBytes, payload.size());
        probe_deferred_since_.set_if_unset();
#endif
        return Status::success();
    } catch (const std::bad_alloc&) {
        std::lock_guard<std::mutex> lock(mutex_);
        queued_wire_bytes_ -= reservation;
        if (is_control) {
            --queued_control_messages_;
        }
        return Status::diagnostic(StatusCode::ResourceExhausted,
                                  "deferred-record queue allocation failed");
    }
}

Status SessionEngine::Impl::enqueue_record(
    ytp1::RecordType type, StreamId stream_id,
    std::span<const std::byte> payload, bool protect, bool is_control,
    std::size_t completion_bytes, Carrier::SendCompletion completion,
    bool bypass_rekey_barrier, QueueAdmission* admission, EngineControl control,
    RecordReservation* reserved) {
    std::unique_lock<std::mutex> ordering_lock;
    if (protect) {
        ordering_lock = std::unique_lock<std::mutex>(
            outbound_record_mutex_);
    }
    // Refusals before a protected record takes its token leave the session
    // usable, so their diagnostics must not throw into a caller that would
    // treat the exception as a lost token. Once the token is taken, a failure
    // fails the session here.
    if (payload.size() > limits_.max_frame_payload) {
        return Status::diagnostic(StatusCode::ResourceExhausted,
                                  "record payload exceeds the frame bound");
    }
    // Recheck after starting a rotation: a synchronous carrier may finish its
    // ACK, or a competing sender may consume the new epoch, before we return.
    // The ordering lock keeps this check and token consumption indivisible.
    while (protect && type != ytp1::RecordType::RekeyInit) {
        bool rotate = false;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            rotate = state_ == SessionState::Active &&
                     !outbound_rekey_pending_ &&
                     outbound_epoch_records_ != 0U &&
                     (payload.size() + outbound_epoch_bytes_ >
                          epoch_payload_bytes_ / 2U ||
                      outbound_epoch_records_ >= epoch_record_limit_ / 2U ||
                      std::chrono::steady_clock::now() -
                              outbound_epoch_first_send_ >=
                          kRotationStartAge);
#if YUME_ENABLE_DEV_DIAGNOSTICS
            if (rotate) {
                probe_rotation_reason_ =
                    payload.size() + outbound_epoch_bytes_ >
                            epoch_payload_bytes_ / 2U
                        ? bench_probe::Count::RotationBytes
                    : outbound_epoch_records_ >= epoch_record_limit_ / 2U
                        ? bench_probe::Count::RotationRecords
                        : bench_probe::Count::RotationAge;
            }
#endif
        }
        if (!rotate) break;
        ordering_lock.unlock();
        Status status = initiate_rekey();
        if (!status.ok() && status.code() != StatusCode::AlreadyExists) {
            fail(copy_failure(status));
            return status;
        }
        ordering_lock.lock();
    }
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (terminal_locked()) {
            return Status::diagnostic(StatusCode::Closed, "session is closed");
        }
        if (!stream_id.is_control() && type != ytp1::RecordType::Close) {
            const auto it = streams_.find(stream_id.value());
            if (it == streams_.end() || it->second->closed) {
                return Status::diagnostic(StatusCode::Closed,
                                          "stream is closed");
            }
        }
        // While REKEY_ACK is outstanding, a record still goes out in the old
        // epoch if that epoch has room for it and nothing is waiting ahead of
        // it. Otherwise it waits for the new epoch, and so does every later
        // record, so records keep their order.
        const bool fits_old_epoch =
            deferred_records_.empty() &&
            payload.size() <= epoch_payload_bytes_ - outbound_epoch_bytes_ &&
            outbound_epoch_records_ < epoch_record_limit_ &&
            (outbound_epoch_records_ == 0U ||
             std::chrono::steady_clock::now() - outbound_epoch_first_send_ <
                 ytp1::kEpochSendLifetime);
        if (protect && outbound_rekey_pending_ && !bypass_rekey_barrier &&
            !fits_old_epoch) {
            // Copying happens after the state check. defer_record repeats all
            // resource checks while holding the lock it owns.
        } else {
            bypass_rekey_barrier = true;
        }
    }
    if (protect && !bypass_rekey_barrier) {
        return defer_record(type, stream_id, payload, is_control,
                            completion_bytes, std::move(completion), admission,
                            control, reserved);
    }

    // Taken when this record starts a fresh outbound epoch, and run once the
    // record is queued and every lock is released.
    std::shared_ptr<const std::function<void()>> epoch_observer;
    const std::size_t envelope = protect
        ? kProtectedEnvelopeBytes + security_->max_sealed_overhead()
        : 0U;
    const std::size_t fixed = ytp1::kFrameHeaderSize + envelope;
    if (payload.size() > limits_.max_queued_bytes ||
        fixed > limits_.max_queued_bytes - payload.size()) {
        return Status::diagnostic(StatusCode::ResourceExhausted,
                                  "record exceeds the outbound queue bound");
    }
    const std::size_t reservation = fixed + payload.size();
    const bool rekey_control = type == ytp1::RecordType::RekeyInit ||
                               type == ytp1::RecordType::RekeyAck;
    const std::size_t queue_limit = rekey_control ? limits_.max_queued_bytes
                                    : control.kind != ControlKind::None
                                        ? outbound_queue_limit()
                                        : application_queue_limit();
    const std::uint32_t control_limit = limits_.max_control_messages -
                                      (rekey_control ? 0U : 2U);
    std::optional<RecordKeyToken> token;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (terminal_locked()) {
            return Status::diagnostic(StatusCode::Closed, "session is closed");
        }
        if (!stream_id.is_control() && type != ytp1::RecordType::Close) {
            const auto it = streams_.find(stream_id.value());
            if (it == streams_.end() || it->second->closed) {
                return Status::diagnostic(StatusCode::Closed,
                                          "stream is closed");
            }
        }
        if (!protect) {
            const bool auth_flight =
                state_ == SessionState::Authenticating &&
                (type == ytp1::RecordType::Auth ||
                 type == ytp1::RecordType::AuthResult);
            const bool rekey_ack =
                state_ == SessionState::Active &&
                type == ytp1::RecordType::RekeyAck;
            if (!auth_flight && !rekey_ack) {
                return Status::diagnostic(
                    StatusCode::FailedPrecondition,
                    "unprotected record is invalid in the session state");
            }
        }
        if (protect && state_ != SessionState::AwaitingCapabilities &&
            state_ != SessionState::Active) {
            return Status::diagnostic(
                StatusCode::FailedPrecondition,
                "protected record sent before AUTH completion");
        }
        if (is_control &&
            queued_control_messages_ >= control_limit) {
            if (admission) *admission = QueueAdmission::Refused;
            return Status::diagnostic(StatusCode::ResourceExhausted,
                                      "control-message queue is full");
        }
        const std::size_t retained = queued_wire_bytes_ +
                                     pending_write_bytes_;
        if (reserved == nullptr &&
            (retained > queue_limit || reservation > queue_limit - retained)) {
            if (admission) *admission = QueueAdmission::Refused;
            return Status::diagnostic(StatusCode::ResourceExhausted,
                                      "session outbound queue is full");
        }
        Status control_status = reserve_control_locked(control);
        if (control_status.ok()) control_status = admit_control_locked(control);
        if (!control_status.ok()) return control_status;
        if (admission) *admission = QueueAdmission::Accepted;
        if (type == ytp1::RecordType::Open) {
            streams_.at(stream_id.value())->open_published = true;
        }
        if (protect) {
            if (outbound_sequence_exhausted_) {
                return Status::diagnostic(
                    StatusCode::ResourceExhausted,
                    "outbound record sequence is exhausted");
            }
            token = RecordKeyToken{outbound_epoch_,
                                   next_outbound_sequence_};
            if (type != ytp1::RecordType::RekeyInit) {
                if (outbound_epoch_records_ == 0U) {
                    outbound_epoch_first_send_ = std::chrono::steady_clock::now();
                    epoch_observer = epoch_observer_;
                }
                outbound_epoch_bytes_ += payload.size();
                ++outbound_epoch_records_;
            }
            if (next_outbound_sequence_ ==
                std::numeric_limits<std::uint64_t>::max()) {
                outbound_sequence_exhausted_ = true;
            } else {
                ++next_outbound_sequence_;
            }
        }
        if (reserved != nullptr) {
            reserved->bytes = 0U;
        } else {
            queued_wire_bytes_ += reservation;
        }
        if (is_control) {
            ++queued_control_messages_;
        }
    }

    auto encoded = encode_frame(type, stream_id, payload);
    if (!encoded.ok()) {
        Status failure = copy_failure(encoded.status());
        {
            std::lock_guard<std::mutex> lock(mutex_);
            queued_wire_bytes_ -= reservation;
            if (is_control) {
                --queued_control_messages_;
            }
        }
        if (protect) {
            // The provider's one-use sequence has already been consumed. A
            // retry would create a wire-visible gap, so this session cannot
            // continue safely.
            ordering_lock.unlock();
            fail(copy_failure(failure));
        }
        return failure;
    }
    Result<Buffer> wire(std::move(encoded).take_value());
    if (protect) {
        wire = protect_frame(std::move(wire).take_value(), *token);
    }
    if (!wire.ok()) {
        Status failure = copy_failure(wire.status());
        {
            std::lock_guard<std::mutex> lock(mutex_);
            queued_wire_bytes_ -= reservation;
            if (is_control) {
                --queued_control_messages_;
            }
        }
        if (protect) {
            ordering_lock.unlock();
            fail(copy_failure(failure));
        }
        return failure;
    }
    Buffer wire_buffer = std::move(wire).take_value();
    if (wire_buffer.size() > carrier_->max_record_size() ||
        wire_buffer.size() > reservation) {
        Status failure = Status::diagnostic(
            StatusCode::ProviderMismatch,
            "composed record exceeds its reserved carrier bound");
        {
            std::lock_guard<std::mutex> lock(mutex_);
            queued_wire_bytes_ -= reservation;
            if (is_control) {
                --queued_control_messages_;
            }
        }
        if (protect) {
            ordering_lock.unlock();
            fail(copy_failure(failure));
        }
        return failure;
    }
    const std::size_t actual = wire_buffer.size();
    try {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (terminal_locked()) {
                queued_wire_bytes_ -= reservation;
                if (is_control) {
                    --queued_control_messages_;
                }
                // A throw here would reach the handler below and release
                // the reservation twice.
                return Status::diagnostic(StatusCode::Closed,
                                          "session is closed");
            }
            outbound_queue_.emplace_back(std::move(wire_buffer), is_control,
                                         completion_bytes,
                                         std::move(completion), control);
            queued_wire_bytes_ -= reservation - actual;
        }
    } catch (const std::bad_alloc&) {
        Status failure =
            Status::diagnostic(StatusCode::ResourceExhausted,
                               "outbound record queue allocation failed");
        {
            std::lock_guard<std::mutex> lock(mutex_);
            queued_wire_bytes_ -= reservation;
            if (is_control) {
                --queued_control_messages_;
            }
        }
        if (protect) {
            ordering_lock.unlock();
            fail(copy_failure(failure));
        }
        return failure;
    }
    if (ordering_lock.owns_lock()) {
        ordering_lock.unlock();
    }
    record_bytes_sent_.fetch_add(actual, std::memory_order_relaxed);
    if (type == ytp1::RecordType::Data || type == ytp1::RecordType::Packet) {
        payload_bytes_sent_.fetch_add(payload.size(), std::memory_order_relaxed);
    }
    request_send_pump();
    if (epoch_observer) {
        invoke_noexcept(*epoch_observer);
    }
    return Status::success();
}

Status SessionEngine::Impl::flush_deferred_records() {
    std::deque<DeferredRecord> deferred;
    const std::size_t overhead = protected_record_overhead();
    std::size_t deferred_bytes = 0U;
    std::uint32_t deferred_controls = 0U;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (terminal_locked()) {
            return Status::diagnostic(StatusCode::Closed);
        }
        if (outbound_rekey_pending_) {
            return Status(StatusCode::FailedPrecondition,
                          "outbound rekey barrier is still active");
        }
        deferred.swap(deferred_records_);
#if YUME_ENABLE_DEV_DIAGNOSTICS
        probe_deferred_since_.finish(bench_probe::Duration::DeferredStall);
#endif
        for (const DeferredRecord& record : deferred) {
            deferred_bytes += overhead + record.payload.size();
            if (record.is_control) {
                ++deferred_controls;
            }
        }
    }
    struct CompletionDrain final {
        Impl& owner;
        std::deque<DeferredRecord>& records;
        std::size_t reserved_bytes;
        std::uint32_t reserved_controls;
        Status reason{StatusCode::Cancelled};
        void release(std::size_t bytes, std::uint32_t controls) noexcept {
            std::lock_guard<std::mutex> lock(owner.mutex_);
            // stop() resets all queue accounting before invoking callbacks.
            if (!owner.terminal_locked()) {
                owner.queued_wire_bytes_ -= bytes;
                owner.queued_control_messages_ -= controls;
            }
            reserved_bytes -= bytes;
            reserved_controls -= controls;
        }
        ~CompletionDrain() noexcept {
            release(reserved_bytes, reserved_controls);
            for (auto& record : records) {
                invoke_noexcept(record.completion, copy_failure(reason), 0U);
                record.completion = {};
            }
        }
    } drain{*this, deferred, deferred_bytes, deferred_controls};
    for (DeferredRecord& record : deferred) {
        Buffer payload = std::move(record.payload);
        // Every record stays reserved across carrier/application callbacks,
        // and this one keeps its room until it is queued again, including
        // when it is copied into a subsequent rekey's deferred queue.
        RecordReservation reserved{*this, overhead + payload.size()};
        drain.reserved_bytes -= reserved.bytes;
        drain.release(0U, record.is_control ? 1U : 0U);
        bool closed = false;
        if (!record.stream_id.is_control() && record.type != ytp1::RecordType::Close) {
            std::lock_guard<std::mutex> lock(mutex_);
            const auto it = streams_.find(record.stream_id.value());
            closed = it == streams_.end() || it->second->closed;
            // Application data took its connection credit when it was
            // published. Dropped here, it never reaches the peer, which still
            // counts that credit as granted, so it comes back. Losing it
            // shrank the session's window by a record at a time until the
            // peer could no longer reach its return point.
            if (closed && (record.type == ytp1::RecordType::Data ||
                           record.type == ytp1::RecordType::Packet)) {
                outbound_connection_credit_ += payload.size();
            }
        }
        if (closed) {
            {
                std::lock_guard<std::mutex> lock(mutex_);
                complete_control_locked(record.control, false);
            }
            invoke_noexcept(record.completion,
                            Status::diagnostic(StatusCode::Closed), 0U);
            record.completion = {};
            continue;
        }
        std::shared_ptr<Carrier::SendCompletion> completion;
        Status status;
        try {
            if (record.completion) {
                // Allocate first, then empty the record into the holder. The
                // drain completes every record left in the queue, and a
                // moved-from std::function need not be empty (libc++ leaves a
                // small target in place), so a sent record's completion would
                // otherwise run a second time with Cancelled.
                completion = std::make_shared<Carrier::SendCompletion>();
                *completion = std::exchange(record.completion, nullptr);
            }
            Carrier::SendCompletion submitted;
            if (completion) {
                submitted = [completion](Status outcome, std::size_t bytes) noexcept {
                    invoke_noexcept(*completion, std::move(outcome), bytes);
                    *completion = {};
                };
            }
            status =
                enqueue_record(record.type, record.stream_id, payload.bytes(),
                               true, record.is_control, record.completion_bytes,
                               std::move(submitted), false, nullptr,
                               record.control, &reserved);
        } catch (const std::bad_alloc&) {
            status = Status::diagnostic(StatusCode::ResourceExhausted);
        } catch (...) {
            status = Status::diagnostic(StatusCode::Internal);
        }
        if (!status.ok()) {
            if (completion) {
                invoke_noexcept(*completion, copy_failure(status), 0U);
                *completion = {};
            }
            if (status.code() == StatusCode::Closed) {
                // The stream closed after the check above, before its record
                // entered the wire queue.
                std::lock_guard<std::mutex> lock(mutex_);
                complete_control_locked(record.control, false);
                continue;
            }
            drain.reason = copy_failure(status);
            return status;
        }
    }
    return Status::success();
}

void SessionEngine::Impl::request_send_pump() noexcept {
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (send_pump_running_) {
            send_pump_again_ = true;
            return;
        }
        send_pump_running_ = true;
    }

    for (;;) {
        std::optional<Buffer> wire;
        CancellationToken cancellation;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            send_pump_again_ = false;
            if (terminal_locked() || send_in_progress_ ||
                outbound_queue_.empty()) {
                send_pump_running_ = false;
                return;
            }
            OutboundItem item = std::move(outbound_queue_.front());
            outbound_queue_.pop_front();
            const std::size_t wire_size = item.wire.size();
            active_send_.emplace(
                ActiveSend{item.is_control, wire_size, item.completion_bytes,
                           std::move(item.completion), item.control});
            wire.emplace(std::move(item.wire));
            send_in_progress_ = true;
            cancellation = cancellation_.token();
        }

        const std::weak_ptr<SessionEngine> weak = weak_owner();
        try {
            carrier_->async_send(
                std::move(*wire), std::move(cancellation),
                [weak](Status status, std::size_t transferred) noexcept {
                    if (auto engine = weak.lock()) {
                        engine->impl_->on_send_complete(
                            std::move(status), transferred);
                    }
                });
        } catch (const std::bad_alloc&) {
            on_send_complete(Status::diagnostic(StatusCode::ResourceExhausted),
                             0U);
        } catch (...) {
            on_send_complete(Status::diagnostic(StatusCode::Internal,
                                                "carrier threw while sending"),
                             0U);
        }

        std::lock_guard<std::mutex> lock(mutex_);
        if (send_in_progress_) {
            send_pump_running_ = false;
            return;
        }
    }
}

void SessionEngine::Impl::on_send_complete(
    Status status,
    std::size_t transferred) noexcept {
    Carrier::SendCompletion completion;
    std::size_t completion_bytes = 0U;
    bool must_fail = false;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!send_in_progress_ || !active_send_.has_value()) {
            return;
        }
        ActiveSend active = std::move(*active_send_);
        active_send_.reset();
        send_in_progress_ = false;
        queued_wire_bytes_ -= active.wire_bytes;
        if (active.is_control) {
            --queued_control_messages_;
        }
        if (status.ok() && transferred != active.wire_bytes) {
            status = Status::diagnostic(
                StatusCode::Internal, "carrier reported a partial record send");
        }
        complete_control_locked(active.control, true);
        completion = std::move(active.completion);
        completion_bytes = status.ok() ? active.completion_bytes : 0U;
        must_fail = !status.ok() && !terminal_locked();
        ++send_completions_in_progress_;
    }
    struct CompletionGuard final {
        Impl& owner;
        ~CompletionGuard() noexcept {
            {
                std::lock_guard<std::mutex> lock(owner.mutex_);
                --owner.send_completions_in_progress_;
            }
            owner.notify_if_teardown_complete();
        }
    } settled{*this};
    if (must_fail) {
        fail(copy_failure(status));
    }
    invoke_noexcept(completion, std::move(status), completion_bytes);
    if (must_fail) return;
    const Status controls = drain_owed_controls();
    if (!controls.ok()) return;
    bool writes_await_room = false;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        writes_await_room = writes_await_room_;
    }
    if (writes_await_room) drain_pending_writes();
    request_send_pump();
}

void SessionEngine::Impl::request_receive_pump() noexcept {
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (receive_pump_running_) {
            receive_pump_again_ = true;
            return;
        }
        receive_pump_running_ = true;
    }

    for (;;) {
        CancellationToken cancellation;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            receive_pump_again_ = false;
            if (terminal_locked() || receive_in_progress_) {
                receive_pump_running_ = false;
                return;
            }
            receive_in_progress_ = true;
            cancellation = cancellation_.token();
        }

        const std::weak_ptr<SessionEngine> weak = weak_owner();
        try {
            carrier_->async_receive(
                std::move(cancellation),
                [weak](Result<ReceivedRecord> result) noexcept {
                    if (auto engine = weak.lock()) {
                        engine->impl_->on_receive(std::move(result));
                    }
                });
        } catch (const std::bad_alloc&) {
            on_receive(Result<ReceivedRecord>(
                Status::diagnostic(StatusCode::ResourceExhausted)));
        } catch (...) {
            on_receive(Result<ReceivedRecord>(Status::diagnostic(
                StatusCode::Internal, "carrier threw while receiving")));
        }

        std::lock_guard<std::mutex> lock(mutex_);
        if (receive_in_progress_) {
            receive_pump_running_ = false;
            return;
        }
    }
}

void SessionEngine::Impl::on_receive(
    Result<ReceivedRecord> result) noexcept {
    Status status = Status::success();
    if (!result.ok()) {
        status = copy_failure(result.status());
    } else {
        try {
            status = process_received(std::move(result).take_value());
        } catch (const std::bad_alloc&) {
            status = Status::diagnostic(StatusCode::ResourceExhausted,
                                        "session receive allocation failed");
        } catch (...) {
            status = Status::diagnostic(StatusCode::Internal,
                                        "session receive processing threw");
        }
    }

    bool already_terminal = false;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        receive_in_progress_ = false;
        already_terminal = terminal_locked();
    }
    if (!status.ok() && !already_terminal) {
        fail(std::move(status));
        return;
    }
    if (!already_terminal) {
        request_receive_pump();
    }
}

Status SessionEngine::Impl::process_received(ReceivedRecord record) {
    if (expire_rekey(std::chrono::steady_clock::now())) {
        return Status::diagnostic(StatusCode::FailedPrecondition,
                                  "rekey acknowledgement deadline expired");
    }
    SessionState current;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        current = state_;
    }
    if (record.payload().empty() ||
        record.payload().size() > carrier_->max_record_size()) {
        return protocol_failure("carrier delivered an invalid record size");
    }
    record_bytes_received_.fetch_add(record.payload().size(), std::memory_order_relaxed);

    if (current == SessionState::Authenticating) {
        const auto decoded = ytp1::DecodeRecord(
            as_u8(record.payload().bytes()), limits_.max_frame_payload);
        if (!decoded.ok() ||
            (decoded.value->header.type != ytp1::RecordType::Auth &&
             decoded.value->header.type != ytp1::RecordType::AuthResult)) {
            return protocol_failure(
                "non-AUTH or malformed record arrived during authentication");
        }
        return handle_authentication_record(
            decoded.value->header.type,
            as_bytes(decoded.value->payload));
    }
    if (current != SessionState::AwaitingCapabilities &&
        current != SessionState::Active) {
        return protocol_failure("record arrived outside a live session");
    }

    // REKEY_ACK is the sole post-AUTH record carried without the YTP record
    // AEAD. Its provider payload is authenticated under the candidate new
    // directional root. Keeping the acknowledgement outside the old/new
    // record epochs lets opposite-direction rekeys cross without retaining a
    // retired root. TLS still protects the carrier. Every other post-AUTH
    // record remains protected and an ACK is admitted only in Active state.
    const auto unprotected = ytp1::DecodeRecord(
        as_u8(record.payload().bytes()), limits_.max_frame_payload);
    if (unprotected.ok()) {
        if (current != SessionState::Active ||
            unprotected.value->header.type != ytp1::RecordType::RekeyAck) {
            return protocol_failure(
                "unexpected unprotected post-AUTH record");
        }
        return process_rekey_ack(as_bytes(unprotected.value->payload));
    }
    const auto raw = record.payload().bytes();
    if (raw.size() >= 2U && raw[0] == std::byte{1} &&
        raw[1] == static_cast<std::byte>(ytp1::RecordType::RekeyAck)) {
        return protocol_failure("unprotected REKEY_ACK is malformed");
    }
    return process_protected_record(std::move(record));
}

Status SessionEngine::Impl::process_protected_record(
    ReceivedRecord record) {
    const auto wire = record.payload().bytes();
    if (wire.size() <= kProtectedEnvelopeBytes ||
        wire[0] != static_cast<std::byte>(kProtectedEnvelopeVersion) ||
        wire[1] != std::byte{0} || wire[2] != std::byte{0} ||
        wire[3] != std::byte{0}) {
        return protocol_failure("protected record envelope is malformed");
    }
    const RecordKeyToken token{
        read_u32(wire, 4U), read_u64(wire, 8U)};
    bool previous_epoch = false;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        previous_epoch = inbound_previous_open_ && inbound_epoch_ != 0U &&
                         token.epoch == inbound_epoch_ - 1U;
        if (inbound_sequence_exhausted_ ||
            (token.epoch != inbound_epoch_ && !previous_epoch) ||
            token.sequence != next_inbound_sequence_) {
            return protocol_failure(
                "protected record is replayed, out of order, or in the wrong epoch");
        }
        // The peer's first record of the new epoch closes the old one for
        // good. Records are ordered, so no old-epoch record may follow it.
        if (!previous_epoch) inbound_previous_open_ = false;
        if (next_inbound_sequence_ ==
            std::numeric_limits<std::uint64_t>::max()) {
            inbound_sequence_exhausted_ = true;
        } else {
            ++next_inbound_sequence_;
        }
    }

    Result<Buffer> opened(Status::diagnostic(StatusCode::Internal));
    try {
        std::lock_guard<std::mutex> security_lock(security_mutex_);
        opened = security_->open_record(
            token, wire.subspan(kProtectedEnvelopeBytes));
    } catch (const std::bad_alloc&) {
        return Status(StatusCode::ResourceExhausted,
                      "security provider allocation failed while opening");
    } catch (...) {
        return Status(StatusCode::Internal,
                      "security provider threw while opening a record");
    }
    if (!opened.ok()) {
        return opened.status();
    }
    Buffer plaintext = std::move(opened).take_value();
    if (plaintext.size() < ytp1::kFrameHeaderSize ||
        plaintext.size() > ytp1::kFrameHeaderSize +
                               limits_.max_frame_payload) {
        return protocol_failure(
            "security provider returned an invalid plaintext size");
    }
    const auto decoded = ytp1::DecodeRecord(
        as_u8(plaintext.bytes()), limits_.max_frame_payload);
    if (!decoded.ok()) {
        return protocol_failure("protected YTP/1 record is malformed");
    }
    if (decoded.value->header.type == ytp1::RecordType::RekeyInit &&
        previous_epoch) {
        return protocol_failure("REKEY_INIT arrived in the epoch it replaces");
    }
    if (decoded.value->header.type != ytp1::RecordType::RekeyInit) {
        std::lock_guard<std::mutex> lock(mutex_);
        std::uint64_t& bytes =
            previous_epoch ? inbound_previous_bytes_ : inbound_epoch_bytes_;
        std::uint64_t& records =
            previous_epoch ? inbound_previous_records_ : inbound_epoch_records_;
        if (decoded.value->payload.size() > epoch_payload_bytes_ - bytes ||
            records == epoch_record_limit_) {
            return protocol_failure("peer exceeded the directional epoch limit");
        }
        bytes += decoded.value->payload.size();
        ++records;
    }
    CarrierCredit outer_credit = record.take_credit();
    return process_decoded_record(*decoded.value,
                                  std::move(outer_credit));
}

Status SessionEngine::Impl::process_decoded_record(
    const ytp1::RecordView& record,
    CarrierCredit outer_credit) {
    SessionState current;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        current = state_;
    }
    if (current == SessionState::AwaitingCapabilities &&
        record.header.type != ytp1::RecordType::Capabilities) {
        return protocol_failure(
            "peer sent protected traffic before capabilities");
    }
    if (current == SessionState::Active &&
        record.header.type == ytp1::RecordType::Capabilities) {
        return protocol_failure("peer repeated its capability manifest");
    }

    switch (record.header.type) {
    case ytp1::RecordType::Capabilities:
        return process_capabilities(as_bytes(record.payload));
    case ytp1::RecordType::Open:
        return process_open(record);
    case ytp1::RecordType::Data:
    case ytp1::RecordType::Packet:
        return process_application_data(record, std::move(outer_credit));
    case ytp1::RecordType::Close:
        return process_close(record);
    case ytp1::RecordType::ConnectionCredit:
        return process_connection_credit(as_bytes(record.payload));
    case ytp1::RecordType::StreamCredit:
        return process_stream_credit(record);
    case ytp1::RecordType::RekeyInit:
        return process_rekey_init(as_bytes(record.payload));
    case ytp1::RecordType::RekeyAck:
        return protocol_failure(
            "REKEY_ACK must use its authenticated unprotected form");
    case ytp1::RecordType::Ping:
        if (record.payload.size() != kPingPayloadBytes) {
            return protocol_failure("PING payload has the wrong size");
        }
        return enqueue_record(
            ytp1::RecordType::Pong, StreamId::control(),
            as_bytes(record.payload), true, true);
    case ytp1::RecordType::Pong:
        if (record.payload.size() != kPingPayloadBytes) {
            return protocol_failure("PONG payload has the wrong size");
        }
        return Status::success();
    case ytp1::RecordType::Auth:
    case ytp1::RecordType::AuthResult:
        return protocol_failure("AUTH record appeared after authentication");
    }
    return protocol_failure("unknown YTP/1 record type");
}

Status SessionEngine::Impl::process_capabilities(
    std::span<const std::byte> payload) {
    std::vector<std::byte> expected;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (state_ != SessionState::AwaitingCapabilities) {
            return protocol_failure("capabilities arrived in the wrong state");
        }
        expected = authenticated_peer_capabilities_;
    }
    if (payload.size() != expected.size() ||
        !std::equal(payload.begin(), payload.end(), expected.begin())) {
        return protocol_failure(
            "peer capabilities differ from authenticated AUTH bytes");
    }
    const auto decoded = ytp1::DecodeCapabilityManifest(as_u8(payload));
    if (!decoded.ok()) {
        return protocol_failure("peer capabilities are not canonical");
    }

    StartCompletion completion;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (state_ != SessionState::AwaitingCapabilities) {
            return protocol_failure("capability state changed unexpectedly");
        }
        peer_manifest_ = *decoded.value;
        state_ = SessionState::Active;
        // Empty the member, which a move need not do (libc++ leaves a small
        // target in place), or stop() would complete the start a second time.
        completion = std::exchange(start_completion_, nullptr);
    }
    Status success = Status::success();
    invoke_noexcept(completion, success);
    return Status::success();
}

const ytp1::Capability* SessionEngine::Impl::local_capability(
    std::string_view name,
    ServiceKind kind) const noexcept {
    for (const ytp1::Capability& capability : local_manifest_.entries) {
        auto mapped = from_ytp_service_kind(capability.service_kind);
        if (mapped.ok() && mapped.value() == kind &&
            capability.service_name == name) {
            return &capability;
        }
    }
    return nullptr;
}

const ytp1::Capability* SessionEngine::Impl::peer_capability(
    std::string_view name,
    ServiceKind kind) const noexcept {
    for (const ytp1::Capability& capability : peer_manifest_.entries) {
        auto mapped = from_ytp_service_kind(capability.service_kind);
        if (mapped.ok() && mapped.value() == kind &&
            capability.service_name == name) {
            return &capability;
        }
    }
    return nullptr;
}

std::size_t SessionEngine::Impl::service_stream_count_locked(
    std::string_view name,
    ServiceKind kind) const noexcept {
    return static_cast<std::size_t>(std::count_if(
        streams_.begin(), streams_.end(),
        [name, kind](const auto& entry) {
            return !entry.second->closed && entry.second->kind == kind &&
                   entry.second->service_name == name;
        }));
}

Status SessionEngine::Impl::process_open(
    const ytp1::RecordView& record) {
    const auto decoded = ytp1::DecodeOpen(record.payload);
    if (!decoded.ok()) return protocol_failure("OPEN payload is malformed");
    auto kind = from_ytp_service_kind(decoded.value->service_kind);
    if (!kind.ok()) return copy_failure(kind.status());
    auto id = StreamId::peer_application(
        record.header.stream_id.value(), graph_->local_role());
    if (!id.ok()) return protocol_failure("OPEN stream ownership is invalid");
    const StreamId stream_id = id.value();
    std::optional<RouteDestination> destination;
    if (decoded.value->destination.transport != ytp1::TransportProtocol::None) {
        auto route = from_ytp_destination(decoded.value->destination);
        if (!route.ok()) return protocol_failure("OPEN destination is invalid");
        destination.emplace(std::move(route).take_value());
    }
    std::shared_ptr<StreamHandler> handler;
    std::optional<PeerEvidence> peer;
    std::optional<StreamCloseCode> rejection;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (state_ != SessionState::Active) {
            return protocol_failure("OPEN arrived before session activation");
        }
        if (stream_id.value() <= last_peer_stream_id_) {
            return protocol_failure("peer OPEN stream ID was reused or regressed");
        }
        last_peer_stream_id_ = stream_id.value();
        if (streams_.size() >= limits_.max_streams ||
            pending_opens_ >= limits_.max_pending_opens) {
            return Status::diagnostic(
                StatusCode::ResourceExhausted,
                "peer OPEN exceeds the session stream bound");
        }
        const auto* advertised = local_capability(
            decoded.value->service_name, kind.value());
        if (!advertised) {
            rejection = StreamCloseCode::Unsupported;
        } else if (service_stream_count_locked(decoded.value->service_name,
                                               kind.value()) >=
                   advertised->max_concurrent_streams) {
            return Status::diagnostic(StatusCode::ResourceExhausted,
                                      "peer OPEN exceeds the service bound");
        } else {
            handler = graph_->stream_handler(decoded.value->service_name,
                                             kind.value());
            if (!handler || handler->service_kind() != kind.value()) {
                return protocol_failure("advertised service lacks its handler");
            }
        }
        if (!authenticated_peer_) return protocol_failure("OPEN lacks peer evidence");
        peer = authenticated_peer_;
    }
    auto context_result = StreamOpenContext::create(
        stream_id, decoded.value->service_name, kind.value(),
        std::move(*peer), std::move(destination));
    if (!context_result.ok()) return copy_failure(context_result.status());
    auto context = std::move(context_result).take_value();
    auto stream = std::make_shared<StreamStateData>(
        stream_id, decoded.value->service_name, kind.value(), true);
    stream->max_receive_credit = limits_.max_stream_credit;
    for (const ServiceRequirement& service : graph_->suite().services()) {
        if (service.service_name() == decoded.value->service_name &&
            service.service_kind() == kind.value() &&
            service.max_receive_credit() != 0U) {
            stream->max_receive_credit =
                std::min(limits_.max_stream_credit,
                         std::max(service.max_receive_credit(),
                                  limits_.max_frame_payload));
        }
    }
    auto responder = std::make_shared<EngineStreamResponder>(
        weak_owner(), stream_id, kind.value(), affinity_,
        kind.value() == ServiceKind::PacketChannel ? limits_.max_packet_size
                                                  : limits_.max_frame_payload);
    stream->responder = responder;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (terminal_locked()) return Status::diagnostic(StatusCode::Closed);
        if (streams_.size() >= limits_.max_streams ||
            pending_opens_ >= limits_.max_pending_opens) {
            return Status::diagnostic(StatusCode::ResourceExhausted);
        }
        const auto [_, inserted] = streams_.emplace(stream_id.value(), stream);
        if (!inserted) return protocol_failure("peer OPEN reused an active ID");
        ++pending_opens_;
    }
    if (rejection) {
        return abort_stream(stream_id, *rejection,
                            Status::diagnostic(StatusCode::NotFound));
    }
    Status authorization;
    try {
        authorization = handler->authorize(context);
    } catch (...) {
        authorization = Status::diagnostic(StatusCode::Internal);
    }
    if (!authorization.ok()) {
        return abort_stream(stream_id, StreamCloseCode::Unauthorized,
                            std::move(authorization));
    }
    const RouteDestination* route = context.destination_if();
    if (route) {
        const auto required = route->protocol() == NetworkProtocol::Tcp
            ? Capability::DirectTcp : Capability::DirectUdp;
        if (!handler->descriptor().capabilities().contains(required)) {
            return abort_stream(stream_id, StreamCloseCode::Unsupported,
                                Status::diagnostic(StatusCode::NotFound));
        }
    }
    const auto weak = weak_owner();
    try {
        StreamHandler::AcceptanceCompletion completion =
            [weak, stream_id](Status status) noexcept {
                if (const auto engine = weak.lock()) {
                    engine->impl_->complete_peer_open(stream_id, std::move(status));
                }
            };
        if (route) {
            handler->async_route(make_authorized_route_request(
                stream_id, decoded.value->service_name,
                context.peer_evidence(), *route), graph_->route_provider(),
                responder, std::move(completion));
        } else {
            handler->async_open(std::move(context), responder, std::move(completion));
        }
    } catch (const std::bad_alloc&) {
        complete_peer_open(stream_id,
                           Status::diagnostic(StatusCode::ResourceExhausted));
    } catch (...) {
        complete_peer_open(stream_id, Status::diagnostic(StatusCode::Internal));
    }
    return Status::success();
}

void SessionEngine::Impl::complete_peer_open(StreamId stream_id,
                                            Status status) noexcept {
    try {
        std::uint32_t initial = 0U;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            const auto it = streams_.find(stream_id.value());
            if (terminal_locked() || it == streams_.end() || it->second->closed) return;
            if (!it->second->opened_by_peer || !it->second->opening) return;
            if (status.ok()) {
                it->second->opening = false;
                --pending_opens_;
                initial = std::min(limits_.initial_stream_credit,
                                   it->second->max_receive_credit);
                it->second->receive_window.size = initial;
                it->second->receive_window.owed = initial;
                stream_controls_owed_ = true;
            }
        }
        if (status.ok()) {
            status = drain_owed_controls();
            if (status.ok()) status = finish_stream_shutdown_if_ready(stream_id);
            // A concurrent local cancellation can win before acceptance is
            // published. Its terminal handshake already owns stream cleanup.
            if (status.code() == StatusCode::Closed) return;
        } else {
            // Destination policy can refuse after asynchronous DNS resolution.
            // Preserve that authorization decision for the opener.
            const auto code = status.code() == StatusCode::PermissionDenied
                ? StreamCloseCode::Unauthorized : StreamCloseCode::HandlerFailure;
            status = abort_stream(stream_id, code, std::move(status));
        }
        if (!status.ok()) fail(std::move(status));
    } catch (const std::bad_alloc&) {
        fail(Status::diagnostic(StatusCode::ResourceExhausted));
    } catch (...) {
        fail(Status::diagnostic(StatusCode::Internal));
    }
}

Status SessionEngine::Impl::process_application_data(
    const ytp1::RecordView& record,
    CarrierCredit outer_credit) {
    const std::uint32_t value = record.header.stream_id.value();
    const EndpointRole owner = (value & 1U) != 0U
        ? EndpointRole::Client
        : EndpointRole::Server;
    auto stream_id = StreamId::application(value, owner);
    if (!stream_id.ok()) {
        return protocol_failure("application record stream ID is invalid");
    }
    if (record.payload.empty()) {
        return protocol_failure("empty DATA/PACKET record is forbidden");
    }

    std::shared_ptr<StreamStateData> stream;
    bool discard_crossed_data = false;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto it = streams_.find(value);
        if (it == streams_.end() || it->second->settlement_received ||
            it->second->terminal_received) {
            return protocol_failure("data arrived after the peer stream barrier");
        }
        stream = it->second;
        if (stream->peer_write_closed) {
            return protocol_failure(
                "data arrived after the peer shut down its write side");
        }
        const bool correct_type =
            (record.header.type == ytp1::RecordType::Data &&
             stream->kind == ServiceKind::ByteStream) ||
            (record.header.type == ytp1::RecordType::Packet &&
             stream->kind == ServiceKind::PacketChannel);
        if (!correct_type) {
            return protocol_failure("record type does not match stream kind");
        }
        if (stream->kind == ServiceKind::PacketChannel &&
            record.payload.size() > limits_.max_packet_size) {
            return protocol_failure("packet exceeds the session packet bound");
        }
        if (record.payload.size() > stream->inbound_credit ||
            record.payload.size() > inbound_connection_credit_) {
            return protocol_failure("peer exceeded granted flow credit");
        }
        discard_crossed_data = stream->closed;
        if (discard_crossed_data) {
            stream->inbound_credit -= record.payload.size();
            inbound_connection_credit_ -= record.payload.size();
            note_packet_locked(*stream, record.payload.size());
            payload_bytes_received_.fetch_add(record.payload.size(),
                                              std::memory_order_relaxed);
        }
        // Credit already keeps a stream's queue within its receive window and
        // the session's within max_queued_bytes. These checks stop a local
        // accounting error from holding more.
        if (!discard_crossed_data && !stream->pending_read.has_value() &&
            (stream->inbound_queued_bytes > stream->receive_window.size ||
             record.payload.size() >
                 stream->receive_window.size - stream->inbound_queued_bytes ||
             record.payload.size() >
                 limits_.max_queued_bytes - inbound_queued_bytes_)) {
            return Status(StatusCode::ResourceExhausted,
                          "inbound application queue is full");
        }
    }

    if (discard_crossed_data) {
        return_receive_credit(stream_id.value(), record.payload.size());
        return Status::success();
    }

    auto copied = Buffer::copy_from(
        as_bytes(record.payload), limits_.max_frame_payload);
    if (!copied.ok()) {
        return copied.status();
    }
    std::shared_ptr<CarrierCredit> outer;
    try {
        outer = std::make_shared<CarrierCredit>(std::move(outer_credit));
    } catch (const std::bad_alloc&) {
        return Status(StatusCode::ResourceExhausted,
                      "receive-credit lease allocation failed");
    }
    const std::weak_ptr<SessionEngine> weak = weak_owner();
    std::optional<CarrierCredit::ReleaseHandler> release;
    try {
        release.emplace(
            [weak, stream_id = stream_id.value(), outer](std::size_t bytes) {
                if (auto engine = weak.lock()) {
                    engine->impl_->return_receive_credit(stream_id, bytes);
                }
                outer->release_now();
            });
    } catch (const std::bad_alloc&) {
        return Status(StatusCode::ResourceExhausted,
                      "receive-credit callback allocation failed");
    }

    std::optional<PendingRead> pending_read;
    std::optional<ReceivedRecord> application_record;
    Status publication = Status::success();
    {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto it = streams_.find(value);
        if (it == streams_.end() || it->second.get() != stream.get() ||
            stream->terminal_received || stream->settlement_received ||
            stream->peer_write_closed) {
            return protocol_failure("data crossed the peer stream barrier");
        }
        if (record.payload.size() > stream->inbound_credit ||
            record.payload.size() > inbound_connection_credit_) {
            return protocol_failure("peer exceeded granted flow credit");
        }
        discard_crossed_data = stream->closed;
        if (!discard_crossed_data && !stream->pending_read &&
            (stream->inbound_queued_bytes > stream->receive_window.size ||
             record.payload.size() >
                 stream->receive_window.size - stream->inbound_queued_bytes ||
             record.payload.size() >
                 limits_.max_queued_bytes - inbound_queued_bytes_)) {
            return Status::diagnostic(StatusCode::ResourceExhausted,
                                      "inbound application queue is full");
        }
        stream->inbound_credit -= record.payload.size();
        inbound_connection_credit_ -= record.payload.size();
        note_packet_locked(*stream, record.payload.size());
        payload_bytes_received_.fetch_add(record.payload.size(), std::memory_order_relaxed);
        if (!discard_crossed_data) {
            take_connection_credit_locked(false, 0U);
            application_record.emplace(std::move(copied).take_value(),
                CarrierCredit(record.payload.size(), std::move(*release)));
            if (stream->pending_read) {
                pending_read.emplace(std::move(*stream->pending_read));
                stream->pending_read.reset();
            } else {
                try {
                    stream->inbound.emplace_back(std::move(*application_record));
                    stream->inbound_queued_bytes += record.payload.size();
                    inbound_queued_bytes_ += record.payload.size();
                } catch (const std::bad_alloc&) {
                    publication = Status::diagnostic(
                        StatusCode::ResourceExhausted,
                        "inbound application queue allocation failed");
                }
            }
        }
    }
    if (discard_crossed_data) {
        return_receive_credit(stream_id.value(), record.payload.size());
        return Status::success();
    }
    if (!publication.ok()) {
        return publication;
    }
    if (pending_read.has_value()) {
        auto result = Result<ReceivedRecord>(
            std::move(*application_record));
        invoke_noexcept(pending_read->completion, std::move(result));
    }
    return drain_owed_controls();
}

Status SessionEngine::Impl::process_close(const ytp1::RecordView& record) {
    if (record.payload.size() != kClosePayloadBytes ||
        record.payload[0] > static_cast<std::uint8_t>(StreamCloseCode::Settled)) {
        return protocol_failure("CLOSE payload is invalid");
    }
    const auto code = static_cast<StreamCloseCode>(record.payload[0]);
    const auto value = record.header.stream_id.value();
    auto id = StreamId::wire_application(value);
    if (!id.ok()) return protocol_failure("CLOSE stream ID is invalid");
    StreamResponder::ReadCompletion read;
    bool fully_closed = false;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto it = streams_.find(value);
        if (it == streams_.end()) return protocol_failure("CLOSE names an unknown stream");
        auto& stream = *it->second;
        if (code == StreamCloseCode::Settled) {
            if (stream.settlement_received ||
                !stream.expects_peer_settlement()) {
                return protocol_failure("stream settlement is unexpected");
            }
            stream.settlement_received = true;
        } else if (code == StreamCloseCode::Normal) {
            if (stream.peer_write_closed || stream.terminal_received ||
                stream.settlement_received || stream.opening) {
                return protocol_failure("CLOSE repeated or preceded acceptance");
            }
            stream.peer_write_closed = true;
            if (stream.inbound.empty() && !stream.closed && stream.responder) {
                stream.responder->mark_end_of_stream();
            }
            if (stream.inbound.empty() && stream.pending_read) {
                read = std::move(stream.pending_read->completion);
                stream.pending_read.reset();
            }
            fully_closed = stream.local_write_closed && stream.inbound.empty();
        } else {
            if (stream.terminal_received || stream.settlement_received) {
                return protocol_failure("terminal CLOSE repeated a peer barrier");
            }
            stream.terminal_received = true;
            if (stream.responder) stream.responder->mark_terminated();
        }
    }
    if (code != StreamCloseCode::Normal && code != StreamCloseCode::Settled) {
        const auto status = code == StreamCloseCode::Unauthorized
            ? StatusCode::FailedPrecondition
            : code == StreamCloseCode::Unsupported ? StatusCode::NotFound
            : code == StreamCloseCode::HandlerFailure ? StatusCode::Internal
                                                       : StatusCode::Cancelled;
        remove_stream(
            id.value(),
            Status::diagnostic(status, "peer refused or aborted the stream"));
    } else if (fully_closed) {
        remove_stream(id.value(), Status::diagnostic(StatusCode::Closed));
    }
    if (read) {
        invoke_noexcept(read, Result<ReceivedRecord>(Status::diagnostic(
                                  StatusCode::EndOfStream,
                                  "peer shut down the stream write side")));
    }
    return settle_handshake(id.value());
}

Status SessionEngine::Impl::abort_stream(StreamId stream_id,
                                         StreamCloseCode code, Status reason) {
    bool unpublished = false;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto it = streams_.find(stream_id.value());
        if (it == streams_.end() || it->second->terminal_sent ||
            it->second->settlement_sent) return Status::success();
        unpublished = !it->second->opened_by_peer &&
                      !it->second->open_published;
        it->second->terminal_sent = !unpublished;
        if (!unpublished) {
            it->second->terminal_owed = code;
            stream_controls_owed_ = true;
            if (!it->second->fin_queued) it->second->fin_owed = false;
        }
    }
    remove_stream(stream_id, std::move(reason));
    if (unpublished) {
        std::shared_ptr<StreamStateData> retired;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            const auto it = streams_.find(stream_id.value());
            if (it != streams_.end()) {
                retired = std::move(it->second);
                streams_.erase(it);
            }
        }
        return Status::success();
    }
    // Marking closed precedes publication. The record-order lock in enqueue
    // prevents any later DATA or credit publication after this terminal CLOSE.
    return drain_owed_controls();
}

Status SessionEngine::Impl::settle_handshake(StreamId stream_id) {
    std::shared_ptr<StreamStateData> stream;
    bool send_settlement = false;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto it = streams_.find(stream_id.value());
        if (it == streams_.end()) return Status::success();
        stream = it->second;
        if (stream->closed && !stream->settlement_sent &&
            (stream->terminal_received ||
             (stream->local_write_closed && stream->peer_write_closed))) {
            stream->settlement_sent = true;
            stream->settlement_owed = true;
            stream_controls_owed_ = true;
            send_settlement = true;
        }
    }
    if (send_settlement) {
        const auto status = drain_owed_controls();
        if (!status.ok()) return copy_failure(status);
    }
    {
        std::lock_guard<std::mutex> lock(mutex_);
        retire_stream_locked(stream_id);
    }
    return Status::success();
}

Status SessionEngine::Impl::process_connection_credit(
    std::span<const std::byte> payload) {
    const auto decoded = ytp1::DecodeCreditUpdate(as_u8(payload));
    if (!decoded.ok()) {
        return protocol_failure("connection-credit update is malformed");
    }
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (*decoded.value >
            ytp1::kMaxCreditIncrement - outbound_connection_credit_) {
            return protocol_failure(
                "connection-credit update exceeds the YTP/1 bound");
        }
        outbound_connection_credit_ += *decoded.value;
    }
    drain_pending_writes();
    return Status::success();
}

Status SessionEngine::Impl::process_stream_credit(const ytp1::RecordView& record) {
    const auto decoded = ytp1::DecodeCreditUpdate(record.payload);
    if (!decoded.ok()) return protocol_failure("stream-credit update is malformed");
    std::shared_ptr<StreamStateData> stream;
    bool accepted = false;
    std::uint32_t initial = 0U;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto it = streams_.find(record.header.stream_id.value());
        if (it == streams_.end() || it->second->settlement_received ||
            it->second->terminal_received) {
            return protocol_failure("credit arrived after the peer stream barrier");
        }
        stream = it->second;
        if (stream->opening && stream->opened_by_peer) {
            return protocol_failure("opener granted credit before acceptance");
        }
        // The peer sizes its own receive window, so only the protocol's bound
        // on held credit applies here, not this side's configuration.
        if (*decoded.value >
            ytp1::kMaxCreditIncrement - stream->outbound_credit) {
            return protocol_failure(
                "stream-credit update exceeds the YTP/1 bound");
        }
        stream->outbound_credit += *decoded.value;
        if (!stream->closed && stream->opening) {
            stream->opening = false;
            --pending_opens_;
            accepted = true;
            stream->acceptance_ready = true;
            initial = std::min(limits_.initial_stream_credit,
                               stream->max_receive_credit);
            stream->receive_window.size = initial;
            stream->receive_window.owed = initial;
            stream_controls_owed_ = true;
        }
        if (stream->closed) return Status::success();
    }
    if (accepted) {
        Status credit = drain_owed_controls();
        if (credit.code() == StatusCode::Closed) return Status::success();
        if (!credit.ok()) return credit;
    }
    drain_pending_writes();
    return Status::success();
}

void SessionEngine::Impl::async_open(
    std::string_view service_name, ServiceKind service_kind,
    std::optional<RouteDestination> destination, CancellationToken cancellation,
    OpenCompletion completion) {
    if (!completion) return;
    auto reject = [&](Status status) noexcept {
        invoke_noexcept(completion,
            Result<std::shared_ptr<StreamResponder>>(std::move(status)));
    };
    if (cancellation.is_cancelled()) {
        reject(Status::diagnostic(StatusCode::Cancelled));
        return;
    }
    if (!valid_service_name(service_name)) {
        reject(Status::diagnostic(StatusCode::InvalidArgument,
                                  "service name is invalid"));
        return;
    }
    auto kind = to_ytp_service_kind(service_kind);
    if (!kind.ok()) { reject(copy_failure(kind.status())); return; }
    if (destination &&
        ((service_kind == ServiceKind::ByteStream &&
          destination->protocol() != NetworkProtocol::Tcp) ||
         (service_kind == ServiceKind::PacketChannel &&
          destination->protocol() != NetworkProtocol::Udp))) {
        reject(Status::diagnostic(
            StatusCode::InvalidArgument,
            "route protocol does not match the service kind"));
        return;
    }
    std::shared_ptr<StreamStateData> stream;
    try {
        ytp1::OpenRequest request;
        request.service_kind = kind.value();
        request.service_name.assign(service_name);
        if (destination) {
            auto encoded_destination = to_ytp_destination(*destination);
            if (!encoded_destination.ok()) {
                reject(copy_failure(encoded_destination.status()));
                return;
            }
            request.destination = std::move(encoded_destination).take_value();
        }
        auto encoded = ytp1::EncodeOpen(request);
        if (!encoded.ok()) {
            reject(Status::diagnostic(StatusCode::InvalidArgument,
                                      "OPEN cannot be encoded canonically"));
            return;
        }
        Status admission;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (state_ != SessionState::Active) {
                admission = Status::diagnostic(StatusCode::FailedPrecondition,
                                               "session is not active");
            } else if (local_stream_ids_exhausted_ ||
                       streams_.size() >= limits_.max_streams ||
                       pending_opens_ >= limits_.max_pending_opens) {
                admission =
                    Status::diagnostic(StatusCode::ResourceExhausted,
                                       "session stream capacity is exhausted");
            } else {
                const auto* advertised = peer_capability(service_name, service_kind);
                if (!advertised) {
                    admission = Status::diagnostic(
                        StatusCode::NotFound,
                        "peer did not advertise this service and kind");
                } else if (service_stream_count_locked(service_name, service_kind) >=
                           advertised->max_concurrent_streams) {
                    admission = Status::diagnostic(
                        StatusCode::ResourceExhausted,
                        "peer service stream limit is exhausted");
                } else {
                    auto id = StreamId::application(next_local_stream_id_,
                                                    graph_->local_role());
                    if (!id.ok()) {
                        admission = copy_failure(id.status());
                    } else {
                        stream = std::make_shared<StreamStateData>(
                            id.value(), std::string(service_name), service_kind, false);
                        stream->max_receive_credit = limits_.max_stream_credit;
                        stream->responder = std::make_shared<EngineStreamResponder>(
                            weak_owner(), id.value(), service_kind, affinity_,
                            service_kind == ServiceKind::PacketChannel
                                ? limits_.max_packet_size : limits_.max_frame_payload);
                        streams_.emplace(id.value().value(), stream);
                        stream->open_completion = std::move(completion);
                        ++pending_opens_;
                        if (next_local_stream_id_ > StreamId::kMaxApplicationValue - 2U) {
                            local_stream_ids_exhausted_ = true;
                        } else {
                            next_local_stream_id_ += 2U;
                        }
                    }
                }
            }
        }
        if (!admission.ok()) { reject(std::move(admission)); return; }
        QueueAdmission admission_result = QueueAdmission::Unattempted;
        Status sent = enqueue_record(ytp1::RecordType::Open, stream->id,
                                     as_bytes(*encoded.value), true, false, 0U,
                                     {}, false, &admission_result);
        if (!sent.ok()) {
            if (admission_result == QueueAdmission::Refused) {
                const auto closed = abort_stream(
                    stream->id, StreamCloseCode::Aborted, std::move(sent));
                if (!closed.ok()) fail(copy_failure(closed));
            } else {
                fail(std::move(sent));
            }
            return;
        }
        const auto weak = weak_owner();
        auto registered = cancellation.register_callback([weak, id = stream->id] {
            if (const auto engine = weak.lock()) engine->impl_->cancel_open(id);
        });
        if (!registered.ok()) {
            const Status closed = abort_stream(stream->id, StreamCloseCode::Aborted,
                                                copy_failure(registered.status()));
            if (!closed.ok()) fail(copy_failure(closed));
            return;
        }
        auto registration = std::move(registered).take_value();
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (!stream->closed &&
                (stream->opening || stream->acceptance_ready)) {
                stream->open_cancellation = std::move(registration);
            }
        }
    } catch (const std::bad_alloc&) {
        if (stream && !completion) {
            fail(Status::diagnostic(StatusCode::ResourceExhausted));
        } else {
            reject(Status::diagnostic(StatusCode::ResourceExhausted));
        }
    } catch (...) {
        if (stream && !completion) {
            fail(Status::diagnostic(StatusCode::Internal));
        } else {
            reject(Status::diagnostic(StatusCode::Internal));
        }
    }
}

void SessionEngine::Impl::cancel_open(StreamId stream_id) noexcept {
    try {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            const auto it = streams_.find(stream_id.value());
            if (it == streams_.end() ||
                (!it->second->opening && !it->second->acceptance_ready) ||
                it->second->opened_by_peer || it->second->closed)
                return;
        }
        const auto status =
            abort_stream(stream_id, StreamCloseCode::Aborted,
                         Status::diagnostic(StatusCode::Cancelled));
        if (!status.ok()) fail(copy_failure(status));
    } catch (const std::bad_alloc&) {
        fail(Status::diagnostic(StatusCode::ResourceExhausted));
    } catch (...) {
        fail(Status::diagnostic(StatusCode::Internal));
    }
}

void SessionEngine::Impl::stream_read(
    StreamId stream_id,
    CancellationToken cancellation,
    StreamResponder::ReadCompletion completion) {
    if (!completion) {
        return;
    }
    if (cancellation.is_cancelled()) {
        auto result = Result<ReceivedRecord>(Status::diagnostic(
            StatusCode::Cancelled, "stream read was cancelled"));
        invoke_noexcept(completion, std::move(result));
        return;
    }
    std::optional<ReceivedRecord> ready;
    std::optional<std::uint64_t> queued_operation;
    Status status = Status::success();
    bool retire_after_read = false;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto it = streams_.find(stream_id.value());
        if (it == streams_.end() || it->second->closed) {
            status = Status::diagnostic(StatusCode::Closed, "stream is closed");
        } else if (it->second->pending_read.has_value()) {
            status = Status::diagnostic(StatusCode::FailedPrecondition,
                                        "stream already has a pending read");
        } else if (!it->second->inbound.empty()) {
            ready.emplace(std::move(it->second->inbound.front()));
            it->second->inbound.pop_front();
            it->second->inbound_queued_bytes -= ready->payload().size();
            inbound_queued_bytes_ -= ready->payload().size();
            if (it->second->peer_write_closed && it->second->inbound.empty() &&
                it->second->responder) {
                // Published before delivery: a reader re-entering from this
                // completion must see EOF even if the entry retires below.
                it->second->responder->mark_end_of_stream();
            }
            retire_after_read = it->second->peer_write_closed &&
                                it->second->local_write_closed &&
                                it->second->inbound.empty();
        } else if (it->second->peer_write_closed) {
            status = Status::diagnostic(StatusCode::EndOfStream,
                                        "peer shut down the stream write side");
            if (it->second->responder) {
                it->second->responder->mark_end_of_stream();
            }
            retire_after_read = it->second->local_write_closed;
        } else {
            if (operation_ids_exhausted_) {
                status =
                    Status::diagnostic(StatusCode::ResourceExhausted,
                                       "stream operation IDs are exhausted");
            } else {
                const std::uint64_t operation_id = next_operation_id_;
                if (next_operation_id_ ==
                    std::numeric_limits<std::uint64_t>::max()) {
                    operation_ids_exhausted_ = true;
                } else {
                    ++next_operation_id_;
                }
                it->second->pending_read.emplace(
                    operation_id, std::move(completion));
                queued_operation = operation_id;
            }
        }
    }
    if (retire_after_read) {
        remove_stream(stream_id, Status::diagnostic(StatusCode::Closed));
        try {
            const auto settled = settle_handshake(stream_id);
            if (!settled.ok()) fail(copy_failure(settled));
        } catch (const std::bad_alloc&) {
            fail(Status::diagnostic(StatusCode::ResourceExhausted));
        } catch (...) {
            fail(Status::diagnostic(StatusCode::Internal));
        }
    }
    if (!status.ok()) {
        auto result = Result<ReceivedRecord>(std::move(status));
        invoke_noexcept(completion, std::move(result));
        return;
    }
    if (queued_operation.has_value()) {
        const std::weak_ptr<SessionEngine> weak = weak_owner();
        Result<CancellationRegistration> registration(
            Status::diagnostic(StatusCode::Internal));
        try {
            registration = cancellation.register_callback(
                [weak, stream_id, operation_id = *queued_operation]() noexcept {
                    if (auto engine = weak.lock()) {
                        engine->impl_->cancel_pending_read(
                            stream_id, operation_id,
                            Status::diagnostic(StatusCode::Cancelled,
                                               "stream read was cancelled"));
                    }
                });
        } catch (const std::bad_alloc&) {
            cancel_pending_read(
                stream_id, *queued_operation,
                Status::diagnostic(StatusCode::ResourceExhausted));
            return;
        } catch (...) {
            cancel_pending_read(stream_id, *queued_operation,
                                Status::diagnostic(StatusCode::Internal));
            return;
        }
        if (!registration.ok()) {
            cancel_pending_read(stream_id, *queued_operation,
                                copy_failure(registration.status()));
            return;
        }
        CancellationRegistration installed =
            std::move(registration).take_value();
        std::lock_guard<std::mutex> lock(mutex_);
        const auto it = streams_.find(stream_id.value());
        if (it != streams_.end() &&
            it->second->pending_read.has_value() &&
            it->second->pending_read->operation_id == *queued_operation) {
            it->second->pending_read->cancellation = std::move(installed);
        }
        return;
    }
    auto result = Result<ReceivedRecord>(std::move(*ready));
    invoke_noexcept(completion, std::move(result));
}

void SessionEngine::Impl::stream_write(
    StreamId stream_id,
    Buffer payload,
    CancellationToken cancellation,
    StreamResponder::WriteCompletion completion) {
    if (!completion) return;
    if (cancellation.is_cancelled()) {
        invoke_noexcept(completion,
                        Status::diagnostic(StatusCode::Cancelled,
                                           "stream write was cancelled"),
                        0U);
        return;
    }
    Status status = Status::success();
    std::optional<std::uint64_t> queued_operation;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto it = streams_.find(stream_id.value());
        if (it == streams_.end() || it->second->closed) {
            status = Status::diagnostic(StatusCode::Closed, "stream is closed");
        } else if (it->second->local_write_shutdown_requested) {
            status = Status::diagnostic(StatusCode::Closed,
                                        "stream write side is shut down");
        } else if (payload.empty() ||
                   payload.size() > limits_.max_frame_payload ||
                   payload.size() > limits_.max_connection_credit ||
                   payload.size() > limits_.max_stream_credit ||
                   (it->second->kind == ServiceKind::PacketChannel &&
                    payload.size() > limits_.max_packet_size)) {
            status = Status::diagnostic(StatusCode::InvalidArgument,
                                        "stream payload size is invalid");
        } else {
            auto& stream = *it->second;
            // Shrinking a payload does not release its backing allocation.
            // Memory admission is independent of wire and flow-credit bytes.
            const std::size_t storage_bytes = payload.retained_capacity();
            // Later writes queue behind the ones already waiting for room.
            const bool admitted =
                !writes_await_room_ && write_fits_locked(storage_bytes);
            if (storage_bytes > limits_.max_stream_queued_bytes -
                                    stream.outbound_queued_bytes ||
                write_charge(storage_bytes) > application_queue_limit() ||
                stream.write_waiting) {
                status = Status::diagnostic(StatusCode::ResourceExhausted,
                                            "stream write queue is full");
            } else if (operation_ids_exhausted_) {
                status =
                    Status::diagnostic(StatusCode::ResourceExhausted,
                                       "stream operation IDs are exhausted");
            } else {
                try {
                    const std::uint64_t operation_id = next_operation_id_;
                    stream.pending_writes.emplace_back(
                        operation_id, std::move(payload),
                        std::move(completion));
                    if (next_operation_id_ ==
                        std::numeric_limits<std::uint64_t>::max()) {
                        operation_ids_exhausted_ = true;
                    } else {
                        ++next_operation_id_;
                    }
                    if (admitted) {
                        stream.outbound_queued_bytes += storage_bytes;
                        pending_write_bytes_ += write_charge(storage_bytes);
                    } else {
                        stream.write_waiting = true;
                        writes_await_room_ = true;
                    }
                    queued_operation = operation_id;
                } catch (const std::bad_alloc&) {
                    status = Status::diagnostic(
                        StatusCode::ResourceExhausted,
                        "stream write queue allocation failed");
                }
            }
        }
    }
    if (!status.ok()) {
        invoke_noexcept(completion, std::move(status), 0U);
        return;
    }
    const std::weak_ptr<SessionEngine> weak = weak_owner();
    Result<CancellationRegistration> registration(
        Status::diagnostic(StatusCode::Internal));
    try {
        registration = cancellation.register_callback(
            [weak, stream_id, operation_id = *queued_operation]() noexcept {
                if (auto engine = weak.lock()) {
                    engine->impl_->cancel_pending_write(
                        stream_id, operation_id,
                        Status::diagnostic(StatusCode::Cancelled,
                                           "stream write was cancelled"));
                }
            });
    } catch (const std::bad_alloc&) {
        cancel_pending_write(stream_id, *queued_operation,
                             Status::diagnostic(StatusCode::ResourceExhausted));
        return;
    } catch (...) {
        cancel_pending_write(stream_id, *queued_operation,
                             Status::diagnostic(StatusCode::Internal));
        return;
    }
    if (!registration.ok()) {
        cancel_pending_write(stream_id, *queued_operation,
                             copy_failure(registration.status()));
        return;
    }
    CancellationRegistration installed =
        std::move(registration).take_value();
    {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto it = streams_.find(stream_id.value());
        if (it != streams_.end()) {
            const auto pending = std::find_if(
                it->second->pending_writes.begin(),
                it->second->pending_writes.end(),
                [operation_id = *queued_operation](const PendingWrite& write) {
                    return write.operation_id == operation_id;
                });
            if (pending != it->second->pending_writes.end()) {
                pending->cancellation = std::move(installed);
            }
        }
    }
    drain_pending_writes();
}

bool SessionEngine::Impl::write_fits_locked(
    std::size_t storage_bytes) const noexcept {
    const std::size_t retained = queued_wire_bytes_ + pending_write_bytes_;
    const std::size_t limit = application_queue_limit();
    return retained <= limit && write_charge(storage_bytes) <= limit - retained;
}

// The first eligible stream above `after`, else the first one overall. The
// stream limit bounds this allocation-free scan.
template <typename Predicate>
std::shared_ptr<SessionEngine::Impl::StreamStateData>
SessionEngine::Impl::next_stream_locked(std::uint32_t after,
                                        Predicate eligible) const noexcept {
    std::shared_ptr<StreamStateData> next;
    std::shared_ptr<StreamStateData> wrapped;
    for (const auto& [id, candidate] : streams_) {
        if (candidate->closed || !eligible(*candidate)) continue;
        if (id > after && (!next || id < next->id.value())) next = candidate;
        if (!wrapped || id < wrapped->id.value()) wrapped = candidate;
    }
    return next ? next : wrapped;
}

void SessionEngine::Impl::admit_waiting_writes_locked() noexcept {
    if (!writes_await_room_) return;
    for (;;) {
        const auto stream = next_stream_locked(
            last_admitted_stream_id_, [](const StreamStateData& candidate) {
                return candidate.write_waiting;
            });
        if (!stream) {
            writes_await_room_ = false;
            return;
        }
        const std::size_t storage_bytes =
            stream->pending_writes.back().payload.retained_capacity();
        // A smaller write behind this one must not overtake it for ever.
        if (!write_fits_locked(storage_bytes)) return;
        last_admitted_stream_id_ = stream->id.value();
        stream->write_waiting = false;
        stream->outbound_queued_bytes += storage_bytes;
        pending_write_bytes_ += write_charge(storage_bytes);
    }
}

void SessionEngine::Impl::drain_pending_writes() noexcept {
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (pending_writes_draining_) return;
        pending_writes_draining_ = true;
    }
    struct DrainGuard final {
        Impl& owner;
        ~DrainGuard() noexcept { owner.notify_if_teardown_complete(); }
    } drain{*this};
    for (;;) {
        std::optional<PendingWrite> pending;
        std::shared_ptr<StreamStateData> stream;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            admit_waiting_writes_locked();
            // A pending rotation holds publication only once records have
            // started waiting for the new epoch.
            if (!terminal_locked() &&
                (!outbound_rekey_pending_ || deferred_records_.empty())) {
                // Skip a stream waiting on its own reader, never one waiting
                // only on shared credit: otherwise small records can starve
                // it.
                stream = next_stream_locked(
                    last_scheduled_stream_id_,
                    [](const StreamStateData& candidate) {
                        const auto& writes = candidate.pending_writes;
                        const std::size_t admitted =
                            writes.size() - (candidate.write_waiting ? 1U : 0U);
                        return admitted != 0U &&
                               writes.front().payload.size() <=
                                   candidate.outbound_credit;
                    });
            }
            if (!stream) {
                pending_writes_draining_ = false;
                return;
            }
            const std::size_t size = stream->pending_writes.front().payload.size();
            if (size > outbound_connection_credit_) {
                pending_writes_draining_ = false;
                return;
            }
            const std::size_t storage_bytes =
                stream->pending_writes.front().payload.retained_capacity();
            last_scheduled_stream_id_ = stream->id.value();
            pending.emplace(std::move(stream->pending_writes.front()));
            stream->pending_writes.pop_front();
            stream->outbound_queued_bytes -= storage_bytes;
            pending_write_bytes_ -= write_charge(storage_bytes);
            queued_wire_bytes_ += protected_record_overhead() + size;
            stream->outbound_credit -= size;
            outbound_connection_credit_ -= size;
            ++stream->outbound_publications;
        }
        const StreamId stream_id = stream->id;
        const std::size_t size = pending->payload.size();
        const ytp1::RecordType type = stream->kind == ServiceKind::ByteStream
            ? ytp1::RecordType::Data
            : ytp1::RecordType::Packet;
        std::shared_ptr<StreamResponder::WriteCompletion> completion_holder;
        Status status;
        bool publication_started = false;
        bool publication_threw = false;
        // Released before any completion below can write again.
        try {
            RecordReservation reserved{*this,
                                       protected_record_overhead() + size};
            completion_holder =
                std::make_shared<StreamResponder::WriteCompletion>(
                    std::move(pending->completion));
            // Creating the type-erased callback may allocate even though its
            // capture is only a shared_ptr. Until enqueue begins, failure is
            // local to this write and its credit can be restored safely.
            Carrier::SendCompletion submitted =
                [completion_holder](Status send_status,
                                    std::size_t transferred) noexcept {
                    auto completion = std::exchange(*completion_holder, {});
                    invoke_noexcept(completion, std::move(send_status),
                                    transferred);
                };
            publication_started = true;
            status = enqueue_record(
                type, stream_id, pending->payload.bytes(), true, false, size,
                std::move(submitted), false, nullptr,
                {ControlKind::None, StreamId::control(), 0U, false}, &reserved);
        } catch (const std::bad_alloc&) {
            status = Status::diagnostic(StatusCode::ResourceExhausted);
            publication_threw = publication_started;
        } catch (...) {
            status = Status::diagnostic(StatusCode::Internal);
            publication_threw = publication_started;
        }
        {
            std::lock_guard<std::mutex> lock(mutex_);
            --stream->outbound_publications;
            if (!status.ok()) {
                stream->outbound_credit += size;
                outbound_connection_credit_ += size;
            }
        }
        pending->cancellation.unregister();
        if (publication_threw) {
            // enqueue may already have consumed a one-use record token. Mark
            // the session terminal before a failed completion can re-enter it.
            fail(copy_failure(status));
        }
        if (!status.ok()) {
            auto completion = completion_holder
                                  ? std::exchange(*completion_holder, {})
                                  : std::move(pending->completion);
            invoke_noexcept(completion, copy_failure(status), 0U);
        }
        const Status shutdown = finish_stream_shutdown_if_ready(stream_id);
        if (!shutdown.ok() && shutdown.code() != StatusCode::Closed) {
            fail(copy_failure(shutdown));
        }
    }
}

Status SessionEngine::Impl::stream_shutdown(StreamId stream_id) noexcept {
    {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto it = streams_.find(stream_id.value());
        if (it == streams_.end() || it->second->closed) {
            return Status::diagnostic(StatusCode::Closed, "stream is closed");
        }
        if (it->second->local_write_shutdown_requested) {
            return Status::success();
        }
        it->second->local_write_shutdown_requested = true;
    }
    return finish_stream_shutdown_if_ready(stream_id);
}

void SessionEngine::Impl::stream_close(
    StreamId stream_id,
    Status reason) noexcept {
    try {
        const auto status = abort_stream(stream_id, StreamCloseCode::Aborted,
                                          std::move(reason));
        if (!status.ok()) fail(copy_failure(status));
    } catch (const std::bad_alloc&) {
        fail(Status::diagnostic(StatusCode::ResourceExhausted));
    } catch (...) {
        fail(Status::diagnostic(StatusCode::Internal));
    }
}

Status SessionEngine::Impl::finish_stream_shutdown_if_ready(
    StreamId stream_id) noexcept try {
    {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto it = streams_.find(stream_id.value());
        if (it == streams_.end() || it->second->closed) {
            return Status::diagnostic(StatusCode::Closed, "stream is closed");
        }
        if (it->second->opening ||
            !it->second->local_write_shutdown_requested ||
            it->second->local_write_closed ||
            !it->second->pending_writes.empty() ||
            it->second->outbound_publications != 0U) {
            return Status::success();
        }
        // Publication on the carrier is ordered after every DATA/PACKET record
        // already accepted for this stream. Mark the side closed before the
        // unlocked enqueue so concurrent writers cannot pass the FIN.
        it->second->local_write_closed = true;
        it->second->fin_owed = true;
        stream_controls_owed_ = true;
    }

    Status status = drain_owed_controls();
    if (!status.ok()) {
        remove_stream(stream_id, copy_failure(status));
        return status;
    }

    bool fully_closed = false;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto it = streams_.find(stream_id.value());
        if (it != streams_.end() && !it->second->closed) {
            fully_closed = it->second->peer_write_closed &&
                           it->second->inbound.empty();
        }
    }
    if (fully_closed) {
        remove_stream(stream_id, Status::diagnostic(StatusCode::Closed,
                                                    "stream is fully closed"));
        return settle_handshake(stream_id);
    }
    return Status::success();
} catch (const std::bad_alloc&) {
    fail(Status::diagnostic(StatusCode::ResourceExhausted));
    return Status::diagnostic(StatusCode::ResourceExhausted);
} catch (...) {
    fail(Status::diagnostic(StatusCode::Internal));
    return Status::diagnostic(StatusCode::Internal);
}

void SessionEngine::Impl::return_receive_credit(StreamId stream_id,
                                                std::size_t bytes) noexcept
    try {
    if (bytes == 0U || bytes > ytp1::kMaxCreditIncrement) {
        fail(Status::diagnostic(StatusCode::Internal,
                                "application returned invalid receive credit"));
        return;
    }
    bool valid = false;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (terminal_locked()) return;
        // The peer's credit, credit on its way to the peer, and the bytes
        // this side holds or has consumed without returning never exceed the
        // window. Each term is at most 2^30, so the sum cannot overflow.
        const auto can_return = [bytes](const ReceiveWindow& window,
                                        std::uint64_t inbound) noexcept {
            const std::uint64_t outside =
                inbound + window.granting + window.owed + window.unreturned;
            return outside <= window.size && bytes <= window.size - outside;
        };
        auto& connection = connection_window_;
        valid = can_return(connection, inbound_connection_credit_);
        const auto it = streams_.find(stream_id.value());
        const bool stream_is_live = it != streams_.end() && !it->second->closed;
        if (valid && stream_is_live) {
            valid = can_return(it->second->receive_window,
                               it->second->inbound_credit);
        }
        if (valid) {
            if (stream_is_live) {
                auto& stream = *it->second;
                stream.receive_window.unreturned += bytes;
                collect_stream_credit_locked(stream);
            }
            connection.unreturned += bytes;
            const bool due = connection.unreturned >=
                             return_threshold(connection.size, 0U,
                                              limits_.max_connection_credit);
            const auto growth =
                due && grant_slot_free(connection)
                    ? grow_window_locked(connection,
                                         limits_.max_connection_credit,
                                         std::chrono::steady_clock::now())
                    : 0U;
            take_connection_credit_locked(due, growth);
        }
    }
    if (!valid) {
        fail(protocol_failure("receive-credit accounting overflowed"));
        return;
    }
    const Status status = drain_owed_controls();
    if (!status.ok()) fail(copy_failure(status));
} catch (const std::bad_alloc&) {
    fail(Status::diagnostic(StatusCode::ResourceExhausted));
} catch (...) {
    fail(Status::diagnostic(StatusCode::Internal));
}

void SessionEngine::Impl::take_connection_credit_locked(
    bool due, std::uint64_t growth) noexcept {
    // A stalled stream can hold more than half the connection window. Once
    // the peer has less than one frame left, waiting for the usual batch can
    // strand consumed credit forever. Check on both receive and release:
    // the last arriving record may belong to the unread stream, after every
    // useful record has already been consumed. Only consumed bytes return;
    // application-held leases and the receive-window bound stay intact.
    // While every grant slot is queued, returns coalesce into the next grant.
    auto& connection = connection_window_;
    connection.owed += growth;
    if (!grant_slot_free(connection) ||
        (!due && growth == 0U &&
         inbound_connection_credit_ >= limits_.max_frame_payload)) {
        return;
    }
    connection.owed += std::exchange(connection.unreturned, 0U);
}

std::uint64_t SessionEngine::Impl::return_threshold(
    std::uint64_t window, std::uint64_t packet,
    std::uint64_t maximum) const noexcept {
    // Credit normally goes back once half a window is consumed, as Chromium
    // and nghttp2 return it. With no application-held bytes, a peer blocked
    // below one frame has consumed more than the window less one frame.
    // Shared connection credit also has the blocked-peer return above.
    // Consumed credit below the threshold stays parked here, so a window
    // that can no longer grow returns more often when configured to: a
    // sender it holds back then moves more than half of it per round trip.
    const std::uint64_t updates =
        window >= maximum ? limits_.credit_returns_per_window : 2U;
    // A packet channel's peer can spend only the whole packets that fit, and
    // keeps the rest of the window unused. Half of the usable part is what
    // two returns per window need: half of the whole window can exceed it by
    // less than a packet, and a peer that then waits for the second return
    // moves only about half a window per round trip.
    if (packet != 0U && packet <= window) {
        window -= window % packet;
    }
    const std::uint64_t frame = limits_.max_frame_payload;
    if (window <= frame) {
        return 1U;
    }
    return std::min(window / updates, window - frame);
}

void SessionEngine::Impl::note_packet_locked(StreamStateData& stream,
                                             std::size_t bytes) noexcept {
    if (stream.kind == ServiceKind::PacketChannel) {
        stream.largest_packet =
            std::max<std::uint64_t>(stream.largest_packet, bytes);
    }
}

std::uint64_t SessionEngine::Impl::grow_window_locked(
    ReceiveWindow& window, std::uint64_t maximum,
    std::chrono::steady_clock::time_point now) const noexcept {
    // Two returns less than two round trips apart mean the application
    // drained half a window faster than credit can travel, so the window,
    // not the application or the path, held the peer back. Chromium doubles
    // its receive window on the same signal. Windows never shrink, and a peer
    // cannot grow one without this side's application consuming what it sent.
    const auto previous = std::exchange(window.last_return, now);
    if (!previous.has_value() || !round_trip_.has_value() ||
        window.size >= maximum || now - *previous >= 2 * *round_trip_) {
        return 0U;
    }
    const std::uint64_t grown = std::min(window.size * 2U, maximum);
    const std::uint64_t growth = grown - window.size;
    window.size = grown;
    return growth;
}

void SessionEngine::Impl::sample_round_trip_locked(
    std::chrono::steady_clock::time_point sent,
    std::chrono::steady_clock::time_point now) noexcept {
    // A sample includes the peer's processing and any queue ahead of its
    // answer, so it never undercounts. The smallest recent one is kept.
    const auto sample = now - sent;
    if (!round_trip_.has_value() || sample <= *round_trip_ ||
        now >= round_trip_expiry_) {
        round_trip_ = sample;
        round_trip_expiry_ = now + kRoundTripWindow;
    }
}

void SessionEngine::Impl::remove_stream(StreamId stream_id,
                                         Status reason) noexcept {
    std::shared_ptr<StreamStateData> stream;
    StreamResponder::ReadCompletion read;
    OpenCompletion open;
    CancellationRegistration registration;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto it = streams_.find(stream_id.value());
        if (it == streams_.end() || it->second->closed) return;
        stream = it->second;
        stream->closed = true;
        stream->receive_window.owed = 0U;
        stream->receive_window.unreturned = 0U;
        if (stream->responder &&
            (reason.code() != StatusCode::Closed ||
             !stream->local_write_closed || !stream->peer_write_closed)) {
            stream->responder->mark_terminated();
        }
        if (stream->opening) {
            stream->opening = false;
            --pending_opens_;
        }
        open = std::exchange(stream->open_completion, nullptr);
        registration = std::move(stream->open_cancellation);
        if (stream->pending_read) {
            read = std::move(stream->pending_read->completion);
            stream->pending_read.reset();
        }
        const std::size_t admitted_writes =
            stream->pending_writes.size() - (stream->write_waiting ? 1U : 0U);
        pending_write_bytes_ -= stream->outbound_queued_bytes +
                                admitted_writes * protected_record_overhead();
        stream->outbound_queued_bytes = 0U;
        stream->write_waiting = false;
        inbound_queued_bytes_ -= stream->inbound_queued_bytes;
        stream->inbound_queued_bytes = 0U;
    }
    registration.unregister();
    invoke_noexcept(open,
        Result<std::shared_ptr<StreamResponder>>(copy_failure(reason)));
    invoke_noexcept(read, Result<ReceivedRecord>(copy_failure(reason)));
    // The bounded closing entry stays until the ordered peer barrier arrives.
    // Drain all application ownership without constructing replacement queues.
    for (;;) {
        std::optional<PendingWrite> write;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (stream->pending_writes.empty()) break;
            write.emplace(std::move(stream->pending_writes.front()));
            stream->pending_writes.pop_front();
        }
        invoke_noexcept(write->completion, copy_failure(reason), 0U);
    }
    for (;;) {
        std::optional<ReceivedRecord> record;
        {
            std::lock_guard<std::mutex> lock(mutex_);
                if (stream->inbound.empty()) break;
            record.emplace(std::move(stream->inbound.front()));
            stream->inbound.pop_front();
        }
    }
    drain_pending_writes();
}

void SessionEngine::Impl::cancel_pending_read(
    StreamId stream_id,
    std::uint64_t operation_id,
    Status reason) noexcept {
    StreamResponder::ReadCompletion completion;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto it = streams_.find(stream_id.value());
        if (it == streams_.end() ||
            !it->second->pending_read.has_value() ||
            it->second->pending_read->operation_id != operation_id) {
            return;
        }
        completion = std::move(it->second->pending_read->completion);
        it->second->pending_read.reset();
    }
    auto result = Result<ReceivedRecord>(std::move(reason));
    invoke_noexcept(completion, std::move(result));
}

void SessionEngine::Impl::cancel_pending_write(
    StreamId stream_id,
    std::uint64_t operation_id,
    Status reason) noexcept {
    StreamResponder::WriteCompletion completion;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto stream_it = streams_.find(stream_id.value());
        if (stream_it == streams_.end()) {
            return;
        }
        auto& pending = stream_it->second->pending_writes;
        const auto write_it = std::find_if(
            pending.begin(), pending.end(),
            [operation_id](const PendingWrite& write) {
                return write.operation_id == operation_id;
            });
        if (write_it == pending.end()) {
            return;
        }
        const std::size_t storage_bytes = write_it->payload.retained_capacity();
        const bool waiting = stream_it->second->write_waiting &&
                             std::next(write_it) == pending.end();
        completion = std::move(write_it->completion);
        pending.erase(write_it);
        // remove_stream releases a closed stream's queued bytes at once and
        // then completes its writes one at a time, so a write cancelled in
        // between, even from another write's completion, is no longer charged.
        if (waiting) {
            stream_it->second->write_waiting = false;
        } else if (!stream_it->second->closed) {
            stream_it->second->outbound_queued_bytes -= storage_bytes;
            pending_write_bytes_ -= write_charge(storage_bytes);
        }
    }
    invoke_noexcept(completion, std::move(reason), 0U);
    const Status shutdown = finish_stream_shutdown_if_ready(stream_id);
    if (!shutdown.ok() && shutdown.code() != StatusCode::Closed) {
        fail(copy_failure(shutdown));
    }
    drain_pending_writes();
}

Status SessionEngine::Impl::initiate_rekey() {
    std::uint32_t next_epoch = 0U;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (state_ != SessionState::Active) {
            return Status(StatusCode::FailedPrecondition,
                          "session is not active");
        }
        if (outbound_rekey_pending_) {
            return Status(StatusCode::AlreadyExists,
                          "outbound rekey is already pending");
        }
        if (rekey_work_ >= limits_.max_concurrent_rekeys ||
            outbound_epoch_ == std::numeric_limits<std::uint32_t>::max()) {
            return Status(StatusCode::ResourceExhausted,
                          "directional rekey capacity is exhausted");
        }
        next_epoch = outbound_epoch_ + 1U;
        outbound_rekey_pending_ = true;
        outbound_rekey_expired_ = false;
        outbound_rekey_started_ = std::chrono::steady_clock::now();
        outbound_rekey_deadline_ =
            outbound_rekey_started_ + limits_.rekey_ack_timeout;
        outbound_rekey_epoch_ = next_epoch;
        ++rekey_work_;
#if YUME_ENABLE_DEV_DIAGNOSTICS
        bench_probe::count(probe_rotation_reason_);
        probe_rotation_reason_ = bench_probe::Count::RotationAged;
        bench_probe::amount(bench_probe::Amount::EpochBytesAtStart,
                            outbound_epoch_bytes_);
        probe_rotation_started_.set();
#endif
    }

    Result<Buffer> initiation(Status::diagnostic(StatusCode::Internal));
    try {
        std::lock_guard<std::mutex> security_lock(security_mutex_);
        [[maybe_unused]] const bench_probe::ScopedDuration probe(
            bench_probe::Duration::ProviderBeginRekey);
        initiation = security_->begin_outbound_rekey(next_epoch);
    } catch (const std::bad_alloc&) {
        initiation = Result<Buffer>(Status(
            StatusCode::ResourceExhausted,
            "security provider allocation failed during rekey"));
    } catch (...) {
        initiation = Result<Buffer>(Status(
            StatusCode::Internal,
            "security provider threw while beginning rekey"));
    }
    if (!initiation.ok() || initiation.value().empty() ||
        initiation.value().size() > ytp1::kRekeyInitMessageBytes ||
        initiation.value().size() > limits_.max_rekey_payload ||
        initiation.value().size() > limits_.max_frame_payload -
                                      kRekeyEpochBytes) {
        const Status failure = initiation.ok()
            ? Status(StatusCode::ProviderMismatch,
                     "security provider returned an invalid rekey initiation")
            : initiation.status();
        fail(failure);
        return failure;
    }
    auto payload = Buffer::allocate(
        kRekeyEpochBytes + initiation.value().size(),
        kRekeyEpochBytes + initiation.value().size());
    if (!payload.ok()) {
        const Status failure = payload.status();
        fail(failure);
        return failure;
    }
    Buffer bytes = std::move(payload).take_value();
    write_u32(bytes.mutable_bytes(), 0U, next_epoch);
    std::memcpy(bytes.mutable_bytes().data() + kRekeyEpochBytes,
                initiation.value().bytes().data(),
                initiation.value().size());
    if (expire_rekey(std::chrono::steady_clock::now())) {
        return Status::diagnostic(StatusCode::FailedPrecondition,
                                  "rekey acknowledgement deadline expired");
    }
    const Status sent = enqueue_record(
        ytp1::RecordType::RekeyInit, StreamId::control(), bytes.bytes(),
        true, true, 0U, {}, true);
    if (!sent.ok()) {
        fail(sent);
    }
    return sent;
}

std::optional<std::chrono::steady_clock::time_point>
SessionEngine::Impl::rekey_deadline() const noexcept {
    std::lock_guard<std::mutex> lock(mutex_);
    if (terminal_locked() || !outbound_rekey_pending_) return std::nullopt;
    return outbound_rekey_deadline_;
}

std::optional<std::chrono::steady_clock::time_point>
SessionEngine::Impl::rotation_deadline() const noexcept {
    std::lock_guard<std::mutex> lock(mutex_);
    if (state_ != SessionState::Active || outbound_rekey_pending_ ||
        outbound_epoch_records_ == 0U) {
        return std::nullopt;
    }
    return outbound_epoch_first_send_ + kRotationStartAge;
}

Status SessionEngine::Impl::rotate_aged_epoch(
    std::chrono::steady_clock::time_point now) noexcept try {
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (state_ != SessionState::Active || outbound_rekey_pending_ ||
            outbound_epoch_records_ == 0U ||
            now - outbound_epoch_first_send_ < kRotationStartAge) {
            return Status::success();
        }
    }
    // A send may start the same rotation first. Any other refusal fails the
    // session, as the send path's rotation does.
    const Status started = initiate_rekey();
    if (started.ok() || started.code() == StatusCode::AlreadyExists) {
        return Status::success();
    }
    fail(copy_failure(started));
    return copy_failure(started);
} catch (const std::bad_alloc&) {
    fail(Status::diagnostic(StatusCode::ResourceExhausted));
    return Status::diagnostic(StatusCode::ResourceExhausted);
} catch (...) {
    fail(Status::diagnostic(StatusCode::Internal));
    return Status::diagnostic(StatusCode::Internal);
}

Status SessionEngine::Impl::notify_on_epoch_start(
    std::function<void()> observer) {
    if (!observer) return Status(StatusCode::InvalidArgument);
    std::shared_ptr<const std::function<void()>> shared;
    try {
        shared =
            std::make_shared<const std::function<void()>>(std::move(observer));
    } catch (const std::bad_alloc&) {
        return Status::diagnostic(StatusCode::ResourceExhausted);
    }
    std::lock_guard<std::mutex> lock(mutex_);
    if (epoch_observer_registered_) return Status(StatusCode::AlreadyExists);
    if (terminal_locked()) return Status(StatusCode::Closed);
    epoch_observer_registered_ = true;
    epoch_observer_ = std::move(shared);
    return Status::success();
}

bool SessionEngine::Impl::expire_rekey(
    std::chrono::steady_clock::time_point now) noexcept {
    {
        // Inbound traffic normally needs no outbound publication lock. Only
        // expiration competes with an ACK committing its candidate root.
        std::lock_guard<std::mutex> lock(mutex_);
        if (terminal_locked() || !outbound_rekey_pending_ ||
            now < outbound_rekey_deadline_) return false;
    }
    {
        std::lock_guard<std::mutex> ordering_lock(outbound_record_mutex_);
        std::lock_guard<std::mutex> lock(mutex_);
        if (terminal_locked() || !outbound_rekey_pending_ ||
            now < outbound_rekey_deadline_) return false;
        outbound_rekey_expired_ = true;
    }
    fail(Status::diagnostic(StatusCode::FailedPrecondition,
                            "rekey acknowledgement deadline expired"));
    return true;
}

Status SessionEngine::Impl::process_rekey_init(
    std::span<const std::byte> payload) {
    if (payload.size() <= kRekeyEpochBytes ||
        payload.size() > ytp1::kRekeyInitMessageBytes + kRekeyEpochBytes ||
        payload.size() > limits_.max_rekey_payload + kRekeyEpochBytes) {
        return protocol_failure("REKEY_INIT payload has an invalid size");
    }
    const std::uint32_t next_epoch = read_u32(payload, 0U);
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (inbound_epoch_ == std::numeric_limits<std::uint32_t>::max() ||
            next_epoch != inbound_epoch_ + 1U ||
            rekey_work_ >= limits_.max_concurrent_rekeys) {
            return protocol_failure("inbound rekey epoch or capacity is invalid");
        }
        ++rekey_work_;
    }
    Result<Buffer> acknowledgement(Status::diagnostic(StatusCode::Internal));
    try {
        std::lock_guard<std::mutex> security_lock(security_mutex_);
        [[maybe_unused]] const bench_probe::ScopedDuration probe(
            bench_probe::Duration::ProviderAcceptRekey);
        acknowledgement = security_->accept_inbound_rekey(
            next_epoch, payload.subspan(kRekeyEpochBytes));
    } catch (const std::bad_alloc&) {
        acknowledgement = Result<Buffer>(Status(
            StatusCode::ResourceExhausted,
            "security provider allocation failed while accepting rekey"));
    } catch (...) {
        acknowledgement = Result<Buffer>(Status(
            StatusCode::Internal,
            "security provider threw while accepting rekey"));
    }
    if (!acknowledgement.ok() || acknowledgement.value().empty() ||
        acknowledgement.value().size() > ytp1::kRekeyAckMessageBytes ||
        acknowledgement.value().size() > limits_.max_rekey_payload ||
        acknowledgement.value().size() > limits_.max_frame_payload -
                                           kRekeyEpochBytes) {
        std::lock_guard<std::mutex> lock(mutex_);
        --rekey_work_;
        return acknowledgement.ok()
            ? Status(StatusCode::ProviderMismatch,
                     "security provider returned an invalid rekey acknowledgement")
            : acknowledgement.status();
    }

    auto encoded = Buffer::allocate(
        kRekeyEpochBytes + acknowledgement.value().size(),
        kRekeyEpochBytes + acknowledgement.value().size());
    if (!encoded.ok()) {
        std::lock_guard<std::mutex> lock(mutex_);
        --rekey_work_;
        return encoded.status();
    }
    Buffer bytes = std::move(encoded).take_value();
    write_u32(bytes.mutable_bytes(), 0U, next_epoch);
    std::memcpy(bytes.mutable_bytes().data() + kRekeyEpochBytes,
                acknowledgement.value().bytes().data(),
                acknowledgement.value().size());

    // Provider acceptance authenticates INIT under the old inbound root and
    // commits the candidate new inbound root, keeping the old one until the
    // peer's first record of the new epoch. Mirror that transition here: the
    // old epoch stays open, with its own counts toward its limits, for the
    // records the peer sends before it switches. ACK itself travels in the
    // explicitly authenticated raw form described in process_received() and
    // consumes no directional record key.
    {
        std::lock_guard<std::mutex> lock(mutex_);
        inbound_previous_open_ = true;
        inbound_previous_bytes_ = inbound_epoch_bytes_;
        inbound_previous_records_ = inbound_epoch_records_;
        inbound_epoch_ = next_epoch;
        inbound_epoch_bytes_ = 0U;
        inbound_epoch_records_ = 0U;
        --rekey_work_;
    }
    Status acknowledged =
        enqueue_record(ytp1::RecordType::RekeyAck, StreamId::control(),
                       bytes.bytes(), false, true);
    if (!acknowledged.ok()) return acknowledged;
    // A peer that rotates after a quiet spell is about to send, and the
    // answer usually follows. When this direction's epoch is old enough that
    // the answer's send would start a rotation anyway, it starts here, beside
    // the ACK, so the answer does not wait a round trip for its own
    // REKEY_ACK. Nothing is sent that the answer would not send, and nothing
    // is sent in silence.
    return rotate_aged_epoch(std::chrono::steady_clock::now());
}

Status SessionEngine::Impl::process_rekey_ack(
    std::span<const std::byte> payload) {
    if (payload.size() <= kRekeyEpochBytes ||
        payload.size() > ytp1::kRekeyAckMessageBytes + kRekeyEpochBytes ||
        payload.size() > limits_.max_rekey_payload + kRekeyEpochBytes) {
        return protocol_failure("REKEY_ACK payload has an invalid size");
    }
    std::unique_lock<std::mutex> ordering_lock(outbound_record_mutex_);
    const std::uint32_t next_epoch = read_u32(payload, 0U);
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!outbound_rekey_pending_ ||
            next_epoch != outbound_rekey_epoch_) {
            return protocol_failure("REKEY_ACK epoch is unexpected");
        }
        if (outbound_rekey_expired_ ||
            std::chrono::steady_clock::now() >= outbound_rekey_deadline_) {
            return protocol_failure("rekey acknowledgement deadline expired");
        }
    }
    Status finished(StatusCode::Internal,
                    "security provider did not finish rekey");
    try {
        std::lock_guard<std::mutex> security_lock(security_mutex_);
        [[maybe_unused]] const bench_probe::ScopedDuration probe(
            bench_probe::Duration::ProviderFinishRekey);
        finished = security_->finish_outbound_rekey(
            next_epoch, payload.subspan(kRekeyEpochBytes));
    } catch (const std::bad_alloc&) {
        finished = Status(StatusCode::ResourceExhausted,
                          "security provider allocation failed while finishing rekey");
    } catch (...) {
        finished = Status(StatusCode::Internal,
                          "security provider threw while finishing rekey");
    }
    if (!finished.ok()) {
        return finished;
    }
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (outbound_rekey_expired_ ||
            std::chrono::steady_clock::now() >= outbound_rekey_deadline_) {
            return protocol_failure("rekey acknowledgement deadline expired");
        }
#if YUME_ENABLE_DEV_DIAGNOSTICS
        bench_probe::amount(bench_probe::Amount::EpochBytesAtSwitch,
                            outbound_epoch_bytes_);
        probe_rotation_started_.finish(
            bench_probe::Duration::RotationRoundTrip);
#endif
        outbound_epoch_ = next_epoch;
        outbound_epoch_bytes_ = 0U;
        outbound_epoch_records_ = 0U;
        outbound_rekey_pending_ = false;
        --rekey_work_;
        sample_round_trip_locked(outbound_rekey_started_,
                                 std::chrono::steady_clock::now());
    }
    ordering_lock.unlock();
    const Status flushed = flush_deferred_records();
    if (!flushed.ok()) {
        return flushed;
    }
    const Status controls = drain_owed_controls();
    if (!controls.ok()) return controls;
    drain_pending_writes();
    return Status::success();
}

void SessionEngine::Impl::fail(Status status) noexcept {
    if (status.ok()) {
        status = Status::diagnostic(StatusCode::Internal,
                                    "session failed without an error status");
    }
    stop(std::move(status), true);
}

void SessionEngine::Impl::stop(Status reason, bool failed) noexcept {
    if (reason.ok()) {
        reason = Status::diagnostic(StatusCode::Closed, "session closed");
    }
    StartCompletion start;
    std::unordered_map<std::uint32_t, std::shared_ptr<StreamStateData>>
        retired_streams;
    std::optional<ActiveSend> retired_active;
    std::shared_ptr<const std::function<void()>> retired_observer;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (terminal_locked()) {
            return;
        }
        state_ = SessionState::Closing;
        retired_observer = std::move(epoch_observer_);
        terminal_status_ = copy_failure(reason);
        start = std::exchange(start_completion_, nullptr);
        for (auto& [_, stream] : streams_) {
            stream->closed = true;
        }
        // Stream queues own RAII receive-credit leases whose destruction may
        // re-enter return_receive_credit(). Retire their owner without
        // allocating, and destroy it only after releasing the engine lock.
        retired_streams.swap(streams_);
        retired_active = std::move(active_send_);
        active_send_.reset();
        pending_opens_ = 0U;
        pending_write_bytes_ = 0U;
        inbound_queued_bytes_ = 0U;
        queued_wire_bytes_ = 0U;
        queued_control_messages_ = 0U;
        state_ = failed ? SessionState::Failed : SessionState::Closed;
    }

    cancellation_.cancel();
    try {
        std::lock_guard<std::mutex> security_lock(security_mutex_);
        security_->cancel();
    } catch (...) {
        // Provider cleanup is a noexcept boundary by contract.
    }
    carrier_->cancel();
    carrier_->close();
    invoke_noexcept(start, copy_failure(reason));
    for (auto& [_, stream] : retired_streams) {
        stream->open_cancellation.unregister();
        invoke_noexcept(stream->open_completion,
            Result<std::shared_ptr<StreamResponder>>(copy_failure(reason)));
        if (stream->pending_read.has_value()) {
            auto result = Result<ReceivedRecord>(copy_failure(reason));
            invoke_noexcept(stream->pending_read->completion,
                            std::move(result));
        }
        for (PendingWrite& write : stream->pending_writes) {
            invoke_noexcept(write.completion, copy_failure(reason), 0U);
        }
    }
    // A default-constructed deque may allocate. Once terminal, no producer or
    // pump can take these queues; extract one entry at a time without building
    // another deque, and invoke its callback outside the lock.
    for (;;) {
        std::optional<OutboundItem> item;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (outbound_queue_.empty()) break;
            item.emplace(std::move(outbound_queue_.front()));
            outbound_queue_.pop_front();
        }
        invoke_noexcept(item->completion, copy_failure(reason), 0U);
    }
    for (;;) {
        std::optional<DeferredRecord> item;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (deferred_records_.empty()) break;
            item.emplace(std::move(deferred_records_.front()));
            deferred_records_.pop_front();
        }
        invoke_noexcept(item->completion, copy_failure(reason), 0U);
    }
    if (retired_active.has_value()) {
        invoke_noexcept(retired_active->completion, copy_failure(reason), 0U);
    }
    retired_active.reset();
    retired_streams.clear();
    {
        std::lock_guard<std::mutex> lock(mutex_);
        teardown_drained_ = true;
        deferred_closed_status_ = std::move(reason);
    }
    notify_if_teardown_complete();
}

void SessionEngine::Impl::notify_if_teardown_complete() noexcept {
    ClosedCompletion closed;
    Status reason;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        // A publisher or send completion can call stop while holding a write
        // outside the queues stop owns. Let that owner settle its callback
        // before notifying closure. Move the diagnostic without allocating.
        if (!teardown_drained_ || pending_writes_draining_ ||
            controls_draining_ || send_completions_in_progress_ != 0U ||
            teardown_complete_)
            return;
        teardown_complete_ = true;
        closed = std::move(closed_completion_);
        reason = std::move(deferred_closed_status_);
    }
    invoke_noexcept(closed, std::move(reason));
}

}  // namespace yume::engine
