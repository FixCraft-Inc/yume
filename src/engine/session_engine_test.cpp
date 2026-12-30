/*
 * YUME - Yume Universal Multiprotocol Engine
 * Copyright (C) 2026  FixCraft Inc.
 * Licensed under the GNU Affero General Public License v3.0 or later.
 */

#include "test_support/allocation_failure.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <exception>
#include <functional>
#include <iostream>
#include <limits>
#include <memory>
#include <new>
#include <optional>
#include <semaphore>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

#include "engine/front_door.hpp"
#include "engine/secure_erase.hpp"
#include "engine/session_engine.hpp"
#include "ytp/protocol.hpp"
#include "ytp/security.hpp"

namespace test_allocation_failure {

constexpr std::size_t kDisabled =
    std::numeric_limits<std::size_t>::max();
std::atomic<std::size_t> failure_size{kDisabled};
std::atomic<std::size_t> countdown{kDisabled};
std::atomic<bool> sustained{false};
std::atomic<bool> fail_all{false};

class Scope final {
public:
    Scope(std::size_t nth, bool keep_failing = false) noexcept {
        countdown.store(nth, std::memory_order_relaxed);
        sustained.store(keep_failing, std::memory_order_relaxed);
    }
    ~Scope() {
        countdown.store(kDisabled, std::memory_order_relaxed);
        fail_all.store(false, std::memory_order_relaxed);
    }
    bool fired() const noexcept {
        return countdown.load(std::memory_order_relaxed) == 0U;
    }
};

void fail_once_for_size(std::size_t size) noexcept {
    failure_size.store(size, std::memory_order_release);
}

bool armed() noexcept {
    return failure_size.load(std::memory_order_acquire) != kDisabled;
}

// The size of the most recent allocation request, for string_allocation.
std::atomic<std::size_t> last_size{0U};

bool consume_if_matching(std::size_t size) noexcept {
    last_size.store(size, std::memory_order_relaxed);
    if (fail_all.load(std::memory_order_relaxed)) return true;
    const auto remaining = countdown.load(std::memory_order_relaxed);
    if (remaining != kDisabled && remaining != 0U &&
        countdown.fetch_sub(1U, std::memory_order_relaxed) == 1U) {
        fail_all.store(sustained.load(std::memory_order_relaxed),
                       std::memory_order_relaxed);
        return true;
    }
    std::size_t expected = size;
    return failure_size.compare_exchange_strong(
        expected, kDisabled, std::memory_order_acq_rel);
}

// What the standard library requests when an empty string is assigned
// length characters, as Status does with its message. libstdc++ asks for
// length + 1 bytes, while libc++ grows from its inline capacity and rounds
// up, so a test that fails that allocation asks the library itself.
std::size_t string_allocation(std::size_t length) {
    const std::string source(length, 'x');
    std::string probe;
    probe.assign(source.data(), source.size());
    return last_size.load(std::memory_order_relaxed);
}

}  // namespace test_allocation_failure

namespace {
void check_test_allocation(std::size_t size) {
    if (test_allocation_failure::consume_if_matching(size)) throw std::bad_alloc();
}
}


namespace yume::engine {
namespace {

class TestFailure final : public std::runtime_error {
public:
    explicit TestFailure(std::string message)
        : std::runtime_error(std::move(message)) {}
};

#define CHECK(expression)                                                     \
    do {                                                                      \
        if (!(expression)) {                                                  \
            throw TestFailure(std::string(__func__) + ": " + #expression);  \
        }                                                                     \
    } while (false)

template <typename T>
T require(Result<T> result) {
    if (!result.ok()) {
        throw TestFailure(std::string(result.status().message()));
    }
    return std::move(result).take_value();
}

ProviderDescriptor make_descriptor(std::string id, ProviderKind kind) {
    CapabilitySet capabilities = mandatory_capabilities(kind);
    if (kind == ProviderKind::SecureChannel) {
        capabilities = capabilities.with(Capability::Tls13);
    }
    return require(ProviderDescriptor::create(
        std::move(id), kind, 1U, capabilities));
}

ProviderRequirement requirement(std::string id, ProviderKind kind) {
    CapabilitySet capabilities = mandatory_capabilities(kind);
    if (kind == ProviderKind::SecureChannel) {
        capabilities = capabilities.with(Capability::Tls13);
    }
    return require(ProviderRequirement::create(
        kind, std::move(id), 1U, capabilities));
}

Buffer copy_bytes(std::span<const std::uint8_t> bytes,
                  std::size_t limit = 128U * 1024U) {
    return require(Buffer::copy_from(
        {reinterpret_cast<const std::byte*>(bytes.data()), bytes.size()},
        limit));
}

// A fake seal is the identity behind the requested zero headroom.
Buffer with_headroom(std::size_t headroom, std::span<const std::byte> bytes) {
    Buffer buffer =
        require(Buffer::allocate(headroom, headroom + bytes.size() + 1U));
    if (!buffer.append(bytes).ok())
        throw std::runtime_error("fake seal append failed");
    return buffer;
}

Buffer copy_bytes(std::span<const std::byte> bytes,
                  std::size_t limit = 128U * 1024U) {
    return require(Buffer::copy_from(bytes, limit));
}

std::vector<std::byte> capability_bytes(
    std::uint32_t max_epoch_bytes = ytp1::kMinEpochPayloadBytes,
    ytp1::ServiceKind echo_kind = ytp1::ServiceKind::ByteStream,
    std::uint32_t min_epoch_bytes = ytp1::kMinEpochPayloadBytes) {
    ytp1::CapabilityManifest manifest{{{"echo", echo_kind, 4U}},
                                      max_epoch_bytes, min_epoch_bytes};
    auto encoded = ytp1::EncodeCapabilityManifest(manifest);
    CHECK(encoded.ok());
    std::vector<std::byte> bytes(encoded.value->size());
    std::memcpy(bytes.data(), encoded.value->data(), encoded.value->size());
    return bytes;
}

Buffer auth_message(ytp1::AuthMessageType kind, ytp1::EndpointRole role) {
    ytp1::AuthRecord record;
    record.type = kind;
    record.sender_role = role;
    auto encoded = ytp1::EncodeAuthRecord(record);
    CHECK(encoded.ok());
    return copy_bytes(*encoded.value);
}

void test_scoped_byte_wipe() {
    std::array<std::byte, kSessionExporterBytes> normal{};
    normal.fill(std::byte{0xa5});
    {
        ScopedByteWipe wipe(normal);
    }
    CHECK(std::all_of(normal.begin(), normal.end(), [](std::byte value) {
        return value == std::byte{0};
    }));

    std::array<std::byte, kSessionExporterBytes> exceptional{};
    exceptional.fill(std::byte{0x5a});
    try {
        ScopedByteWipe wipe(exceptional);
        throw std::runtime_error("test exception");
    } catch (const std::runtime_error&) {
    }
    CHECK(std::all_of(
        exceptional.begin(), exceptional.end(), [](std::byte value) {
            return value == std::byte{0};
        }));
}

Buffer frame(ytp1::RecordType type,
             std::uint32_t stream_id,
             std::span<const std::byte> payload) {
    auto id = ytp1::StreamId::FromWire(stream_id);
    CHECK(id.ok());
    ytp1::FrameHeader header{type, 0U, *id.value,
                             static_cast<std::uint32_t>(payload.size())};
    std::array<std::uint8_t, ytp1::kFrameHeaderSize> encoded{};
    CHECK(ytp1::EncodeFrameHeader(header, encoded).ok());
    auto output = require(Buffer::allocate(encoded.size() + payload.size(),
                                           encoded.size() + payload.size()));
    std::memcpy(output.mutable_bytes().data(), encoded.data(), encoded.size());
    if (!payload.empty()) {
        std::memcpy(output.mutable_bytes().data() + encoded.size(),
                    payload.data(), payload.size());
    }
    return output;
}

Buffer credit_frame(ytp1::RecordType type,
                    std::uint32_t stream_id,
                    std::uint32_t increment) {
    auto encoded = ytp1::EncodeCreditUpdate(increment);
    CHECK(encoded.ok());
    return frame(
        type, stream_id,
        {reinterpret_cast<const std::byte*>(encoded.value->data()),
         encoded.value->size()});
}

Buffer protected_wire(std::uint32_t epoch,
                      std::uint64_t sequence,
                      Buffer plaintext) {
    auto output = require(Buffer::allocate(16U + plaintext.size(),
                                           16U + plaintext.size()));
    auto bytes = output.mutable_bytes();
    bytes[0] = std::byte{1};
    bytes[1] = bytes[2] = bytes[3] = std::byte{0};
    bytes[4] = static_cast<std::byte>(epoch >> 24U);
    bytes[5] = static_cast<std::byte>(epoch >> 16U);
    bytes[6] = static_cast<std::byte>(epoch >> 8U);
    bytes[7] = static_cast<std::byte>(epoch);
    for (std::size_t index = 0U; index < 8U; ++index) {
        bytes[8U + index] = static_cast<std::byte>(
            sequence >> ((7U - index) * 8U));
    }
    std::memcpy(bytes.data() + 16U, plaintext.bytes().data(),
                plaintext.size());
    return output;
}

ytp1::RecordView protected_record(const Buffer& wire) {
    CHECK(wire.size() > 16U);
    const auto plaintext = wire.bytes().subspan(16U);
    const auto decoded = ytp1::DecodeRecord(
        {reinterpret_cast<const std::uint8_t*>(plaintext.data()),
         plaintext.size()},
        ytp1::kDefaultMaxFramePayload);
    CHECK(decoded.ok());
    return *decoded.value;
}

ytp1::RecordType protected_record_type(const Buffer& wire) {
    return protected_record(wire).header.type;
}

ytp1::OpenRequest protected_open_request(const Buffer& wire) {
    CHECK(wire.size() > 16U);
    const auto plaintext = wire.bytes().subspan(16U);
    const auto decoded = ytp1::DecodeRecord(
        {reinterpret_cast<const std::uint8_t*>(plaintext.data()),
         plaintext.size()},
        ytp1::kDefaultMaxFramePayload);
    CHECK(decoded.ok());
    CHECK(decoded.value->header.type == ytp1::RecordType::Open);
    auto open = ytp1::DecodeOpen(decoded.value->payload);
    CHECK(open.ok());
    return *open.value;
}

ytp1::RecordView raw_record(const Buffer& wire) {
    const auto decoded = ytp1::DecodeRecord(
        {reinterpret_cast<const std::uint8_t*>(wire.bytes().data()),
         wire.size()},
        ytp1::kDefaultMaxFramePayload);
    CHECK(decoded.ok());
    return *decoded.value;
}

Buffer rekey_payload(std::uint32_t epoch, std::byte provider_marker,
                     std::size_t message_size = 1U) {
    std::vector<std::byte> payload{
        static_cast<std::byte>(epoch >> 24U),
        static_cast<std::byte>(epoch >> 16U),
        static_cast<std::byte>(epoch >> 8U),
        static_cast<std::byte>(epoch),
        provider_marker,
    };
    payload.resize(4U + message_size);
    return copy_bytes(payload);
}

class NullByteProvider final : public ByteChannelProvider {
public:
    NullByteProvider() : descriptor_(make_descriptor("test.bytes", ProviderKind::ByteChannel)) {}
    const ProviderDescriptor& descriptor() const noexcept override { return descriptor_; }
    void async_create(EndpointRole, CancellationToken, Completion completion) override {
        completion(Result<std::unique_ptr<ByteChannel>>(Status(StatusCode::FailedPrecondition, "unused")));
    }
private:
    ProviderDescriptor descriptor_;
};

class NullSecureProvider final : public SecureChannelProvider {
public:
    NullSecureProvider() : descriptor_(make_descriptor("test.tls", ProviderKind::SecureChannel)) {}
    const ProviderDescriptor& descriptor() const noexcept override { return descriptor_; }
    void async_wrap(std::unique_ptr<ByteChannel>, EndpointRole, CancellationToken,
                    Completion completion) override {
        completion(Result<std::unique_ptr<SecureChannel>>(Status(StatusCode::FailedPrecondition, "unused")));
    }
private:
    ProviderDescriptor descriptor_;
};

class NullFrontDoorProvider final : public FrontDoorProvider {
public:
    NullFrontDoorProvider() : descriptor_(make_descriptor("test.front", ProviderKind::FrontDoor)) {}
    const ProviderDescriptor& descriptor() const noexcept override { return descriptor_; }
    void async_create(EndpointRole, CancellationToken, Completion completion) override {
        completion(Result<std::unique_ptr<FrontDoor>>(Status(StatusCode::FailedPrecondition, "unused")));
    }
private:
    ProviderDescriptor descriptor_;
};

class NullCarrierProvider final : public CarrierProvider {
public:
    NullCarrierProvider() : descriptor_(make_descriptor("test.carrier", ProviderKind::Carrier)) {}
    const ProviderDescriptor& descriptor() const noexcept override { return descriptor_; }
    void async_create(std::unique_ptr<SecureChannel>, EndpointRole, CancellationToken,
                      Completion completion) override {
        completion(Result<std::unique_ptr<Carrier>>(Status(StatusCode::FailedPrecondition, "unused")));
    }
private:
    ProviderDescriptor descriptor_;
};

class NullRouteProvider final : public RouteProvider {
public:
    NullRouteProvider()
        : descriptor_(require(ProviderDescriptor::create(
              "test.route", ProviderKind::RouteProvider, 1U,
              mandatory_capabilities(ProviderKind::RouteProvider)
                  .with(Capability::DirectTcp)))) {}
    const ProviderDescriptor& descriptor() const noexcept override { return descriptor_; }
    void async_open(const AuthorizedRouteRequest&, CancellationToken,
                    Completion completion) override {
        completion(Result<RouteConnection>(Status(StatusCode::FailedPrecondition, "unused")));
    }
    void cancel() noexcept override {}
private:
    ProviderDescriptor descriptor_;
};

struct SecurityTrace final {
    EndpointRole local_role{EndpointRole::Server};
    // The echo service's kind in the peer's authenticated manifest.
    ytp1::ServiceKind echo_kind{ytp1::ServiceKind::ByteStream};
    std::vector<RecordKeyToken> sealed;
    std::vector<RecordKeyToken> opened;
    std::vector<std::uint32_t> rekey_begun;
    std::vector<std::uint32_t> rekey_accepted;
    std::vector<std::uint32_t> rekey_finished;
    // The epochs the fake peer advertises in its AUTH manifest.
    std::uint32_t peer_epoch_bytes{ytp1::kMinEpochPayloadBytes};
    std::uint32_t peer_min_epoch_bytes{ytp1::kMinEpochPayloadBytes};
    std::size_t init_message_size{1U};
    std::size_t ack_message_size{1U};
    std::chrono::milliseconds begin_rekey_delay{0};
    std::chrono::milliseconds finish_rekey_delay{0};
    int initialized{0};
    bool cancelled{false};
};

class FakeSecurity final : public SessionSecurityProvider {
public:
    explicit FakeSecurity(std::shared_ptr<SecurityTrace> trace)
        : trace_(std::move(trace)) {}
    std::string_view provider_id() const noexcept override { return "test.security"; }
    std::string_view suite_id() const noexcept override { return ytp1::kSuiteId; }
    std::span<const std::byte> security_parameters() const noexcept override {
        const auto required = ytp1::RequiredSecurityParameters();
        return {reinterpret_cast<const std::byte*>(required.data()), required.size()};
    }
    std::size_t max_sealed_overhead() const noexcept override { return 0U; }
    Status initialize(const SessionAuthenticationContext& context) override {
        CHECK(context.local_role == trace_->local_role);
        CHECK(context.channel_exporter.size() == kSessionExporterBytes);
        if (trace_->local_role == EndpointRole::Server) {
            CHECK(context.local_role == EndpointRole::Server);
            CHECK(context.secure_channel_peer.peer_role() ==
                  EndpointRole::Client);
            CHECK(!context.secure_channel_peer.authenticated());
            CHECK(context.secure_channel_peer.identity().empty());
        } else {
            CHECK(context.secure_channel_peer.peer_role() ==
                  EndpointRole::Server);
            CHECK(context.secure_channel_peer.authenticated());
            CHECK(context.secure_channel_peer.identity() == "server");
        }
        ++trace_->initialized;
        return Status::success();
    }
    Result<AuthenticationOutput> start_authentication() override {
        AuthenticationOutput output;
        if (trace_->local_role == EndpointRole::Client) {
            return Result<AuthenticationOutput>(std::move(output));
        }
        output.outbound_kind = AuthenticationMessageKind::Challenge;
        output.outbound_message = auth_message(ytp1::AuthMessageType::Challenge,
                                               ytp1::EndpointRole::Server);
        return Result<AuthenticationOutput>(std::move(output));
    }
    Result<AuthenticationOutput> process_authentication(
        AuthenticationMessageKind kind, std::span<const std::byte>) override {
        AuthenticationOutput output;
        if (trace_->local_role == EndpointRole::Client) {
            if (kind == AuthenticationMessageKind::Challenge) {
                output.outbound_kind = AuthenticationMessageKind::Response;
                output.outbound_message =
                    auth_message(ytp1::AuthMessageType::Response,
                                 ytp1::EndpointRole::Client);
                return Result<AuthenticationOutput>(std::move(output));
            }
            CHECK(kind == AuthenticationMessageKind::Accepted);
        } else {
            CHECK(kind == AuthenticationMessageKind::Response);
            output.outbound_kind = AuthenticationMessageKind::Accepted;
            output.outbound_message = auth_message(
                ytp1::AuthMessageType::Accepted, ytp1::EndpointRole::Server);
        }
        output.established = true;
        output.authenticated_peer = require(PeerEvidence::create(
            trace_->local_role == EndpointRole::Server ? EndpointRole::Client
                                                       : EndpointRole::Server,
            "device-1", "composite-ed25519-mldsa87",
            std::vector<std::byte>{std::byte{1}}));
        output.authenticated_peer_capability_manifest =
            capability_bytes(trace_->peer_epoch_bytes, trace_->echo_kind,
                             trace_->peer_min_epoch_bytes);
        return Result<AuthenticationOutput>(std::move(output));
    }
    Result<Buffer> seal_record(RecordKeyToken token,
                               std::span<const std::byte> plaintext,
                               std::size_t headroom) override {
        trace_->sealed.push_back(token);
        return Result<Buffer>(with_headroom(headroom, plaintext));
    }
    Result<Buffer> open_record(RecordKeyToken token,
                               std::span<const std::byte> ciphertext) override {
        trace_->opened.push_back(token);
        return Result<Buffer>(copy_bytes(ciphertext));
    }
    Result<Buffer> begin_outbound_rekey(std::uint32_t epoch) override {
        trace_->rekey_begun.push_back(epoch);
        std::this_thread::sleep_for(trace_->begin_rekey_delay);
        std::vector<std::byte> message(trace_->init_message_size);
        message.at(0) = std::byte{1};
        return Result<Buffer>(copy_bytes(message));
    }
    Result<Buffer> accept_inbound_rekey(
        std::uint32_t epoch,
        std::span<const std::byte> initiation) override {
        CHECK(initiation.size() == trace_->init_message_size);
        CHECK(initiation[0] == std::byte{1});
        trace_->rekey_accepted.push_back(epoch);
        std::vector<std::byte> message(trace_->ack_message_size);
        message.at(0) = std::byte{2};
        return Result<Buffer>(copy_bytes(message));
    }
    Status finish_outbound_rekey(
        std::uint32_t epoch,
        std::span<const std::byte> acknowledgement) override {
        CHECK(acknowledgement.size() == trace_->ack_message_size);
        CHECK(acknowledgement[0] == std::byte{2});
        std::this_thread::sleep_for(trace_->finish_rekey_delay);
        trace_->rekey_finished.push_back(epoch);
        return Status::success();
    }
    void cancel() noexcept override { trace_->cancelled = true; }
private:
    std::shared_ptr<SecurityTrace> trace_;
};

class FakeSecurityFactory final : public SessionSecurityProviderFactory {
public:
    explicit FakeSecurityFactory(std::shared_ptr<SecurityTrace> trace)
        : descriptor_(make_descriptor("test.security", ProviderKind::SessionSecurity)),
          trace_(std::move(trace)) {}
    const ProviderDescriptor& descriptor() const noexcept override { return descriptor_; }
    Result<std::unique_ptr<SessionSecurityProvider>> create(EndpointRole role) override {
        CHECK(role == trace_->local_role);
        if (trace_->local_role == EndpointRole::Server) {
            CHECK(role == EndpointRole::Server);
        }
        std::unique_ptr<SessionSecurityProvider> provider =
            std::make_unique<FakeSecurity>(trace_);
        return Result<std::unique_ptr<SessionSecurityProvider>>(std::move(provider));
    }
private:
    ProviderDescriptor descriptor_;
    std::shared_ptr<SecurityTrace> trace_;
};

// What the echo service of a kind requires of its handler.
CapabilitySet echo_capabilities(ServiceKind kind) {
    return kind == ServiceKind::PacketChannel
               ? CapabilitySet::of(
                     {Capability::NamedByteStreams, Capability::PacketChannels})
               : CapabilitySet::of({Capability::NamedByteStreams});
}

class EchoHandler final : public StreamHandler {
public:
    explicit EchoHandler(bool routes = false,
                         ServiceKind kind = ServiceKind::ByteStream)
        : descriptor_(require(ProviderDescriptor::create(
              "test.echo", ProviderKind::StreamHandler, 1U,
              routes ? CapabilitySet::of({Capability::NamedByteStreams,
                                          Capability::DirectTcp})
                     : echo_capabilities(kind)))),
          kind_(kind) {}
    const ProviderDescriptor& descriptor() const noexcept override { return descriptor_; }
    ServiceKind service_kind() const noexcept override { return kind_; }
    Status authorize(const StreamOpenContext& context) override {
        CHECK(context.peer_evidence().identity() == "device-1");
        if (context.destination_if()) {
            destination = *context.destination_if();
        } else {
            destination.reset();
        }
        ++authorized;
        return Status::success();
    }
    void on_open(StreamOpenContext,
                 std::shared_ptr<StreamResponder> stream) override {
        responder = std::move(stream);
        ++opened;
    }
    void async_open(StreamOpenContext context,
                    std::shared_ptr<StreamResponder> stream,
                    AcceptanceCompletion completion) override {
        on_open(std::move(context), std::move(stream));
        if (defer_acceptance) {
            pending_acceptance = std::move(completion);
        } else {
            completion(Status::success());
        }
    }
    void on_route(AuthorizedRouteRequest request,
                  std::shared_ptr<RouteProvider> route_provider,
                  std::shared_ptr<StreamResponder> stream) override {
        CHECK(authorized == 1);
        selected_route = std::move(route_provider);
        route_request.emplace(std::move(request));
        responder = std::move(stream);
        ++routed;
    }
    int authorized{0};
    int opened{0};
    int routed{0};
    std::optional<RouteDestination> destination;
    std::optional<AuthorizedRouteRequest> route_request;
    std::shared_ptr<RouteProvider> selected_route;
    std::shared_ptr<StreamResponder> responder;
    bool defer_acceptance{false};
    AcceptanceCompletion pending_acceptance;
private:
    ProviderDescriptor descriptor_;
    ServiceKind kind_;
};

class FakeSecureChannel final : public SecureChannel {
public:
    explicit FakeSecureChannel(bool exporter_available = true,
                               std::string provider_id = "test.tls",
                               EndpointRole local_role = EndpointRole::Server)
        : descriptor_(make_descriptor(std::move(provider_id),
                                      ProviderKind::SecureChannel)),
          exporter_available_(exporter_available),
          peer_(local_role == EndpointRole::Server
                    ? SecureChannelPeerEvidence::anonymous_client()
                    : require(SecureChannelPeerEvidence::authenticated(
                          EndpointRole::Server, "server", "tls13",
                          std::vector<std::byte>{std::byte{1}}))) {}
    const ProviderDescriptor& descriptor() const noexcept override {
        return descriptor_;
    }
    ExecutorAffinity executor_affinity() const noexcept override { return ExecutorAffinity(7U); }
    std::size_t max_read_size() const noexcept override { return 128U * 1024U; }
    std::size_t max_write_size() const noexcept override { return 128U * 1024U; }
    void async_read(std::size_t, CancellationToken, ReadCompletion completion) override {
        completion(Result<Buffer>(Status(StatusCode::FailedPrecondition, "unused")));
    }
    void async_write(Buffer, CancellationToken, WriteCompletion completion) override {
        completion(Status(StatusCode::FailedPrecondition, "unused"), 0U);
    }
    Status shutdown_write() noexcept override { return Status::success(); }
    void cancel() noexcept override {}
    void close() noexcept override {}
    const SecureChannelPeerEvidence& peer_evidence() const noexcept override {
        return peer_;
    }
    Result<Buffer> export_keying_material(std::string_view,
        std::span<const std::byte>, std::size_t size) override {
        if (!exporter_available_) {
            return Result<Buffer>(Status(
                StatusCode::ProviderMismatch,
                "secure-channel exporter is unavailable"));
        }
        return Buffer::allocate(size, size);
    }
private:
    ProviderDescriptor descriptor_;
    bool exporter_available_{true};
    SecureChannelPeerEvidence peer_;
};

class FakeCarrier final : public Carrier {
public:
    explicit FakeCarrier(bool exporter_available = true,
                         std::string provider_id = "test.carrier",
                         std::string secure_provider_id = "test.tls",
                         EndpointRole local_role = EndpointRole::Server)
        : descriptor_(
              make_descriptor(std::move(provider_id), ProviderKind::Carrier)),
          secure_(exporter_available, std::move(secure_provider_id),
                  local_role) {}
    const ProviderDescriptor& descriptor() const noexcept override {
        return descriptor_;
    }
    ExecutorAffinity executor_affinity() const noexcept override { return ExecutorAffinity(7U); }
    std::size_t max_record_size() const noexcept override { return 128U * 1024U; }
    SecureChannel& secure_channel() noexcept override { return secure_; }
    const SecureChannel& secure_channel() const noexcept override { return secure_; }
    void async_receive(CancellationToken, ReceiveCompletion completion) override {
        CHECK(!receive_);
        receive_ = std::move(completion);
    }
    void async_send(Buffer record, CancellationToken,
                    SendCompletion completion) override {
        const std::size_t size = record.size();
        sent.push_back(std::move(record));
        if (hold_sends) {
            CHECK(!held_send_);
            held_send_ = std::move(completion);
            held_send_bytes_ = size;
        } else {
            if (on_send) on_send();
            completion(Status::success(), size);
        }
    }
    void cancel() noexcept override {}
    void close() noexcept override {
        closed = true;
        held_send_ = {};
        receive_ = {};
    }
    void deliver(Buffer record) {
        CHECK(receive_);
        auto completion = std::move(receive_);
        receive_ = {};
        const std::size_t size = record.size();
        completion(Result<ReceivedRecord>(ReceivedRecord(
            std::move(record), CarrierCredit(size,
                [this](std::size_t bytes) { released += bytes; }))));
    }
    void complete_send(Status status = Status::success()) {
        CHECK(held_send_);
        auto completion = std::move(held_send_);
        held_send_ = {};
        const std::size_t transferred = status.ok() ? held_send_bytes_ : 0U;
        completion(std::move(status), transferred);
    }
    std::vector<Buffer> sent;
    std::size_t released{0U};
    bool closed{false};
    bool hold_sends{false};
    std::function<void()> on_send;
private:
    ProviderDescriptor descriptor_;
    FakeSecureChannel secure_;
    ReceiveCompletion receive_;
    SendCompletion held_send_;
    std::size_t held_send_bytes_{0U};
};

std::shared_ptr<const EngineGraph> graph(
    const std::shared_ptr<FakeSecurityFactory>& security,
    const std::shared_ptr<EchoHandler>& echo,
    std::uint32_t echo_receive_credit = 0U,
    EndpointRole local_role = EndpointRole::Server) {
    std::vector<ProviderRequirement> providers;
    providers.push_back(requirement("test.bytes", ProviderKind::ByteChannel));
    providers.push_back(requirement("test.tls", ProviderKind::SecureChannel));
    providers.push_back(requirement("test.front", ProviderKind::FrontDoor));
    providers.push_back(requirement("test.carrier", ProviderKind::Carrier));
    providers.push_back(requirement("test.security", ProviderKind::SessionSecurity));
    providers.push_back(requirement("test.route", ProviderKind::RouteProvider));
    std::vector<ServiceRequirement> services;
    services.push_back(require(ServiceRequirement::create(
        "echo", echo->service_kind(), "test.echo", 1U, 8U,
        echo_capabilities(echo->service_kind()), echo_receive_credit)));
    auto suite = require(TransportSuiteDescriptor::create(
        "test.ytp1", "YTP/1", std::move(providers), std::move(services)));
    EngineBuilder builder(local_role, std::move(suite));
    CHECK(builder.register_byte_channel_provider(std::make_shared<NullByteProvider>()).ok());
    CHECK(builder.register_secure_channel_provider(std::make_shared<NullSecureProvider>()).ok());
    CHECK(builder.register_front_door_provider(std::make_shared<NullFrontDoorProvider>()).ok());
    CHECK(builder.register_carrier_provider(std::make_shared<NullCarrierProvider>()).ok());
    CHECK(builder.register_session_security_provider_factory(security).ok());
    CHECK(builder.register_route_provider(std::make_shared<NullRouteProvider>()).ok());
    CHECK(builder.register_stream_handler("echo", echo).ok());
    return require(builder.build());
}

class TestSession final {
public:
    explicit TestSession(bool exporter_available = true, bool routes = false,
                         SessionLimits limits = {},
                         std::uint32_t echo_receive_credit = 0U,
                         ServiceKind echo_kind = ServiceKind::ByteStream,
                         EndpointRole local_role = EndpointRole::Server)
        : trace(std::make_shared<SecurityTrace>()),
          factory(std::make_shared<FakeSecurityFactory>(trace)),
          handler(std::make_shared<EchoHandler>(routes, echo_kind)) {
        trace->local_role = local_role;
        if (echo_kind == ServiceKind::PacketChannel)
            trace->echo_kind = ytp1::ServiceKind::Packet;
        auto owned_carrier = std::make_unique<FakeCarrier>(
            exporter_available, "test.carrier", "test.tls", local_role);
        carrier = owned_carrier.get();
        limits.max_streams = 4U;
        limits.max_pending_opens = 2U;
        auto selected_graph =
            graph(factory, handler, echo_receive_credit, local_role);
        selected_route = selected_graph->route_provider();
        engine = require(SessionEngine::create(
            std::move(selected_graph), std::move(owned_carrier), limits));
    }

    std::shared_ptr<RouteProvider> selected_route;

    // `auth_round_trip` delays the peer's AUTH response, which the engine
    // times as its first round-trip sample.
    void start_to_active(std::chrono::milliseconds auth_round_trip =
                             std::chrono::milliseconds(0)) {
        engine->async_start([this](Status status) {
            ++start_completions;
            start_status = std::move(status);
        });
        if (trace->local_role == EndpointRole::Client) {
            CHECK(carrier->sent.empty());
            Buffer challenge = auth_message(ytp1::AuthMessageType::Challenge,
                                            ytp1::EndpointRole::Server);
            carrier->deliver(
                frame(ytp1::RecordType::Auth, 0U, challenge.bytes()));
            CHECK(carrier->sent.size() == 1U);
            std::this_thread::sleep_for(auth_round_trip);
            Buffer accepted = auth_message(ytp1::AuthMessageType::Accepted,
                                           ytp1::EndpointRole::Server);
            carrier->deliver(
                frame(ytp1::RecordType::AuthResult, 0U, accepted.bytes()));
            CHECK(carrier->sent.size() == 3U);
            CHECK(start_completions == 0);
            carrier->deliver(copy_bytes(carrier->sent[1].bytes()));
            CHECK(start_completions == 1);
            CHECK(start_status.ok());
            CHECK(trace->initialized == 1);
            CHECK(engine->state() == SessionState::Active);
            return;
        }
        CHECK(carrier->sent.size() == 1U);
        std::this_thread::sleep_for(auth_round_trip);

        Buffer response = auth_message(ytp1::AuthMessageType::Response,
                                       ytp1::EndpointRole::Client);
        carrier->deliver(frame(ytp1::RecordType::Auth, 0U,
                               response.bytes()));
        CHECK(carrier->sent.size() == 4U);
        CHECK(start_completions == 0);
        CHECK(trace->sealed.size() == 2U);
        CHECK((trace->sealed[0] == RecordKeyToken{0U, 0U}));
        CHECK((trace->sealed[1] == RecordKeyToken{0U, 1U}));

        carrier->deliver(copy_bytes(carrier->sent[2].bytes()));
        CHECK(start_completions == 1);
        CHECK(start_status.ok());
        CHECK(trace->initialized == 1);
        CHECK(engine->state() == SessionState::Active);
        CHECK((trace->opened.back() == RecordKeyToken{0U, 0U}));
    }

    void open_peer_stream(
        std::uint64_t sequence = 1U,
        ytp1::ServiceKind kind = ytp1::ServiceKind::ByteStream) {
        ytp1::OpenRequest open{kind, "echo", {}};
        auto encoded_open = ytp1::EncodeOpen(open);
        CHECK(encoded_open.ok());
        carrier->deliver(protected_wire(
            0U, sequence, frame(
                ytp1::RecordType::Open, 1U,
                {reinterpret_cast<const std::byte*>(
                     encoded_open.value->data()),
                 encoded_open.value->size()})));
        CHECK(handler->authorized == 1);
        CHECK(handler->opened == 1);
        CHECK(handler->responder);
    }

    std::shared_ptr<SecurityTrace> trace;
    std::shared_ptr<FakeSecurityFactory> factory;
    std::shared_ptr<EchoHandler> handler;
    FakeCarrier* carrier{nullptr};
    std::shared_ptr<SessionEngine> engine;
    int start_completions{0};
    Status start_status{StatusCode::Internal,
                        "session start did not complete"};
};

void test_one_use_records_and_cancellation() {
    TestSession session;
    session.start_to_active();
    session.open_peer_stream();

    const std::array<std::byte, 4> data{
        std::byte{'p'}, std::byte{'i'}, std::byte{'n'}, std::byte{'g'}};
    int read_cancellations = 0;
    CancellationSource read_cancellation;
    session.handler->responder->async_read(
        read_cancellation.token(),
        [&read_cancellations](Result<ReceivedRecord> result) {
            CHECK(!result.ok());
            CHECK(result.status().code() == StatusCode::Cancelled);
            ++read_cancellations;
        });
    CHECK(read_cancellation.cancel());
    CHECK(read_cancellations == 1);

    int write_cancellations = 0;
    CancellationSource write_cancellation;
    session.handler->responder->async_write(
        copy_bytes(data), write_cancellation.token(),
        [&write_cancellations](Status status, std::size_t transferred) {
            CHECK(status.code() == StatusCode::Cancelled);
            CHECK(transferred == 0U);
            ++write_cancellations;
        });
    CHECK(write_cancellation.cancel());
    CHECK(write_cancellations == 1);

    session.carrier->deliver(protected_wire(
        0U, 2U, frame(ytp1::RecordType::Data, 1U, data)));
    bool read = false;
    session.handler->responder->async_read(
        {}, [&read](Result<ReceivedRecord> result) {
            CHECK(result.ok());
            CHECK(result.value().payload().size() == 4U);
            read = true;
        });
    CHECK(read);
    CHECK((session.trace->opened.back() == RecordKeyToken{0U, 2U}));

    // A duplicate token is rejected before AEAD/provider work and terminates
    // the session, proving strict ordered one-use inbound keys.
    const std::size_t opened_before = session.trace->opened.size();
    session.carrier->deliver(protected_wire(
        0U, 2U, frame(ytp1::RecordType::Data, 1U, data)));
    CHECK(session.engine->state() == SessionState::Failed);
    CHECK(session.trace->opened.size() == opened_before);
    CHECK(session.trace->cancelled);
    CHECK(session.carrier->closed);
    CHECK(read_cancellations == 1);
    CHECK(write_cancellations == 1);
}

// Traffic counts cover every carrier record and only DATA/PACKET payload,
// and stay readable after termination.
void test_traffic_counts_payload_and_records() {
    TestSession session;
    session.start_to_active();
    session.open_peer_stream();
    const SessionTraffic before = session.engine->traffic();
    CHECK(before.record_bytes_sent > 0U && before.record_bytes_received > 0U);
    CHECK(before.payload_bytes_sent == 0U && before.payload_bytes_received == 0U);

    const std::array<std::byte, 4> data{
        std::byte{'p'}, std::byte{'i'}, std::byte{'n'}, std::byte{'g'}};
    Buffer inbound = protected_wire(0U, 2U, frame(ytp1::RecordType::Data, 1U, data));
    const std::size_t inbound_size = inbound.size();
    session.carrier->deliver(std::move(inbound));
    SessionTraffic received = session.engine->traffic();
    CHECK(received.payload_bytes_received == 4U);
    CHECK(received.record_bytes_received == before.record_bytes_received + inbound_size);

    session.carrier->deliver(protected_wire(
        0U, 3U, credit_frame(ytp1::RecordType::ConnectionCredit, 0U, 16U)));
    session.carrier->deliver(protected_wire(
        0U, 4U, credit_frame(ytp1::RecordType::StreamCredit, 1U, 16U)));
    CHECK(session.engine->traffic().payload_bytes_received == 4U);
    const std::size_t sent_before = session.carrier->sent.size();
    const std::uint64_t records_before = session.engine->traffic().record_bytes_sent;
    bool written = false;
    session.handler->responder->async_write(
        copy_bytes(std::span<const std::byte>(data.data(), 3U)), {},
        [&written](Status status, std::size_t transferred) {
            written = status.ok() && transferred == 3U;
        });
    CHECK(written);
    CHECK(session.carrier->sent.size() > sent_before);
    std::size_t sent_bytes = 0U;
    for (std::size_t index = sent_before; index < session.carrier->sent.size(); ++index) {
        sent_bytes += session.carrier->sent[index].size();
    }
    const SessionTraffic sent = session.engine->traffic();
    CHECK(sent.payload_bytes_sent == 3U);
    CHECK(sent.record_bytes_sent == records_before + sent_bytes);

    session.engine->stop(Status(StatusCode::Closed));
    CHECK(session.engine->traffic().payload_bytes_received == 4U);
}

void test_write_half_close_preserves_reads() {
    TestSession session;
    session.start_to_active();
    session.open_peer_stream();

    const std::size_t sent_before_shutdown = session.carrier->sent.size();
    CHECK(session.handler->responder->shutdown_write().ok());
    CHECK(session.handler->responder->shutdown_write().ok());
    CHECK(session.carrier->sent.size() == sent_before_shutdown + 1U);
    CHECK(session.engine->state() == SessionState::Active);

    int rejected_writes = 0;
    const std::array<std::byte, 1> outbound{std::byte{'x'}};
    session.handler->responder->async_write(
        copy_bytes(outbound), {},
        [&rejected_writes](Status status, std::size_t transferred) {
            CHECK(status.code() == StatusCode::Closed);
            CHECK(transferred == 0U);
            ++rejected_writes;
        });
    CHECK(rejected_writes == 1);

    int reads = 0;
    session.handler->responder->async_read(
        {}, [&reads](Result<ReceivedRecord> result) {
            CHECK(result.ok());
            CHECK(result.value().payload().size() == 4U);
            ++reads;
        });
    const std::array<std::byte, 4> inbound{
        std::byte{'p'}, std::byte{'o'}, std::byte{'n'}, std::byte{'g'}};
    session.carrier->deliver(protected_wire(
        0U, 2U, frame(ytp1::RecordType::Data, 1U, inbound)));
    CHECK(reads == 1);
    CHECK(session.engine->state() == SessionState::Active);

    int end_of_stream = 0;
    const auto read_end = [&session, &end_of_stream] {
        session.handler->responder->async_read(
            {}, [&end_of_stream](Result<ReceivedRecord> result) {
                CHECK(!result.ok());
                CHECK(result.status().code() == StatusCode::EndOfStream);
                ++end_of_stream;
            });
    };
    read_end();
    const std::array<std::byte, 1> normal_close{std::byte{0}};
    session.carrier->deliver(protected_wire(
        0U, 3U, frame(ytp1::RecordType::Close, 1U, normal_close)));
    CHECK(end_of_stream == 1);
    CHECK(session.engine->state() == SessionState::Active);
    // Both directions are finished and the entry awaits peer settlement. The
    // responder still reports the clean end instead of a closed stream.
    read_end();
    CHECK(end_of_stream == 2);

    session.engine->stop();
    CHECK(end_of_stream == 2);
    int closed_reads = 0;
    session.handler->responder->async_read(
        {}, [&closed_reads](Result<ReceivedRecord> result) {
            CHECK(!result.ok() && result.status().code() == StatusCode::Closed);
            ++closed_reads;
        });
    CHECK(closed_reads == 1);
    CHECK(rejected_writes == 1);
}

void test_shutdown_orders_fin_after_queued_writes() {
    TestSession session;
    session.start_to_active();
    session.open_peer_stream();

    const std::size_t sent_before_write = session.carrier->sent.size();
    const std::array<std::byte, 4> outbound{
        std::byte{'d'}, std::byte{'a'}, std::byte{'t'}, std::byte{'a'}};
    int write_completions = 0;
    session.handler->responder->async_write(
        copy_bytes(outbound), {},
        [&write_completions](Status status, std::size_t transferred) {
            CHECK(status.ok());
            CHECK(transferred == 4U);
            ++write_completions;
        });
    CHECK(write_completions == 0);
    CHECK(session.handler->responder->shutdown_write().ok());
    CHECK(session.carrier->sent.size() == sent_before_write);

    session.carrier->deliver(protected_wire(
        0U, 2U, credit_frame(
            ytp1::RecordType::ConnectionCredit, 0U, 16U)));
    CHECK(write_completions == 0);
    CHECK(session.carrier->sent.size() == sent_before_write);

    session.carrier->deliver(protected_wire(
        0U, 3U, credit_frame(
            ytp1::RecordType::StreamCredit, 1U, 16U)));
    CHECK(write_completions == 1);
    CHECK(session.carrier->sent.size() == sent_before_write + 2U);
    CHECK(protected_record_type(
              session.carrier->sent[sent_before_write]) ==
          ytp1::RecordType::Data);
    CHECK(protected_record_type(
              session.carrier->sent[sent_before_write + 1U]) ==
          ytp1::RecordType::Close);

    const std::array<std::byte, 1> normal_close{std::byte{0}};
    session.carrier->deliver(protected_wire(
        0U, 4U, frame(ytp1::RecordType::Close, 1U, normal_close)));
    CHECK(session.engine->state() == SessionState::Active);
    CHECK(write_completions == 1);
}

void test_peer_half_close_preserves_writes() {
    TestSession session;
    session.start_to_active();
    session.open_peer_stream();

    session.carrier->deliver(protected_wire(
        0U, 2U, credit_frame(
            ytp1::RecordType::ConnectionCredit, 0U, 16U)));
    session.carrier->deliver(protected_wire(
        0U, 3U, credit_frame(
            ytp1::RecordType::StreamCredit, 1U, 16U)));

    const std::array<std::byte, 1> normal_close{std::byte{0}};
    session.carrier->deliver(protected_wire(
        0U, 4U, frame(ytp1::RecordType::Close, 1U, normal_close)));

    int end_of_stream = 0;
    session.handler->responder->async_read(
        {}, [&end_of_stream](Result<ReceivedRecord> result) {
            CHECK(!result.ok());
            CHECK(result.status().code() == StatusCode::EndOfStream);
            ++end_of_stream;
        });
    CHECK(end_of_stream == 1);

    const std::array<std::byte, 4> outbound{
        std::byte{'l'}, std::byte{'a'}, std::byte{'s'}, std::byte{'t'}};
    int write_completions = 0;
    session.handler->responder->async_write(
        copy_bytes(outbound), {},
        [&write_completions](Status status, std::size_t transferred) {
            CHECK(status.ok());
            CHECK(transferred == 4U);
            ++write_completions;
        });
    CHECK(write_completions == 1);
    CHECK(session.engine->state() == SessionState::Active);
    CHECK(session.handler->responder->shutdown_write().ok());
}

StatusCode read_code(StreamResponder& responder) {
    StatusCode code = StatusCode::Internal;
    int completions = 0;
    responder.async_read({}, [&code, &completions](Result<ReceivedRecord> result) {
        code = result.ok() ? StatusCode::Ok : result.status().code();
        ++completions;
    });
    CHECK(completions == 1);
    return code;
}

void test_end_of_stream_is_distinct_from_abort_and_session_end() {
    const std::array<std::byte, 4> data{
        std::byte{'d'}, std::byte{'a'}, std::byte{'t'}, std::byte{'a'}};
    {
        // Data accepted before the FIN arrives first. The clean end repeats
        // until a local close, which then reports closure instead.
        TestSession session;
        session.start_to_active();
        session.open_peer_stream();
        session.carrier->deliver(protected_wire(
            0U, 2U, frame(ytp1::RecordType::Data, 1U, data)));
        const std::array<std::byte, 1> fin{std::byte{0}};
        session.carrier->deliver(protected_wire(
            0U, 3U, frame(ytp1::RecordType::Close, 1U, fin)));
        auto& responder = *session.handler->responder;
        CHECK(read_code(responder) == StatusCode::Ok);
        CHECK(read_code(responder) == StatusCode::EndOfStream);
        CHECK(read_code(responder) == StatusCode::EndOfStream);
        responder.close(Status(StatusCode::Cancelled));
        const StatusCode closed = read_code(responder);
        CHECK(closed != StatusCode::Ok && closed != StatusCode::EndOfStream);
        CHECK(session.engine->state() == SessionState::Active);
    }
    {
        // A peer abort discards queued data and is never a clean end.
        TestSession session;
        session.start_to_active();
        session.open_peer_stream();
        session.carrier->deliver(protected_wire(
            0U, 2U, frame(ytp1::RecordType::Data, 1U, data)));
        const std::array<std::byte, 1> aborted{std::byte{4}};
        session.carrier->deliver(protected_wire(
            0U, 3U, frame(ytp1::RecordType::Close, 1U, aborted)));
        const StatusCode code = read_code(*session.handler->responder);
        CHECK(code != StatusCode::Ok && code != StatusCode::EndOfStream);
        CHECK(session.engine->state() == SessionState::Active);
    }
    {
        // Session termination settles a pending read without a clean end,
        // even when the termination reason itself is Closed.
        TestSession session;
        session.start_to_active();
        session.open_peer_stream();
        StatusCode pending = StatusCode::Ok;
        session.handler->responder->async_read(
            {}, [&pending](Result<ReceivedRecord> result) {
                pending = result.ok() ? StatusCode::Ok : result.status().code();
            });
        session.engine->stop(Status(StatusCode::Closed, "endpoint closed"));
        CHECK(pending == StatusCode::Closed);
        const StatusCode later = read_code(*session.handler->responder);
        CHECK(later != StatusCode::Ok && later != StatusCode::EndOfStream);
    }
}

void test_authenticated_peer_is_available_only_while_active() {
    TestSession session;
    const auto before = session.engine->authenticated_peer();
    CHECK(!before.ok() &&
          before.status().code() == StatusCode::FailedPrecondition);
    session.start_to_active();
    const auto active = session.engine->authenticated_peer();
    CHECK(active.ok());
    CHECK(active.value().peer_role() == EndpointRole::Client);
    CHECK(active.value().identity() == "device-1");
    CHECK(active.value().credential_evidence().size() == 1U);
    session.engine->stop();
    const auto after = session.engine->authenticated_peer();
    CHECK(!after.ok() &&
          after.status().code() == StatusCode::FailedPrecondition);
}

void test_termination_overrides_an_earlier_fin() {
    for (unsigned ending = 0U; ending < 4U; ++ending) {
        TestSession session;
        session.start_to_active();
        session.open_peer_stream();
        const auto responder = session.handler->responder;
        const std::array<std::byte, 1> fin{std::byte{0}};
        session.carrier->deliver(protected_wire(
            0U, 2U, frame(ytp1::RecordType::Close, 1U, fin)));
        CHECK(!responder->terminated());
        CHECK(read_code(*responder) == StatusCode::EndOfStream);
        if (ending == 0U) {
            const std::array<std::byte, 1> abort{std::byte{1}};
            session.carrier->deliver(protected_wire(
                0U, 3U, frame(ytp1::RecordType::Close, 1U, abort)));
            CHECK(session.engine->state() == SessionState::Active);
        } else if (ending == 1U) {
            session.engine->stop();
        } else if (ending == 2U) {
            session.engine.reset();
        } else {
            // Clean settlement can retire the entry. The retained responder
            // must still see subsequent session loss without a stream entry.
            CHECK(responder->shutdown_write().ok());
            const std::array<std::byte, 1> settled{std::byte{5}};
            session.carrier->deliver(protected_wire(
                0U, 3U, frame(ytp1::RecordType::Close, 1U, settled)));
            CHECK(!responder->terminated());
            CHECK(read_code(*responder) == StatusCode::EndOfStream);
            session.engine->stop();
        }
        CHECK(responder->terminated());
        CHECK(read_code(*responder) == StatusCode::Closed);
        CHECK(read_code(*responder) == StatusCode::Closed);
    }
}

void test_partial_credit_does_not_reorder_queued_writes() {
    TestSession session;
    session.start_to_active();
    session.open_peer_stream();
    session.carrier->deliver(protected_wire(
        0U, 2U, credit_frame(ytp1::RecordType::ConnectionCredit, 0U, 32U)));
    session.carrier->deliver(protected_wire(
        0U, 3U, credit_frame(ytp1::RecordType::StreamCredit, 1U, 4U)));
    const auto before = session.carrier->sent.size();
    const std::array<std::byte, 8U> first{
        std::byte{'a'}, std::byte{'a'}, std::byte{'a'}, std::byte{'a'},
        std::byte{'a'}, std::byte{'a'}, std::byte{'a'}, std::byte{'a'}};
    const std::array<std::byte, 2U> second{std::byte{'b'}, std::byte{'b'}};
    int completed = 0;
    session.handler->responder->async_write(copy_bytes(first), {},
        [&](Status status, std::size_t size) {
            CHECK(status.ok());
            CHECK(size == first.size());
            CHECK(completed == 0);
            ++completed;
        });
    session.handler->responder->async_write(copy_bytes(second), {},
        [&](Status status, std::size_t size) {
            CHECK(status.ok());
            CHECK(size == second.size());
            CHECK(completed == 1);
            ++completed;
        });
    CHECK(completed == 0);
    CHECK(session.carrier->sent.size() == before);
    session.carrier->deliver(protected_wire(
        0U, 4U, credit_frame(ytp1::RecordType::StreamCredit, 1U, 8U)));
    CHECK(completed == 2);
    CHECK(session.carrier->sent.size() == before + 2U);
    const auto first_record = protected_record(session.carrier->sent[before]);
    const auto second_record = protected_record(session.carrier->sent[before + 1U]);
    CHECK(first_record.header.type == ytp1::RecordType::Data);
    CHECK(second_record.header.type == ytp1::RecordType::Data);
    CHECK(std::equal(first_record.payload.begin(), first_record.payload.end(),
                     reinterpret_cast<const std::uint8_t*>(first.data()),
                     reinterpret_cast<const std::uint8_t*>(first.data()) + first.size()));
    CHECK(std::equal(second_record.payload.begin(), second_record.payload.end(),
                     reinterpret_cast<const std::uint8_t*>(second.data()),
                     reinterpret_cast<const std::uint8_t*>(second.data()) + second.size()));
}

std::shared_ptr<StreamResponder> open_competing_stream(
    TestSession& session, std::uint32_t id, std::uint64_t& sequence) {
    ytp1::OpenRequest open{ytp1::ServiceKind::ByteStream, "echo", {}};
    auto encoded = ytp1::EncodeOpen(open);
    CHECK(encoded.ok());
    session.carrier->deliver(protected_wire(
        0U, sequence++, frame(ytp1::RecordType::Open, id,
            {reinterpret_cast<const std::byte*>(encoded.value->data()),
             encoded.value->size()})));
    CHECK(session.engine->state() == SessionState::Active);
    CHECK(session.handler->responder);
    return session.handler->responder;
}

void grant_competing_credit(TestSession& session, std::uint64_t& sequence,
                            std::uint32_t id, std::uint32_t bytes) {
    session.carrier->deliver(protected_wire(
        0U, sequence++, credit_frame(id == 0U
            ? ytp1::RecordType::ConnectionCredit
            : ytp1::RecordType::StreamCredit, id, bytes)));
    CHECK(session.engine->state() == SessionState::Active);
}

// The old epoch keeps carrying records while REKEY_ACK is outstanding unless
// one of its limits is spent. Waiting out its send lifetime spends one, so
// records sent after that wait for the new epoch.
void expire_outbound_epoch() {
    std::this_thread::sleep_for(ytp1::kEpochSendLifetime +
                                std::chrono::milliseconds(20));
}

std::vector<std::uint32_t> sent_data_streams(
    const TestSession& session, std::size_t begin) {
    std::vector<std::uint32_t> ids;
    for (std::size_t i = begin; i < session.carrier->sent.size(); ++i) {
        const auto record = protected_record(session.carrier->sent[i]);
        if (record.header.type == ytp1::RecordType::Data) {
            ids.push_back(record.header.stream_id.value());
        }
    }
    return ids;
}

// A receive window may not exceed the session's queue budget, so tests that
// shrink the budget to exercise outbound admission shrink the windows too.
void fit_receive_windows(SessionLimits& limits) {
    const auto budget = static_cast<std::uint32_t>(limits.max_queued_bytes);
    limits.initial_connection_credit = budget;
    limits.max_connection_credit = budget;
    limits.initial_stream_credit = budget;
    limits.max_stream_credit = budget;
}

Buffer shrunk_write_buffer(std::size_t capacity) {
    Buffer buffer = require(Buffer::allocate(capacity, capacity));
    buffer.mutable_bytes()[0] = std::byte{0x5a};
    CHECK(buffer.resize(1U).ok());
    CHECK(buffer.size() == 1U && buffer.retained_capacity() == capacity);
    return buffer;
}

void test_pending_write_capacity_admission_and_release() {
    for (const bool cancel_first : {false, true}) {
        SessionLimits limits;
        limits.max_stream_queued_bytes = 32U;
        std::array<int, 2U> completions{};
        std::array<StatusCode, 2U> codes{};
        std::array<std::size_t, 2U> transferred{99U, 99U};
        int rejected = 0;
        bool rejections_ok = true;
        CancellationSource cancellation;
        TestSession session(true, false, limits);
        session.start_to_active();
        session.open_peer_stream();
        const std::size_t sent_before = session.carrier->sent.size();
        std::uint64_t sequence = 2U;
        auto reject = [&](Status status, std::size_t bytes) {
            ++rejected;
            rejections_ok = rejections_ok &&
                            status.code() == StatusCode::ResourceExhausted &&
                            bytes == 0U;
        };

        // A one-byte payload can retain more than the entire stream budget.
        session.handler->responder->async_write(shrunk_write_buffer(33U), {},
                                                reject);
        CHECK(rejected == 1 && rejections_ok);
        session.handler->responder->async_write(
            shrunk_write_buffer(32U), cancellation.token(),
            [&](Status status, std::size_t bytes) {
                ++completions[0];
                codes[0] = status.code();
                transferred[0] = bytes;
            });
        CHECK(completions[0] == 0);
        session.handler->responder->async_write(shrunk_write_buffer(1U), {},
                                                reject);
        CHECK(rejected == 2 && rejections_ok);

        if (cancel_first) {
            CHECK(cancellation.cancel());
        } else {
            // Two bytes of peer credit must send two one-byte payloads even
            // though each allocation consumes the full memory reservation.
            grant_competing_credit(session, sequence, 0U, 2U);
            grant_competing_credit(session, sequence, 1U, 2U);
        }
        CHECK(completions[0] == 1);
        CHECK(codes[0] ==
              (cancel_first ? StatusCode::Cancelled : StatusCode::Ok));
        CHECK(transferred[0] == (cancel_first ? 0U : 1U));

        session.handler->responder->async_write(
            shrunk_write_buffer(32U), {},
            [&](Status status, std::size_t bytes) {
                ++completions[1];
                codes[1] = status.code();
                transferred[1] = bytes;
            });
        if (cancel_first) {
            CHECK(completions[1] == 0);
            grant_competing_credit(session, sequence, 0U, 1U);
            grant_competing_credit(session, sequence, 1U, 1U);
        }
        CHECK(completions[1] == 1 && codes[1] == StatusCode::Ok);
        CHECK(transferred[1] == 1U);
        const std::size_t sent = cancel_first ? 1U : 2U;
        CHECK(session.carrier->sent.size() == sent_before + sent);
        CHECK(session.engine->traffic().payload_bytes_sent == sent);
        for (std::size_t index = 0U; index < sent; ++index) {
            const auto record =
                protected_record(session.carrier->sent[sent_before + index]);
            CHECK(record.header.type == ytp1::RecordType::Data);
            CHECK(record.payload.size() == 1U && record.payload[0] == 0x5aU);
        }
        cancellation.cancel();
        session.engine->stop();
        CHECK((completions == std::array<int, 2U>{1, 1}));
    }
}

// remove_stream releases a closed stream's queued bytes at once and then
// completes its writes one at a time. A write cancelled in between, here from
// the first write's completion, must not be released again: that wrapped the
// session's queued-byte count, and the next record found the queue full and
// failed the session.
void test_write_cancelled_during_stream_removal_is_released_once() {
    // Ending the session completes the pending OPEN, so its result outlives it.
    std::optional<StatusCode> opened;
    TestSession session;
    session.start_to_active();
    session.open_peer_stream();
    CancellationSource second;
    std::array<StatusCode, 2U> codes{StatusCode::Ok, StatusCode::Ok};
    int completions = 0;
    // The peer has granted no stream credit, so both writes stay queued.
    session.handler->responder->async_write(shrunk_write_buffer(4096U), {},
                                            [&](Status status, std::size_t) {
                                                codes[0] = status.code();
                                                ++completions;
                                                CHECK(second.cancel());
                                            });
    session.handler->responder->async_write(shrunk_write_buffer(4096U),
                                            second.token(),
                                            [&](Status status, std::size_t) {
                                                codes[1] = status.code();
                                                ++completions;
                                            });
    CHECK(completions == 0);
    const std::array<std::byte, 1U> aborted{std::byte{4}};
    session.carrier->deliver(
        protected_wire(0U, 2U, frame(ytp1::RecordType::Close, 1U, aborted)));
    CHECK(completions == 2);
    CHECK(codes[0] != StatusCode::Ok && codes[1] == StatusCode::Cancelled);

    const std::size_t sent_before = session.carrier->sent.size();
    session.engine->async_open(
        "echo", ServiceKind::ByteStream,
        [&](auto result) { opened = result.status().code(); });
    CHECK(!opened.has_value());
    CHECK(session.carrier->sent.size() == sent_before + 1U);
    CHECK(protected_record(session.carrier->sent.back()).header.type ==
          ytp1::RecordType::Open);
    CHECK(session.engine->state() == SessionState::Active);
}

void test_pending_write_capacity_is_shared_across_streams() {
    SessionLimits limits;
    limits.max_security_overhead = 0U;
    const std::size_t control_reserve = 2U * (ytp1::kFrameHeaderSize + 4U) +
                                        16U + ytp1::kRekeyInitMessageBytes +
                                        ytp1::kRekeyAckMessageBytes;
    constexpr std::size_t ordinary_budget = 512U;
    // Room for two writes of half the ordinary budget. Each admitted write is
    // charged its record's overhead as well.
    constexpr std::size_t record_overhead =
        ytp1::kFrameHeaderSize + kProtectedEnvelopeBytes;
    limits.max_queued_bytes = control_reserve + ordinary_budget +
                              2U * record_overhead + record_overhead + 4U;
    limits.max_stream_queued_bytes = ordinary_budget;
    fit_receive_windows(limits);
    std::array<int, 4U> completions{};
    std::array<StatusCode, 4U> codes{};
    std::array<std::size_t, 4U> transferred{99U, 99U, 99U, 99U};
    int rejected = 0;
    bool rejection_ok = false;
    TestSession session(true, false, limits);
    session.start_to_active();
    std::uint64_t sequence = 1U;
    auto first = open_competing_stream(session, 1U, sequence);
    auto second = open_competing_stream(session, 3U, sequence);
    auto third = open_competing_stream(session, 5U, sequence);
    auto completion = [&](std::size_t index) {
        return [&, index](Status status, std::size_t bytes) {
            ++completions[index];
            codes[index] = status.code();
            transferred[index] = bytes;
        };
    };
    first->async_write(shrunk_write_buffer(ordinary_budget / 2U), {},
                       completion(0U));
    second->async_write(shrunk_write_buffer(ordinary_budget / 2U), {},
                        completion(1U));
    CHECK(completions[0] == 0 && completions[1] == 0);
    // The shared budget is full. One write per stream waits, a second fails.
    CancellationSource waiting;
    int cancelled = 0;
    third->async_write(shrunk_write_buffer(1U), waiting.token(),
                       [&](Status status, std::size_t bytes) {
                           ++cancelled;
                           CHECK(status.code() == StatusCode::Cancelled);
                           CHECK(bytes == 0U);
                       });
    CHECK(cancelled == 0);
    third->async_write(
        shrunk_write_buffer(1U), {}, [&](Status status, std::size_t bytes) {
            ++rejected;
            rejection_ok =
                status.code() == StatusCode::ResourceExhausted && bytes == 0U;
        });
    CHECK(rejected == 1 && rejection_ok);
    CHECK(waiting.cancel());
    CHECK(cancelled == 1);

    // Removing one stream releases its full allocation for another stream.
    first->close(Status(StatusCode::Cancelled));
    CHECK(session.engine->state() == SessionState::Active);
    CHECK(completions[0] == 1 && codes[0] == StatusCode::Cancelled);
    CHECK(transferred[0] == 0U);
    third->async_write(shrunk_write_buffer(ordinary_budget / 2U), {},
                       completion(2U));
    CHECK(completions[2] == 0);
    grant_competing_credit(session, sequence, 0U, 2U);
    grant_competing_credit(session, sequence, 3U, 1U);
    grant_competing_credit(session, sequence, 5U, 1U);
    CHECK(completions[1] == 1 && completions[2] == 1);
    CHECK(codes[1] == StatusCode::Ok && codes[2] == StatusCode::Ok);
    CHECK(transferred[1] == 1U && transferred[2] == 1U);
    CHECK(session.engine->traffic().payload_bytes_sent == 2U);

    // Publication must return both streams' reservations to the shared pool.
    third->async_write(shrunk_write_buffer(ordinary_budget), {},
                       completion(3U));
    CHECK(completions[3] == 0);
    session.engine->stop();
    CHECK((completions == std::array<int, 4U>{1, 1, 1, 1}));
    CHECK(codes[3] == StatusCode::Cancelled && transferred[3] == 0U);
}

// More streams send at once than the outbound budget holds. Each waits for
// its turn, and none is refused, reordered or lost.
void test_writes_wait_for_outbound_room() {
    enum class End { Finish, CloseWaiting, Stop };
    for (const End end : {End::Finish, End::CloseWaiting, End::Stop}) {
        SessionLimits limits;
        limits.max_security_overhead = 0U;
        constexpr std::size_t ordinary_budget = 512U;
        constexpr std::size_t write_bytes = 256U;
        limits.max_queued_bytes = 2U * (ytp1::kFrameHeaderSize + 4U) + 16U +
                                  ytp1::kRekeyInitMessageBytes +
                                  ytp1::kRekeyAckMessageBytes +
                                  ordinary_budget + ytp1::kFrameHeaderSize +
                                  kProtectedEnvelopeBytes + 4U;
        limits.max_stream_queued_bytes = ordinary_budget;
        fit_receive_windows(limits);
        TestSession session(true, false, limits);
        session.start_to_active();
        std::uint64_t sequence = 1U;
        std::array<std::shared_ptr<StreamResponder>, 4U> streams;
        std::array<int, 4U> completions{};
        std::array<StatusCode, 4U> codes{};
        grant_competing_credit(session, sequence, 0U, 4U * write_bytes);
        for (std::size_t i = 0U; i < streams.size(); ++i) {
            const auto id = static_cast<std::uint32_t>(i * 2U + 1U);
            streams[i] = open_competing_stream(session, id, sequence);
            grant_competing_credit(session, sequence, id, write_bytes);
        }
        const std::size_t before = session.carrier->sent.size();
        session.carrier->hold_sends = true;
        for (std::size_t i = 0U; i < streams.size(); ++i) {
            // The last write alone would fit beside the first. It must not
            // overtake the larger ones that wait before it.
            const std::size_t size = i == 3U ? 16U : write_bytes;
            streams[i]->async_write(
                require(Buffer::allocate(size, size)), {},
                [&, i, size](Status status, std::size_t bytes) {
                    ++completions[i];
                    codes[i] = status.code();
                    CHECK(bytes == (status.ok() ? size : 0U));
                });
        }
        CHECK((completions == std::array<int, 4U>{}));
        CHECK((sent_data_streams(session, before) ==
               std::vector<std::uint32_t>{1U}));

        std::vector<std::uint32_t> expected{1U, 3U, 5U, 7U};
        if (end == End::CloseWaiting) {
            streams[1]->close(Status(StatusCode::Cancelled));
            CHECK(completions[1] == 1 && codes[1] == StatusCode::Cancelled);
            expected = {1U, 5U, 7U};
        } else if (end == End::Stop) {
            session.engine->stop();
            CHECK((completions == std::array<int, 4U>{1, 1, 1, 1}));
            CHECK((codes == std::array<StatusCode, 4U>{
                                StatusCode::Cancelled, StatusCode::Cancelled,
                                StatusCode::Cancelled, StatusCode::Cancelled}));
            continue;
        }
        session.carrier->hold_sends = false;
        session.carrier->complete_send();
        CHECK(session.engine->state() == SessionState::Active);
        CHECK(sent_data_streams(session, before) == expected);
        CHECK((completions == std::array<int, 4U>{1, 1, 1, 1}));
        for (std::size_t i = 0U; i < streams.size(); ++i) {
            const bool closed = end == End::CloseWaiting && i == 1U;
            CHECK(codes[i] ==
                  (closed ? StatusCode::Cancelled : StatusCode::Ok));
        }
    }
}

void test_competing_streams_rotate_across_credit_updates() {
    TestSession session;
    session.start_to_active();
    std::uint64_t sequence = 1U;
    std::array<std::shared_ptr<StreamResponder>, 3U> streams;
    for (std::size_t i = 0U; i < streams.size(); ++i) {
        const auto id = static_cast<std::uint32_t>(i * 2U + 1U);
        streams[i] = open_competing_stream(session, id, sequence);
        grant_competing_credit(session, sequence, id, 64U);
    }
    std::array<std::size_t, 3U> completions{};
    bool writes_ok = true;
    const std::array<std::byte, 4U> data{};
    const std::size_t before = session.carrier->sent.size();
    for (std::size_t i = 0U; i < streams.size(); ++i) {
        for (std::size_t n = 0U; n < 3U; ++n) {
            streams[i]->async_write(copy_bytes(data), {},
                [&, i](Status status, std::size_t bytes) {
                    writes_ok = writes_ok && status.ok() && bytes == data.size();
                    ++completions[i];
                });
        }
    }
    CHECK(sent_data_streams(session, before).empty());
    std::vector<std::uint32_t> expected;
    for (std::size_t i = 0U; i < 9U; ++i) {
        grant_competing_credit(session, sequence, 0U, 4U);
        expected.push_back(static_cast<std::uint32_t>((i % 3U) * 2U + 1U));
        CHECK(sent_data_streams(session, before) == expected);
    }
    CHECK(writes_ok);
    CHECK((completions == std::array<std::size_t, 3U>{3U, 3U, 3U}));
}

void test_competing_streams_skip_stalled_reader() {
    TestSession session;
    session.start_to_active();
    std::uint64_t sequence = 1U;
    auto stalled = open_competing_stream(session, 1U, sequence);
    auto ready = open_competing_stream(session, 3U, sequence);
    grant_competing_credit(session, sequence, 3U, 16U);
    const std::array<std::byte, 4U> data{};
    std::size_t completed = 0U;
    bool writes_ok = true;
    auto completion = [&](Status status, std::size_t bytes) {
        writes_ok = writes_ok && status.ok() && bytes == data.size();
        ++completed;
    };
    const std::size_t before = session.carrier->sent.size();
    stalled->async_write(copy_bytes(data), {}, completion);
    ready->async_write(copy_bytes(data), {}, completion);
    grant_competing_credit(session, sequence, 0U, 16U);
    CHECK((sent_data_streams(session, before) == std::vector<std::uint32_t>{3U}));
    CHECK(completed == 1U);
    grant_competing_credit(session, sequence, 1U, 16U);
    CHECK((sent_data_streams(session, before) == std::vector<std::uint32_t>{3U, 1U}));
    CHECK(completed == 2U);
    CHECK(writes_ok);
}

void test_competing_small_writes_cannot_take_reserved_connection_credit() {
    for (const bool cancel : {false, true}) {
        TestSession session;
        session.start_to_active();
        std::uint64_t sequence = 1U;
        auto large = open_competing_stream(session, 1U, sequence);
        auto small = open_competing_stream(session, 3U, sequence);
        grant_competing_credit(session, sequence, 1U, 16U);
        grant_competing_credit(session, sequence, 3U, 16U);
        const std::array<std::byte, 8U> large_data{};
        const std::array<std::byte, 2U> small_data{};
        CancellationSource cancellation;
        bool large_done = false;
        StatusCode large_code = StatusCode::Internal;
        bool small_done = false;
        const std::size_t before = session.carrier->sent.size();
        large->async_write(copy_bytes(large_data), cancellation.token(),
            [&](Status status, std::size_t) {
                large_done = true;
                large_code = status.code();
            });
        grant_competing_credit(session, sequence, 0U, 2U);
        small->async_write(copy_bytes(small_data), {},
            [&](Status status, std::size_t bytes) {
                small_done = status.ok() && bytes == small_data.size();
            });
        CHECK(sent_data_streams(session, before).empty());
        CHECK(!large_done && !small_done);
        if (cancel) {
            CHECK(cancellation.cancel());
            CHECK(large_done && large_code == StatusCode::Cancelled);
            CHECK(small_done);
            CHECK((sent_data_streams(session, before) ==
                   std::vector<std::uint32_t>{3U}));
        } else {
            for (int increment = 0; increment < 2; ++increment) {
                grant_competing_credit(session, sequence, 0U, 2U);
                CHECK(sent_data_streams(session, before).empty());
            }
            grant_competing_credit(session, sequence, 0U, 2U);
            CHECK(large_done && large_code == StatusCode::Ok);
            CHECK(!small_done);
            grant_competing_credit(session, sequence, 0U, 2U);
            CHECK(small_done);
            CHECK((sent_data_streams(session, before) ==
                   std::vector<std::uint32_t>{1U, 3U}));
        }
    }
}

void test_reentrant_write_cannot_bypass_competing_stream() {
    TestSession session;
    session.start_to_active();
    std::uint64_t sequence = 1U;
    auto first = open_competing_stream(session, 1U, sequence);
    auto second = open_competing_stream(session, 3U, sequence);
    grant_competing_credit(session, sequence, 1U, 16U);
    grant_competing_credit(session, sequence, 3U, 16U);
    const std::array<std::byte, 4U> data{};
    std::size_t completed = 0U;
    bool writes_ok = true;
    auto completion = [&](Status status, std::size_t bytes) {
        writes_ok = writes_ok && status.ok() && bytes == data.size();
        ++completed;
    };
    const std::size_t before = session.carrier->sent.size();
    first->async_write(copy_bytes(data), {},
        [&](Status status, std::size_t bytes) {
            completion(std::move(status), bytes);
            first->async_write(copy_bytes(data), {}, completion);
        });
    second->async_write(copy_bytes(data), {}, completion);
    grant_competing_credit(session, sequence, 0U, 16U);
    CHECK((sent_data_streams(session, before) ==
           std::vector<std::uint32_t>{1U, 3U, 1U}));
    CHECK(completed == 3U);
    CHECK(writes_ok);
}

// While REKEY_ACK is outstanding the old epoch still has room, so competing
// streams keep their turns in it instead of waiting for the new epoch.
void test_competing_streams_keep_turns_while_a_rekey_is_pending() {
    TestSession session;
    session.start_to_active();
    std::uint64_t sequence = 1U;
    auto first = open_competing_stream(session, 1U, sequence);
    auto second = open_competing_stream(session, 3U, sequence);
    grant_competing_credit(session, sequence, 1U, 16U);
    grant_competing_credit(session, sequence, 3U, 16U);
    grant_competing_credit(session, sequence, 0U, 16U);
    CHECK(session.engine->initiate_rekey().ok());
    const std::size_t before = session.carrier->sent.size();
    const std::array<std::byte, 4U> data{};
    std::size_t completed = 0U;
    bool writes_ok = true;
    auto completion = [&](Status status, std::size_t bytes) {
        writes_ok = writes_ok && status.ok() && bytes == data.size();
        ++completed;
    };
    for (int i = 0; i < 2; ++i) first->async_write(copy_bytes(data), {}, completion);
    for (int i = 0; i < 2; ++i) second->async_write(copy_bytes(data), {}, completion);
    CHECK((sent_data_streams(session, before) ==
           std::vector<std::uint32_t>{1U, 1U, 3U, 3U}));
    CHECK(completed == 4U);
    CHECK(writes_ok);
    const std::size_t sent_before_ack = session.carrier->sent.size();
    Buffer acknowledgement = rekey_payload(1U, std::byte{2});
    session.carrier->deliver(frame(
        ytp1::RecordType::RekeyAck, 0U, acknowledgement.bytes()));
    CHECK(session.engine->state() == SessionState::Active);
    CHECK(session.carrier->sent.size() == sent_before_ack);
}

void test_stop_retains_engine_through_owner_releasing_callbacks() {
    for (const bool active : {false, true}) {
        TestSession session;
        const std::weak_ptr<SessionEngine> lifetime = session.engine;
        int completed = 0;
        bool alive_during_callback = false;
        auto release_owner = [&] {
            ++completed;
            session.engine.reset();
            alive_during_callback = !lifetime.expired();
        };
        if (active) {
            session.start_to_active();
            session.open_peer_stream();
            session.handler->responder->async_read({},
                [&](Result<ReceivedRecord> result) {
                    CHECK(!result.ok());
                    release_owner();
                });
        } else {
            session.engine->async_start([&](Status status) {
                CHECK(!status.ok());
                release_owner();
            });
        }
        session.engine->stop();
        CHECK(completed == 1);
        CHECK(alive_during_callback);
        CHECK(lifetime.expired());
    }
}

void test_pending_read_settled_after_allocation_failure() {
    TestSession session;
    session.start_to_active();
    session.open_peer_stream();

    constexpr std::size_t kFailurePayloadBytes = 4093U;
    const std::vector<std::byte> payload(
        kFailurePayloadBytes, std::byte{0x5a});
    Buffer wire = protected_wire(
        0U, 2U, frame(ytp1::RecordType::Data, 1U, payload));

    int completions = 0;
    StatusCode completion_code = StatusCode::Ok;
    session.handler->responder->async_read(
        {}, [&completions, &completion_code](
                Result<ReceivedRecord> result) {
            CHECK(!result.ok());
            completion_code = result.status().code();
            ++completions;
        });

    test_allocation_failure::fail_once_for_size(kFailurePayloadBytes);
    session.carrier->deliver(std::move(wire));
    CHECK(!test_allocation_failure::armed());
    CHECK(session.engine->state() == SessionState::Failed);
    CHECK(completions == 1);
    CHECK(completion_code == StatusCode::ResourceExhausted);

    session.engine->stop();
    CHECK(completions == 1);
}

void test_stream_registration_allocation_failures() {
    const std::array<std::byte, 4U> data{};
    for (const bool sustained : {false, true}) {
        for (const bool writing : {false, true}) {
            bool completed_sweep = false;
            std::size_t failures = 0U;
            for (std::size_t nth = 1U; nth <= 32U; ++nth) {
                SessionLimits limits;
                limits.max_stream_queued_bytes = data.size();
                TestSession session(true, false, limits);
                session.start_to_active();
                session.open_peer_stream();
                CancellationSource cancellation;
                Buffer payload = copy_bytes(data);
                int completions = 0;
                StatusCode code = StatusCode::Ok;
                std::size_t transferred = 99U;
                StreamResponder::ReadCompletion read = [&](auto result) {
                    ++completions;
                    code = result.status().code();
                };
                StreamResponder::WriteCompletion write =
                    [&](Status status, std::size_t bytes) {
                        ++completions;
                        code = status.code();
                        transferred = bytes;
                    };
                bool fired = false;
                {
                    test_allocation_failure::Scope failure(nth, sustained);
                    if (writing) {
                        session.handler->responder->async_write(
                            std::move(payload), cancellation.token(),
                            std::move(write));
                    } else {
                        session.handler->responder->async_read(
                            cancellation.token(), std::move(read));
                    }
                    fired = failure.fired();
                }
                CHECK(completions == (fired ? 1 : 0));
                if (fired) CHECK(code == StatusCode::ResourceExhausted);
                CHECK(cancellation.cancel());
                CHECK(completions == 1);
                CHECK(code == (fired ? StatusCode::ResourceExhausted
                                     : StatusCode::Cancelled));
                if (writing) CHECK(transferred == 0U);
                CHECK(session.engine->state() == SessionState::Active);

                // The failed registration must release the read slot or the
                // entire write reservation before calling application code.
                int replacement = 0;
                bool replacement_ok = false;
                if (writing) {
                    session.handler->responder->async_write(
                        copy_bytes(data), {},
                        [&](Status status, std::size_t bytes) {
                            ++replacement;
                            replacement_ok =
                                status.ok() && bytes == data.size();
                        });
                    session.carrier->deliver(protected_wire(
                        0U, 2U,
                        credit_frame(ytp1::RecordType::ConnectionCredit, 0U,
                                     data.size())));
                    session.carrier->deliver(protected_wire(
                        0U, 3U,
                        credit_frame(ytp1::RecordType::StreamCredit, 1U,
                                     data.size())));
                } else {
                    session.handler->responder->async_read(
                        {}, [&](auto result) {
                            ++replacement;
                            replacement_ok =
                                result.ok() &&
                                result.value().payload().size() == data.size();
                        });
                    session.carrier->deliver(protected_wire(
                        0U, 2U, frame(ytp1::RecordType::Data, 1U, data)));
                }
                CHECK(replacement == 1 && replacement_ok);
                session.engine->stop();
                CHECK(completions == 1 && replacement == 1);
                if (!fired) {
                    completed_sweep = true;
                    break;
                }
                ++failures;
            }
            CHECK(completed_sweep && failures != 0U);
        }
    }
}

void test_stream_cancellation_under_allocation_failure() {
    const std::array<std::byte, 4U> data{};
    for (const bool sustained : {false, true}) {
        for (std::size_t nth = 1U; nth <= 4U; ++nth) {
            TestSession session;
            session.start_to_active();
            session.open_peer_stream();
            CancellationSource cancellation;
            std::array<int, 2U> completions{};
            std::array<StatusCode, 2U> codes{};
            std::size_t transferred = 99U;
            session.handler->responder->async_read(
                cancellation.token(), [&](auto result) {
                    ++completions[0];
                    codes[0] = result.status().code();
                });
            session.handler->responder->async_write(
                copy_bytes(data), cancellation.token(),
                [&](Status status, std::size_t bytes) {
                    ++completions[1];
                    codes[1] = status.code();
                    transferred = bytes;
                });
            bool cancelled = false;
            {
                test_allocation_failure::Scope failure(nth, sustained);
                cancelled = cancellation.cancel();
            }
            CHECK(cancelled);
            CHECK((completions == std::array<int, 2U>{1, 1}));
            CHECK(codes[0] == StatusCode::Cancelled &&
                  codes[1] == StatusCode::Cancelled);
            CHECK(transferred == 0U);
            CHECK(session.engine->state() == SessionState::Active);
            CHECK(!cancellation.cancel());
            session.engine->stop();
            CHECK((completions == std::array<int, 2U>{1, 1}));
        }
    }
}

void test_live_write_publication_allocation_failures() {
    const std::array<std::byte, 4U> data{};
    for (const bool sustained : {false, true}) {
        bool completed_sweep = false;
        std::size_t recoverable_failures = 0U;
        std::size_t terminal_failures = 0U;
        for (std::size_t nth = 1U; nth <= 64U; ++nth) {
            SessionLimits limits;
            limits.max_stream_queued_bytes = data.size();
            TestSession session(true, false, limits);
            session.start_to_active();
            session.open_peer_stream();
            session.carrier->deliver(
                protected_wire(0U, 2U,
                               credit_frame(ytp1::RecordType::ConnectionCredit,
                                            0U, data.size())));
            session.carrier->deliver(protected_wire(
                0U, 3U,
                credit_frame(ytp1::RecordType::StreamCredit, 1U, data.size())));
            session.carrier->sent.reserve(32U);
            session.trace->sealed.reserve(32U);
            const std::size_t sent_before = session.carrier->sent.size();
            Buffer payload = copy_bytes(data);
            int completions = 0;
            int closed = 0;
            bool notice_after_write = false;
            bool closed_before_completion = false;
            SessionState completion_state = SessionState::Created;
            StatusCode code = StatusCode::Ok;
            std::size_t transferred = 99U;
            StreamResponder::WriteCompletion completion =
                [&](Status status, std::size_t bytes) {
                    ++completions;
                    closed_before_completion = closed != 0;
                    completion_state = session.engine->state();
                    code = status.code();
                    transferred = bytes;
                };
            CHECK(session.engine
                      ->notify_when_closed([&](Status) {
                          ++closed;
                          notice_after_write = completions == 1;
                      })
                      .ok());
            bool fired = false;
            {
                test_allocation_failure::Scope failure(nth, sustained);
                session.handler->responder->async_write(std::move(payload), {},
                                                        std::move(completion));
                fired = failure.fired();
            }
            CHECK(completions == 1);
            CHECK(!closed_before_completion);
            if (!fired) {
                CHECK(code == StatusCode::Ok && transferred == data.size());
                completed_sweep = true;
            } else if (session.engine->state() == SessionState::Active) {
                CHECK(code == StatusCode::ResourceExhausted &&
                      transferred == 0U);
                CHECK(session.carrier->sent.size() == sent_before);
                ++recoverable_failures;
                int replacement = 0;
                bool replacement_ok = false;
                // No new credit: rejection before publication must return
                // both reservations and leave the publisher able to run.
                session.handler->responder->async_write(
                    copy_bytes(data), {},
                    [&](Status status, std::size_t bytes) {
                        ++replacement;
                        replacement_ok = status.ok() && bytes == data.size();
                    });
                CHECK(replacement == 1 && replacement_ok);
                CHECK(session.handler->responder->shutdown_write().ok());
                CHECK(session.carrier->sent.size() == sent_before + 2U);
                CHECK(
                    protected_record_type(session.carrier->sent[sent_before]) ==
                    ytp1::RecordType::Data);
                CHECK(protected_record_type(
                          session.carrier->sent[sent_before + 1U]) ==
                      ytp1::RecordType::Close);
            } else {
                CHECK(session.engine->state() == SessionState::Failed);
                CHECK(completion_state == SessionState::Failed);
                CHECK(code != StatusCode::Ok && transferred == 0U);
                CHECK(session.trace->cancelled && session.carrier->closed);
                CHECK(closed == 1 && notice_after_write);
                ++terminal_failures;
            }
            session.engine->stop();
            CHECK(completions == 1);
            CHECK(closed == 1 && notice_after_write);
            if (!fired) break;
        }
        CHECK(completed_sweep);
        CHECK(recoverable_failures != 0U && terminal_failures != 0U);
    }
}

void test_queue_refusal_survives_diagnostic_allocation_failure() {
    for (const bool fail_diagnostic : {false, true}) {
        SessionLimits limits;
        limits.max_security_overhead = 0U;
        const std::size_t control_reserve = 2U * (ytp1::kFrameHeaderSize + 4U) +
                                            16U + ytp1::kRekeyInitMessageBytes +
                                            ytp1::kRekeyAckMessageBytes;
        constexpr std::size_t kOrdinaryBudget = 512U;
        constexpr std::size_t kPayloadBytes = 32U;
        constexpr std::size_t kWireOverhead = ytp1::kFrameHeaderSize + 16U;
        constexpr std::size_t kHeldPayloadBytes =
            kOrdinaryBudget - kWireOverhead - kPayloadBytes;
        limits.max_queued_bytes = control_reserve + kOrdinaryBudget +
                                  ytp1::kFrameHeaderSize +
                                  kProtectedEnvelopeBytes + 4U;
        limits.max_stream_queued_bytes = kOrdinaryBudget;
        fit_receive_windows(limits);
        TestSession session(true, false, limits);
        session.start_to_active();
        session.open_peer_stream();
        std::uint64_t sequence = 2U;
        grant_competing_credit(session, sequence, 0U,
                               kHeldPayloadBytes + 2U * kPayloadBytes);
        grant_competing_credit(session, sequence, 1U,
                               kHeldPayloadBytes + 2U * kPayloadBytes);
        session.carrier->hold_sends = true;
        int held_completions = 0;
        bool held_ok = false;
        session.handler->responder->async_write(
            require(Buffer::allocate(kHeldPayloadBytes, kHeldPayloadBytes)), {},
            [&](Status status, std::size_t bytes) {
                ++held_completions;
                held_ok = status.ok() && bytes == kHeldPayloadBytes;
            });
        CHECK(held_completions == 0);
        const auto sealed_before = session.trace->sealed.size();
        const auto token_before = session.trace->sealed.back();
        // The payload fits the budget, but its wire overhead does not until
        // the held send completes, so the write waits.
        int waited = 0;
        bool waited_ok = false;
        session.handler->responder->async_write(
            require(Buffer::allocate(kPayloadBytes, kPayloadBytes)), {},
            [&](Status status, std::size_t bytes) {
                ++waited;
                waited_ok = status.ok() && bytes == kPayloadBytes;
            });
        CHECK(waited == 0);
        auto payload = require(Buffer::allocate(kPayloadBytes, kPayloadBytes));
        int refused = 0;
        bool refusal_ok = false;
        bool empty_diagnostic = false;
        StreamResponder::WriteCompletion completion = [&](Status status,
                                                          std::size_t bytes) {
            ++refused;
            refusal_ok =
                status.code() == StatusCode::ResourceExhausted && bytes == 0U;
            empty_diagnostic = status.message().empty();
        };
        // Only one write per stream may wait. Refusing the next consumes
        // neither a token nor credit.
        if (fail_diagnostic) {
            constexpr std::string_view kRefusal = "stream write queue is full";
            test_allocation_failure::fail_once_for_size(
                test_allocation_failure::string_allocation(kRefusal.size()));
        }
        session.handler->responder->async_write(std::move(payload), {},
                                                std::move(completion));
        CHECK(!test_allocation_failure::armed());
        CHECK(refused == 1 && refusal_ok);
        CHECK(empty_diagnostic == fail_diagnostic);
        CHECK(session.engine->state() == SessionState::Active);
        CHECK(held_completions == 0);
        CHECK(session.trace->sealed.size() == sealed_before);

        session.carrier->hold_sends = false;
        session.carrier->complete_send();
        CHECK(held_completions == 1 && held_ok);
        CHECK(waited == 1 && waited_ok);
        int replacement = 0;
        bool replacement_ok = false;
        session.handler->responder->async_write(
            require(Buffer::allocate(kPayloadBytes, kPayloadBytes)), {},
            [&](Status status, std::size_t bytes) {
                ++replacement;
                replacement_ok = status.ok() && bytes == kPayloadBytes;
            });
        CHECK(replacement == 1 && replacement_ok);
        CHECK((session.trace->sealed.back() ==
               RecordKeyToken{token_before.epoch, token_before.sequence + 2U}));
        CHECK(session.engine->traffic().payload_bytes_sent ==
              kHeldPayloadBytes + 2U * kPayloadBytes);
        session.engine->stop();
        CHECK(refused == 1 && held_completions == 1 && replacement == 1);
        CHECK(waited == 1);
    }
}

void test_live_write_inline_completion_reentry() {
    const std::array<std::byte, 4U> data{};
    for (const bool stop_in_completion : {false, true}) {
        TestSession session;
        session.start_to_active();
        session.open_peer_stream();
        session.carrier->deliver(protected_wire(
            0U, 2U,
            credit_frame(ytp1::RecordType::ConnectionCredit, 0U, data.size())));
        session.carrier->deliver(protected_wire(
            0U, 3U,
            credit_frame(ytp1::RecordType::StreamCredit, 1U, data.size())));
        const std::size_t sent_before = session.carrier->sent.size();
        const std::weak_ptr<SessionEngine> lifetime = session.engine;
        int completions = 0;
        bool completion_ok = false;
        bool shutdown_ok = false;
        bool fin_waited = false;
        bool alive_in_completion = false;
        bool callback_finished = false;
        int closed = 0;
        bool notice_after_callback = false;
        CHECK(session.engine
                  ->notify_when_closed([&](Status) {
                      ++closed;
                      notice_after_callback =
                          callback_finished && completions == 1;
                  })
                  .ok());
        session.handler->responder->async_write(
            copy_bytes(data), {}, [&](Status status, std::size_t bytes) {
                ++completions;
                completion_ok = status.ok() && bytes == data.size();
                shutdown_ok = session.handler->responder->shutdown_write().ok();
                fin_waited = session.carrier->sent.size() == sent_before + 1U;
                if (stop_in_completion) {
                    session.engine->stop();
                    session.engine.reset();
                }
                alive_in_completion = !lifetime.expired();
                callback_finished = true;
            });
        CHECK(completions == 1 && completion_ok && shutdown_ok && fin_waited);
        CHECK(alive_in_completion);
        if (stop_in_completion) {
            CHECK(lifetime.expired() && session.trace->cancelled);
        } else {
            CHECK(session.carrier->sent.size() == sent_before + 2U);
            CHECK(protected_record_type(session.carrier->sent[sent_before]) ==
                  ytp1::RecordType::Data);
            CHECK(protected_record_type(
                      session.carrier->sent[sent_before + 1U]) ==
                  ytp1::RecordType::Close);
            session.engine->stop();
        }
        CHECK(completions == 1);
        CHECK(closed == 1 && notice_after_callback);
    }
}

void test_terminal_responder_allocation_failures() {
    const std::array<std::byte, 4U> data{};
    for (const bool sustained : {false, true}) {
        for (const bool expired : {false, true}) {
            TestSession session;
            session.start_to_active();
            session.open_peer_stream();
            session.engine->stop();
            if (expired) session.engine.reset();
            CancellationSource cancellation;
            cancellation.cancel();
            // A canceled token reaches the expired-owner fallback in read.
            const auto token =
                expired ? cancellation.token() : CancellationToken{};
            Buffer payload = copy_bytes(data);
            std::array<int, 2U> completions{};
            std::array<StatusCode, 2U> codes{};
            std::size_t transferred = 99U;
            StreamResponder::ReadCompletion read = [&](auto result) {
                ++completions[0];
                codes[0] = result.status().code();
            };
            StreamResponder::WriteCompletion write = [&](Status status,
                                                         std::size_t bytes) {
                ++completions[1];
                codes[1] = status.code();
                transferred = bytes;
            };
            StatusCode shutdown_code = StatusCode::Ok;
            {
                test_allocation_failure::Scope failure(1U, sustained);
                session.handler->responder->async_read(token, std::move(read));
            }
            {
                test_allocation_failure::Scope failure(1U, sustained);
                session.handler->responder->async_write(std::move(payload), {},
                                                        std::move(write));
            }
            {
                test_allocation_failure::Scope failure(1U, sustained);
                shutdown_code =
                    session.handler->responder->shutdown_write().code();
            }
            CHECK((completions == std::array<int, 2U>{1, 1}));
            CHECK(codes[0] == StatusCode::Closed &&
                  codes[1] == StatusCode::Closed);
            CHECK(transferred == 0U && shutdown_code == StatusCode::Closed);
        }
    }
}

void test_carrier_failure_settles_write_before_close_notice() {
    const std::array<std::byte, 4U> data{};
    for (const bool sustained : {false, true}) {
        TestSession session;
        session.start_to_active();
        session.open_peer_stream();
        session.carrier->deliver(protected_wire(
            0U, 2U,
            credit_frame(ytp1::RecordType::ConnectionCredit, 0U, data.size())));
        session.carrier->deliver(protected_wire(
            0U, 3U,
            credit_frame(ytp1::RecordType::StreamCredit, 1U, data.size())));
        session.carrier->hold_sends = true;
        int writes = 0;
        int reentries = 0;
        int notices = 0;
        bool failed_before_callback = false;
        bool callback_finished = false;
        bool notice_after_callback = false;
        StatusCode write_code = StatusCode::Ok;
        StatusCode reentry_code = StatusCode::Ok;
        StatusCode notice_code = StatusCode::Ok;
        std::size_t transferred = 99U;
        Buffer reentry_payload = copy_bytes(data);
        StreamResponder::WriteCompletion reentry = [&](Status status,
                                                       std::size_t) {
            ++reentries;
            reentry_code = status.code();
        };
        CHECK(session.engine
                  ->notify_when_closed([&](Status status) {
                      ++notices;
                      notice_code = status.code();
                      notice_after_callback =
                          callback_finished && writes == 1 && reentries == 1;
                  })
                  .ok());
        session.handler->responder->async_write(
            copy_bytes(data), {}, [&](Status status, std::size_t bytes) {
                ++writes;
                write_code = status.code();
                transferred = bytes;
                failed_before_callback =
                    session.engine->state() == SessionState::Failed;
                session.handler->responder->async_write(
                    std::move(reentry_payload), {}, std::move(reentry));
                callback_finished = true;
            });
        CHECK(writes == 0 && notices == 0);
        Status reason(StatusCode::Internal, std::string(512U, 'x'));
        {
            test_allocation_failure::Scope failure(1U, sustained);
            session.carrier->complete_send(std::move(reason));
        }
        CHECK(writes == 1 && write_code == StatusCode::Internal &&
              transferred == 0U);
        CHECK(failed_before_callback);
        CHECK(reentries == 1 && reentry_code == StatusCode::Closed);
        CHECK(notices == 1 && notice_code == StatusCode::Internal &&
              notice_after_callback);
        session.engine->stop();
        CHECK(writes == 1 && reentries == 1 && notices == 1);
    }
}

void test_session_closed_notification() {
    for (const bool register_during_stop : {false, true}) {
        TestSession session;
        session.start_to_active();
        session.open_peer_stream();
        int reads = 0;
        int notices = 0;
        bool settled_before_notice = false;
        const std::weak_ptr<SessionEngine> lifetime = session.engine;
        auto observe = [&] {
            CHECK(session.engine->notify_when_closed([&](Status reason) {
                ++notices;
                settled_before_notice = reads == 1 && session.trace->cancelled;
                CHECK(reason.code() == StatusCode::Cancelled);
                CHECK(session.engine->state() == SessionState::Closed);
                session.engine->stop();
                session.engine.reset();
                CHECK(!lifetime.expired());
                throw std::runtime_error("observer exception must be contained");
            }).ok());
        };
        CHECK(session.engine->notify_when_closed({}).code() == StatusCode::InvalidArgument);
        if (!register_during_stop) observe();
        session.handler->responder->async_read({}, [&](auto result) {
            CHECK(!result.ok());
            if (register_during_stop) observe();
            CHECK(notices == 0); // Terminal state alone is not completed teardown.
            CHECK(session.engine->notify_when_closed([](Status) {}).code() == StatusCode::AlreadyExists);
            ++reads;
        });
        session.engine->stop();
        CHECK(notices == 1 && settled_before_notice);
        CHECK(lifetime.expired());
    }
    TestSession late;
    late.engine->stop(Status(StatusCode::Closed));
    int notices = 0;
    CHECK(late.engine->notify_when_closed([&](Status reason) {
        CHECK(reason.code() == StatusCode::Closed);
        ++notices;
    }).ok());
    CHECK(notices == 1);
    CHECK(late.engine->notify_when_closed([](Status) {}).code() == StatusCode::AlreadyExists);
    late.engine->stop();
    CHECK(notices == 1);

    TestSession failed;
    int failure_notices = 0;
    CHECK(failed.engine->notify_when_closed([&](Status reason) {
        CHECK(!reason.ok() && failed.engine->state() == SessionState::Failed);
        ++failure_notices;
    }).ok());
    failed.start_to_active();
    const std::array<std::byte, 1> malformed{std::byte{255}};
    failed.carrier->deliver(copy_bytes(malformed));
    CHECK(failure_notices == 1);
    failed.engine->stop();
    CHECK(failure_notices == 1);
}

void test_stop_and_destruction_under_allocation_failure() {
    for (const bool sustained : {false, true}) {
        for (const bool last_owner : {false, true}) {
            TestSession session;
            session.start_to_active();
            session.open_peer_stream();
            int reads = 0;
            int writes = 0;
            StatusCode read_code = StatusCode::Ok;
            StatusCode write_code = StatusCode::Ok;
            std::size_t write_bytes = 99U;
            int closed = 0;
            bool settled_before_notice = false;
            CHECK(session.engine->notify_when_closed([&](Status status) {
                ++closed;
                settled_before_notice = reads == 1 && writes == 2 &&
                    status.code() == (last_owner ? StatusCode::Closed : StatusCode::Cancelled);
            }).ok());
            session.handler->responder->async_read({}, [&](auto result) {
                ++reads;
                read_code = result.status().code();
            });
            const std::array<std::byte, 4> payload{};
            for (int count = 0; count < 2; ++count) {
                session.handler->responder->async_write(
                    copy_bytes(payload), {}, [&](Status status, std::size_t bytes) {
                        ++writes;
                        write_code = status.code();
                        write_bytes = bytes;
                        // Re-entry must observe terminal state and cannot take
                        // another completion from the drain in progress.
                        if (session.engine) session.engine->stop();
                    });
            }
            CHECK(reads == 0);
            CHECK(writes == 0);
            Status reason(StatusCode::Cancelled, std::string(512U, 'x'));
            {
                test_allocation_failure::Scope failure(1U, sustained);
                if (sustained) {
                    test_allocation_failure::fail_all.store(
                        true, std::memory_order_relaxed);
                }
                if (last_owner) {
                    session.engine.reset();
                } else {
                    session.engine->stop(std::move(reason));
                    CHECK(session.engine->state() == SessionState::Closed);
                    session.engine.reset();
                }
            }
            const auto expected = last_owner ? StatusCode::Closed
                                             : StatusCode::Cancelled;
            CHECK(reads == 1);
            CHECK(closed == 1 && settled_before_notice);
            CHECK(writes == 2);
            CHECK(read_code == expected);
            CHECK(write_code == expected);
            CHECK(write_bytes == 0U);
            CHECK(session.trace->cancelled);
        }
    }
}

void test_start_completion_survives_long_failure_status() {
    for (const bool sustained : {false, true}) {
        TestSession session;
        int completions = 0;
        StatusCode code = StatusCode::Ok;
        session.engine->async_start([&](Status status) {
            ++completions;
            code = status.code();
        });
        CHECK(completions == 0);
        Status reason(StatusCode::Closed, std::string(512U, 'x'));
        {
            test_allocation_failure::Scope failure(1U, sustained);
            session.engine->stop(std::move(reason));
            session.engine.reset();
        }
        CHECK(completions == 1);
        CHECK(code == StatusCode::Closed);
        CHECK(session.trace->cancelled);
    }
}

void test_stream_cleanup_under_allocation_failure() {
    for (const bool sustained : {false, true}) {
        for (const bool return_credit : {false, true}) {
            // A stream window of one frame returns credit on every release,
            // so the release below must allocate a credit record.
            SessionLimits limits;
            limits.initial_stream_credit = 64U * 1024U;
            TestSession session(true, false, limits);
            session.start_to_active();
            session.open_peer_stream();
            std::optional<ReceivedRecord> retained;
            if (return_credit) {
                session.handler->responder->async_read({}, [&](auto result) {
                    CHECK(result.ok());
                    retained.emplace(std::move(result).take_value());
                });
                const std::array<std::byte, 4U> payload{};
                session.carrier->deliver(protected_wire(
                    0U, 2U, frame(ytp1::RecordType::Data, 1U, payload)));
                CHECK(retained.has_value());
            }
            int completions = 0;
            StatusCode code = StatusCode::Ok;
            session.handler->responder->async_read({}, [&](auto result) {
                ++completions;
                code = result.status().code();
            });
            {
                test_allocation_failure::Scope failure(1U, sustained);
                if (return_credit) {
                    retained.reset();
                } else {
                    session.handler->responder->close(Status(StatusCode::Cancelled));
                }
            }
            CHECK(completions == 1);
            CHECK(code == (return_credit ? StatusCode::ResourceExhausted
                                         : StatusCode::Cancelled));
            CHECK(session.engine->state() == SessionState::Failed);
            CHECK(session.trace->cancelled);
            CHECK(session.carrier->closed);
        }
    }
}

void test_stop_drains_active_queued_and_rekey_deferred_writes() {
    for (const bool sustained : {false, true}) {
        TestSession session;
        session.start_to_active();
        session.open_peer_stream();
        session.carrier->deliver(protected_wire(
            0U, 2U, credit_frame(ytp1::RecordType::ConnectionCredit, 0U, 16U)));
        session.carrier->deliver(protected_wire(
            0U, 3U, credit_frame(ytp1::RecordType::StreamCredit, 1U, 16U)));
        session.carrier->hold_sends = true;
        std::array<int, 3U> completions{};
        std::array<StatusCode, 3U> codes{};
        const std::array<std::byte, 4U> payload{};
        for (std::size_t i = 0U; i < completions.size(); ++i) {
            if (i == 2U) {
                expire_outbound_epoch();
                CHECK(session.engine->initiate_rekey().ok());
            }
            session.handler->responder->async_write(
                copy_bytes(payload), {}, [&, i](Status status, std::size_t bytes) {
                    ++completions[i];
                    codes[i] = status.code();
                    CHECK(bytes == 0U);
                });
        }
        CHECK((completions == std::array<int, 3U>{0, 0, 0}));
        Status reason(StatusCode::Cancelled, std::string(512U, 'x'));
        {
            test_allocation_failure::Scope failure(1U, sustained);
            session.engine->stop(std::move(reason));
        }
        CHECK((completions == std::array<int, 3U>{1, 1, 1}));
        for (const auto code : codes) CHECK(code == StatusCode::Cancelled);
        CHECK(session.carrier->closed);
        CHECK(session.trace->cancelled);
    }
}

void test_peer_stream_construction_allocation_failures() {
    for (const bool sustained : {false, true}) {
        bool completed_sweep = false;
        std::size_t failures = 0U;
        for (std::size_t nth = 1U; nth <= 128U; ++nth) {
            TestSession session;
            session.start_to_active();
            auto encoded = ytp1::EncodeOpen(
                {ytp1::ServiceKind::ByteStream, "echo", {}});
            CHECK(encoded.ok());
            Buffer open = protected_wire(0U, 1U, frame(
                ytp1::RecordType::Open, 1U,
                {reinterpret_cast<const std::byte*>(encoded.value->data()),
                 encoded.value->size()}));
            bool fired = false;
            SessionState after_delivery = SessionState::Created;
            {
                test_allocation_failure::Scope failure(nth, sustained);
                session.carrier->deliver(std::move(open));
                fired = failure.fired();
                after_delivery = session.engine->state();
                if (fired) session.engine->stop();
            }
            if (!fired) {
                CHECK(session.engine->state() == SessionState::Active);
                CHECK(session.handler->opened == 1);
                completed_sweep = true;
                break;
            }
            // Before a one-use record token is consumed, a failed handler
            // acceptance can be refused without terminating the session.
            CHECK(after_delivery == SessionState::Failed ||
                  (after_delivery == SessionState::Active &&
                   protected_record_type(session.carrier->sent.back()) ==
                       ytp1::RecordType::Close));
            CHECK(session.trace->cancelled);
            CHECK(session.carrier->closed);
            ++failures;
        }
        CHECK(completed_sweep);
        CHECK(failures >= 10U);
    }
}

void test_outer_channel_identity_and_exporter_boundary() {
    TestSession missing_exporter(false);
    missing_exporter.engine->async_start(
        [&missing_exporter](Status status) {
            ++missing_exporter.start_completions;
            missing_exporter.start_status = std::move(status);
        });
    CHECK(missing_exporter.start_completions == 1);
    CHECK(missing_exporter.start_status.code() ==
          StatusCode::ProviderMismatch);
    CHECK(missing_exporter.trace->initialized == 0);
    CHECK(missing_exporter.trace->cancelled);
    CHECK(missing_exporter.carrier->closed);
    CHECK(missing_exporter.engine->state() == SessionState::Failed);
}

void test_transport_instance_provenance() {
    auto trace = std::make_shared<SecurityTrace>();
    auto factory = std::make_shared<FakeSecurityFactory>(trace);
    auto handler = std::make_shared<EchoHandler>();

    auto wrong_carrier = SessionEngine::create(
        graph(factory, handler),
        std::make_unique<FakeCarrier>(
            true, "wrong.carrier", "test.tls"));
    CHECK(!wrong_carrier.ok());
    CHECK(wrong_carrier.status().code() == StatusCode::ProviderMismatch);

    auto wrong_secure_channel = SessionEngine::create(
        graph(factory, handler),
        std::make_unique<FakeCarrier>(
            true, "test.carrier", "wrong.tls"));
    CHECK(!wrong_secure_channel.ok());
    CHECK(wrong_secure_channel.status().code() ==
          StatusCode::ProviderMismatch);
}

void test_rekey_resource_limit_contract() {
    auto trace = std::make_shared<SecurityTrace>();
    auto factory = std::make_shared<FakeSecurityFactory>(trace);
    auto handler = std::make_shared<EchoHandler>();

    SessionLimits supported;
    supported.max_concurrent_rekeys = 4U;
    auto supported_carrier = std::make_unique<FakeCarrier>();
    CHECK(SessionEngine::create(
              graph(factory, handler), std::move(supported_carrier),
              supported).ok());

    SessionLimits excessive;
    excessive.max_concurrent_rekeys =
        kMaxSessionConcurrentRekeys + 1U;
    auto excessive_carrier = std::make_unique<FakeCarrier>();
    auto rejected = SessionEngine::create(
        graph(factory, handler), std::move(excessive_carrier), excessive);
    CHECK(!rejected.ok());
    CHECK(rejected.status().code() == StatusCode::InvalidArgument);

    for (const auto invalid : {0U, 1U}) {
        SessionLimits limits;
        limits.max_concurrent_rekeys = invalid;
        CHECK(validate_session_limits(limits).code() ==
              StatusCode::InvalidArgument);
    }
    SessionLimits small_frame;
    small_frame.max_frame_payload = ytp1::kRekeyInitMessageBytes + 3U;
    small_frame.max_packet_size = small_frame.max_frame_payload;
    CHECK(validate_session_limits(small_frame).code() ==
          StatusCode::InvalidArgument);
    ++small_frame.max_frame_payload;
    CHECK(validate_session_limits(small_frame).ok());
    SessionLimits small_message;
    small_message.max_rekey_payload = ytp1::kRekeyInitMessageBytes - 1U;
    CHECK(validate_session_limits(small_message).code() ==
          StatusCode::InvalidArgument);
    ++small_message.max_rekey_payload;
    CHECK(validate_session_limits(small_message).ok());
    SessionLimits no_crossed_controls;
    no_crossed_controls.max_control_messages = 2U;
    CHECK(validate_session_limits(no_crossed_controls).code() ==
          StatusCode::InvalidArgument);
}

std::size_t sent_epoch_payload_bytes(const FakeCarrier& carrier) {
    std::size_t total = 0U;
    for (const auto& wire : carrier.sent) {
        if (wire.bytes()[1] != std::byte{0}) continue;
        const auto record = protected_record(wire);
        if (record.header.type != ytp1::RecordType::RekeyInit) {
            total += record.payload.size();
        }
    }
    return total;
}

// The rotation starts once half the epoch's records are used, and replies
// keep going out in the old epoch until its record limit. The next reply
// waits for REKEY_ACK and leaves in the new epoch after a crossed rotation.
void test_automatic_rekey_record_limit_and_crossed_rotation() {
    TestSession session;
    session.start_to_active();
    const std::array<std::byte, 8> ping{};
    const std::uint64_t limit =
        ytp1::EpochRecordLimit(ytp1::kMinEpochPayloadBytes);
    const auto initial_records = session.trace->sealed.size();
    std::uint64_t sequence = 1U;
    while (sequence <= limit - initial_records) {
        session.carrier->deliver(protected_wire(
            0U, sequence++, frame(ytp1::RecordType::Ping, 0U, ping)));
    }
    // Every reply fit the old epoch, and INIT went out halfway through.
    CHECK(session.trace->sealed.size() == limit + 1U);
    CHECK(session.trace->rekey_begun == std::vector<std::uint32_t>{1U});
    std::size_t inits = 0U;
    for (const auto& token : session.trace->sealed) CHECK(token.epoch == 0U);
    for (const auto& wire : session.carrier->sent) {
        if (wire.bytes()[1] == std::byte{0} &&
            protected_record_type(wire) == ytp1::RecordType::RekeyInit) {
            ++inits;
        }
    }
    CHECK(inits == 1U);

    // The old epoch is full, so the next reply waits for the ACK.
    session.carrier->deliver(protected_wire(
        0U, sequence++, frame(ytp1::RecordType::Ping, 0U, ping)));
    CHECK(session.engine->state() == SessionState::Active);
    CHECK(session.trace->sealed.size() == limit + 1U);
    const auto peer_init = rekey_payload(1U, std::byte{1});
    session.carrier->deliver(protected_wire(
        0U, sequence++,
        frame(ytp1::RecordType::RekeyInit, 0U, peer_init.bytes())));
    CHECK(session.engine->state() == SessionState::Active);
    CHECK(raw_record(session.carrier->sent.back()).header.type ==
          ytp1::RecordType::RekeyAck);
    const auto peer_ack = rekey_payload(1U, std::byte{2});
    session.carrier->deliver(frame(
        ytp1::RecordType::RekeyAck, 0U, peer_ack.bytes()));
    CHECK(session.engine->state() == SessionState::Active);
    CHECK((session.trace->sealed.back() == RecordKeyToken{1U, limit + 1U}));
    CHECK(protected_record_type(session.carrier->sent.back()) ==
          ytp1::RecordType::Pong);
    session.carrier->deliver(protected_wire(
        1U, sequence++, frame(ytp1::RecordType::Ping, 0U, ping)));
    CHECK(session.engine->state() == SessionState::Active);
    CHECK((session.trace->sealed.back() == RecordKeyToken{1U, limit + 2U}));
    CHECK(session.trace->rekey_begun.size() == 1U);
}

// After the peer's REKEY_INIT its old epoch stays open, still bounded by its
// own limits, until the peer's first record of the new epoch. An old-epoch
// record after that is refused, and so is an INIT in the epoch it replaces.
void test_peer_epoch_stays_open_until_its_first_new_record() {
    for (const bool late_old_record : {false, true}) {
        TestSession session;
        session.start_to_active();
        const std::array<std::byte, 8> ping{};
        std::uint64_t sequence = 1U;
        const auto peer_init = rekey_payload(1U, std::byte{1});
        const auto sent_before_init = session.carrier->sent.size();
        session.carrier->deliver(protected_wire(
            0U, sequence++,
            frame(ytp1::RecordType::RekeyInit, 0U, peer_init.bytes())));
        // The ACK comes first. A slow run may age this side's epoch enough
        // for its own INIT to follow.
        CHECK(session.carrier->sent.size() > sent_before_init &&
              raw_record(session.carrier->sent[sent_before_init]).header.type ==
                  ytp1::RecordType::RekeyAck);
        // Records the peer sent before it saw the ACK.
        for (int i = 0; i < 2; ++i) {
            session.carrier->deliver(protected_wire(
                0U, sequence++, frame(ytp1::RecordType::Ping, 0U, ping)));
            CHECK(session.engine->state() == SessionState::Active);
        }
        // A second INIT for the next epoch may not travel in the old one.
        if (!late_old_record) {
            const auto early = rekey_payload(2U, std::byte{1});
            session.carrier->deliver(protected_wire(
                0U, sequence++,
                frame(ytp1::RecordType::RekeyInit, 0U, early.bytes())));
            CHECK(session.engine->state() == SessionState::Failed);
            continue;
        }
        session.carrier->deliver(protected_wire(
            1U, sequence++, frame(ytp1::RecordType::Ping, 0U, ping)));
        CHECK(session.engine->state() == SessionState::Active);
        session.carrier->deliver(protected_wire(
            0U, sequence++, frame(ytp1::RecordType::Ping, 0U, ping)));
        CHECK(session.engine->state() == SessionState::Failed);
    }
}

// A DATA record published behind a pending rekey has taken its connection
// credit. If its stream closes before the ACK, the record is dropped and
// never reaches the peer, which still counts that credit as granted, so the
// credit must come back. A soak lost one record of window per aborted round
// until the peer could no longer reach its return point.
void test_dropped_deferred_data_returns_connection_credit() {
    TestSession session;
    session.start_to_active();
    session.open_peer_stream();
    std::uint64_t sequence = 2U;
    // Fill the epoch. Its rotation starts halfway, and once the epoch is
    // full the next record waits for the ACK after it has taken its
    // connection credit. The connection credit covers exactly that data and
    // the next record.
    auto budget = ytp1::kMinEpochPayloadBytes -
                  sent_epoch_payload_bytes(*session.carrier);
    constexpr std::uint32_t kExtra = 16U;
    const auto credit = static_cast<std::uint32_t>(budget) + kExtra;
    grant_competing_credit(session, sequence, 0U, credit);
    grant_competing_credit(session, sequence, 1U, credit);
    CHECK(sent_epoch_payload_bytes(*session.carrier) ==
          ytp1::kMinEpochPayloadBytes - budget);
    while (budget != 0U) {
        const auto size = std::min<std::size_t>(budget, 64U * 1024U);
        session.handler->responder->async_write(
            require(Buffer::allocate(size, size)), {},
            [](Status status, std::size_t) { CHECK(status.ok()); });
        budget -= size;
    }
    // The rotation started halfway through, and the old epoch is now full.
    CHECK(session.trace->rekey_begun == std::vector<std::uint32_t>{1U});
    int completions = 0;
    StatusCode code = StatusCode::Ok;
    const std::array<std::byte, kExtra> payload{};
    session.handler->responder->async_write(copy_bytes(payload), {},
                                            [&](Status status, std::size_t) {
                                                code = status.code();
                                                ++completions;
                                            });
    CHECK(session.trace->rekey_begun == std::vector<std::uint32_t>{1U});
    CHECK(completions == 0);
    const std::array<std::byte, 1U> aborted{std::byte{4}};
    session.carrier->deliver(protected_wire(
        0U, sequence++, frame(ytp1::RecordType::Close, 1U, aborted)));
    const auto acknowledgement = rekey_payload(1U, std::byte{2});
    session.carrier->deliver(
        frame(ytp1::RecordType::RekeyAck, 0U, acknowledgement.bytes()));
    CHECK(completions == 1 && code == StatusCode::Closed);
    CHECK(session.engine->state() == SessionState::Active);

    // All 16 bytes of connection credit carry a write on the next stream.
    auto open = ytp1::EncodeOpen({ytp1::ServiceKind::ByteStream, "echo", {}});
    CHECK(open.ok());
    session.carrier->deliver(protected_wire(
        0U, sequence++,
        frame(ytp1::RecordType::Open, 3U,
              {reinterpret_cast<const std::byte*>(open.value->data()),
               open.value->size()})));
    CHECK(session.handler->opened == 2);
    grant_competing_credit(session, sequence, 3U, kExtra);
    const std::size_t sent_before = session.carrier->sent.size();
    session.handler->responder->async_write(copy_bytes(payload), {},
                                            [&](Status, std::size_t) {});
    CHECK((sent_data_streams(session, sent_before) ==
           std::vector<std::uint32_t>{3U}));
}

// A record that takes the epoch past half its bytes starts the rotation. At
// exactly half nothing rotates. A carrier that completes REKEY_ACK
// synchronously puts that record in the new epoch.
void test_automatic_rekey_byte_limit_and_synchronous_ack() {
    TestSession session;
    session.start_to_active();
    session.open_peer_stream();
    session.carrier->deliver(
        protected_wire(0U, 2U,
                       credit_frame(ytp1::RecordType::ConnectionCredit, 0U,
                                    2U * 1024U * 1024U)));
    session.carrier->deliver(protected_wire(
        0U, 3U,
        credit_frame(ytp1::RecordType::StreamCredit, 1U, 2U * 1024U * 1024U)));
    std::size_t completions = 0U;
    std::size_t writes = 0U;
    const auto send = [&](std::size_t size) {
        ++writes;
        session.handler->responder->async_write(
            require(Buffer::allocate(size, size)), {},
            [&, size](Status status, std::size_t bytes) {
                CHECK(status.ok());
                CHECK(bytes == size);
                ++completions;
            });
    };
    const std::size_t half = ytp1::kMinEpochPayloadBytes / 2U;
    auto budget = half - sent_epoch_payload_bytes(*session.carrier);
    while (budget != 0U) {
        const auto size = std::min<std::size_t>(budget, 64U * 1024U);
        send(size);
        budget -= size;
    }
    CHECK(completions == writes);
    CHECK(session.trace->rekey_begun.empty());
    CHECK(sent_epoch_payload_bytes(*session.carrier) == half);
    const auto last_sequence = session.trace->sealed.back().sequence;
    session.carrier->on_send = [&] {
        if (protected_record_type(session.carrier->sent.back()) !=
            ytp1::RecordType::RekeyInit)
            return;
        const auto acknowledgement = rekey_payload(1U, std::byte{2});
        session.carrier->deliver(
            frame(ytp1::RecordType::RekeyAck, 0U, acknowledgement.bytes()));
    };
    send(1U);
    CHECK(completions == writes);
    CHECK(session.engine->state() == SessionState::Active);
    CHECK(session.trace->rekey_begun == std::vector<std::uint32_t>{1U});
    CHECK(session.trace->rekey_finished == std::vector<std::uint32_t>{1U});
    CHECK((session.trace->sealed.back() ==
           RecordKeyToken{1U, last_sequence + 2U}));
    CHECK(protected_record_type(session.carrier->sent.back()) ==
          ytp1::RecordType::Data);
    CHECK(protected_record(session.carrier->sent.back()).payload.size() == 1U);
    session.carrier->on_send = {};
}

// The write that starts a rotation was admitted to a full budget, and its own
// REKEY_INIT is queued before it. The INIT must not cost it its room.
void test_rotation_keeps_the_room_of_an_admitted_write() {
    constexpr std::size_t kWriteBytes = 64U * 1024U;
    constexpr std::size_t kRecordOverhead =
        ytp1::kFrameHeaderSize + kProtectedEnvelopeBytes;
    SessionLimits limits;
    limits.max_security_overhead = 0U;
    limits.max_queued_bytes =
        2U * (ytp1::kFrameHeaderSize + 4U) + 16U +
        ytp1::kRekeyInitMessageBytes + ytp1::kRekeyAckMessageBytes +
        2U * (kWriteBytes + kRecordOverhead) + kRecordOverhead + 4U;
    limits.max_stream_queued_bytes = 2U * kWriteBytes;
    fit_receive_windows(limits);
    TestSession session(true, false, limits);
    session.trace->init_message_size = ytp1::kRekeyInitMessageBytes;
    session.start_to_active();
    session.open_peer_stream();
    std::uint64_t sequence = 2U;
    constexpr std::uint32_t kCredit = 2U * 1024U * 1024U;
    grant_competing_credit(session, sequence, 0U, kCredit);
    grant_competing_credit(session, sequence, 1U, kCredit);
    std::size_t completions = 0U;
    const auto send = [&](std::size_t size) {
        session.handler->responder->async_write(
            require(Buffer::allocate(size, size)), {},
            [&, size](Status status, std::size_t bytes) {
                CHECK(status.ok() && bytes == size);
                ++completions;
            });
    };
    // Leave the epoch one full write short of the point that rotates it.
    std::size_t writes = 0U;
    auto budget = ytp1::kMinEpochPayloadBytes / 2U -
                  sent_epoch_payload_bytes(*session.carrier) - kWriteBytes;
    while (budget != 0U) {
        const auto size = std::min<std::size_t>(budget, kWriteBytes);
        send(size);
        ++writes;
        budget -= size;
    }
    CHECK(completions == writes);
    CHECK(session.trace->rekey_begun.empty());

    session.carrier->hold_sends = true;
    send(kWriteBytes);
    send(kWriteBytes);
    CHECK(session.trace->rekey_begun == std::vector<std::uint32_t>{1U});
    CHECK(completions == writes);
    session.carrier->hold_sends = false;
    session.carrier->complete_send();
    CHECK(completions == writes + 2U);
    CHECK(session.engine->state() == SessionState::Active);
}

// An epoch that has been sending for half its lifetime starts the rotation
// and still carries the reply. Past the whole lifetime the reply waits for
// the new epoch.
void test_automatic_rekey_send_lifetime() {
    for (const bool expired : {false, true}) {
        TestSession session;
        session.start_to_active();
        const auto sent_before_wait = session.carrier->sent.size();
        const auto age =
            expired ? ytp1::kEpochSendLifetime : ytp1::kEpochSendLifetime / 2;
        std::this_thread::sleep_for(age + std::chrono::milliseconds(20));
        CHECK(session.carrier->sent.size() == sent_before_wait);
        const auto sealed_before = session.trace->sealed.size();
        const auto next_sequence = session.trace->sealed.back().sequence + 1U;
        const std::array<std::byte, 8> ping{};
        session.carrier->deliver(
            protected_wire(0U, 1U, frame(ytp1::RecordType::Ping, 0U, ping)));
        CHECK(session.engine->state() == SessionState::Active);
        CHECK(session.trace->rekey_begun == std::vector<std::uint32_t>{1U});
        // INIT, and the reply unless the epoch has expired.
        CHECK(session.trace->sealed.size() ==
              sealed_before + (expired ? 1U : 2U));
        CHECK(protected_record_type(session.carrier->sent.back()) ==
              (expired ? ytp1::RecordType::RekeyInit : ytp1::RecordType::Pong));
        const auto acknowledgement = rekey_payload(1U, std::byte{2});
        session.carrier->deliver(
            frame(ytp1::RecordType::RekeyAck, 0U, acknowledgement.bytes()));
        CHECK(session.engine->state() == SessionState::Active);
        CHECK((session.trace->sealed.back() ==
               RecordKeyToken{expired ? 1U : 0U, next_sequence + 1U}));
    }
}

// A peer's REKEY_INIT starts this direction's rotation beside the ACK once
// this epoch has sent for half its lifetime, so the answer to the peer's next
// record does not wait for a REKEY_ACK of its own. A younger epoch only
// acknowledges, and so does one whose rotation is already under way.
void test_peer_rekey_starts_an_aged_rotation() {
    for (const bool aged : {false, true}) {
        TestSession session;
        session.start_to_active();
        if (aged) {
            std::this_thread::sleep_for(ytp1::kEpochSendLifetime +
                                        std::chrono::milliseconds(20));
        }
        const auto sent_before = session.carrier->sent.size();
        const auto next_sequence = session.trace->sealed.back().sequence + 1U;
        const auto peer_init = rekey_payload(1U, std::byte{1});
        session.carrier->deliver(protected_wire(
            0U, 1U, frame(ytp1::RecordType::RekeyInit, 0U, peer_init.bytes())));
        CHECK(session.engine->state() == SessionState::Active);
        CHECK(session.carrier->sent.size() == sent_before + (aged ? 2U : 1U));
        CHECK(raw_record(session.carrier->sent[sent_before]).header.type ==
              ytp1::RecordType::RekeyAck);
        if (!aged) {
            CHECK(session.trace->rekey_begun.empty());
            continue;
        }
        CHECK(session.trace->rekey_begun == std::vector<std::uint32_t>{1U});
        CHECK(protected_record_type(session.carrier->sent.back()) ==
              ytp1::RecordType::RekeyInit);
        // The peer acknowledges this side's INIT.
        const auto ack = rekey_payload(1U, std::byte{2});
        session.carrier->deliver(
            frame(ytp1::RecordType::RekeyAck, 0U, ack.bytes()));
        CHECK(session.engine->state() == SessionState::Active);
        // The peer's first record in its new epoch is answered at once in
        // this side's new epoch.
        const std::array<std::byte, 8> ping{};
        session.carrier->deliver(
            protected_wire(1U, 2U, frame(ytp1::RecordType::Ping, 0U, ping)));
        CHECK(session.engine->state() == SessionState::Active);
        CHECK(protected_record_type(session.carrier->sent.back()) ==
              ytp1::RecordType::Pong);
        CHECK((session.trace->sealed.back() ==
               RecordKeyToken{1U, next_sequence + 1U}));
        CHECK(session.trace->rekey_begun.size() == 1U);
    }
}

void test_rekey_controls_have_reserved_queue_capacity() {
    SessionLimits limits;
    limits.max_security_overhead = 0U;
    limits.max_control_messages = 3U;
    const std::size_t control_reserve =
        2U * (ytp1::kFrameHeaderSize + 4U) + 16U +
        ytp1::kRekeyInitMessageBytes + ytp1::kRekeyAckMessageBytes;
    const std::size_t ordinary_budget = 512U;
    limits.max_queued_bytes = control_reserve + ordinary_budget +
                              ytp1::kFrameHeaderSize + kProtectedEnvelopeBytes +
                              4U;
    limits.max_stream_queued_bytes = ordinary_budget;
    fit_receive_windows(limits);
    TestSession session(true, false, limits);
    session.trace->init_message_size = ytp1::kRekeyInitMessageBytes;
    session.trace->ack_message_size = ytp1::kRekeyAckMessageBytes;
    session.start_to_active();
    session.open_peer_stream();
    session.carrier->hold_sends = true;
    const std::array<std::byte, 8> ping{};
    session.carrier->deliver(protected_wire(
        0U, 2U, frame(ytp1::RecordType::Ping, 0U, ping)));
    const auto pong_size = session.carrier->sent.back().size();
    int writes_cancelled = 0;
    session.handler->responder->async_write(
        require(Buffer::allocate(ordinary_budget - pong_size,
                                 ordinary_budget - pong_size)), {},
        [&](Status status, std::size_t bytes) {
            CHECK(status.code() == StatusCode::Cancelled);
            CHECK(bytes == 0U);
            ++writes_cancelled;
        });
    int rejected = 0;
    session.handler->responder->async_write(
        require(Buffer::allocate(1U, 1U)), {},
        [&](Status status, std::size_t bytes) {
            CHECK(status.code() == StatusCode::ResourceExhausted);
            CHECK(bytes == 0U);
            ++rejected;
        });
    CHECK(rejected == 1);
    CHECK(session.engine->initiate_rekey().ok());
    const auto initiation = rekey_payload(
        1U, std::byte{1}, ytp1::kRekeyInitMessageBytes);
    session.carrier->deliver(protected_wire(
        0U, 3U, frame(ytp1::RecordType::RekeyInit, 0U, initiation.bytes())));
    CHECK(session.engine->state() == SessionState::Active);
    CHECK(session.trace->rekey_accepted == std::vector<std::uint32_t>{1U});
    session.carrier->complete_send();
    CHECK(protected_record_type(session.carrier->sent.back()) ==
          ytp1::RecordType::RekeyInit);
    CHECK(session.carrier->sent.back().size() ==
          ytp1::kFrameHeaderSize + 16U + 4U + ytp1::kRekeyInitMessageBytes);
    session.carrier->complete_send();
    CHECK(raw_record(session.carrier->sent.back()).header.type ==
          ytp1::RecordType::RekeyAck);
    CHECK(session.carrier->sent.back().size() ==
          ytp1::kFrameHeaderSize + 4U + ytp1::kRekeyAckMessageBytes);
    session.carrier->complete_send();
    session.engine->stop();
    CHECK(writes_cancelled == 1);
}

void test_peer_epoch_record_overshoot_fails_closed() {
    TestSession session;
    session.start_to_active();
    const std::array<std::byte, 8> pong{};
    for (std::uint64_t sequence = 1U;
         sequence < ytp1::EpochRecordLimit(ytp1::kMinEpochPayloadBytes);
         ++sequence) {
        session.carrier->deliver(protected_wire(
            0U, sequence, frame(ytp1::RecordType::Pong, 0U, pong)));
    }
    CHECK(session.engine->state() == SessionState::Active);
    session.carrier->deliver(
        protected_wire(0U, ytp1::EpochRecordLimit(ytp1::kMinEpochPayloadBytes),
                       frame(ytp1::RecordType::Pong, 0U, pong)));
    CHECK(session.engine->state() == SessionState::Failed);
    CHECK(session.trace->cancelled);
}

void test_peer_epoch_byte_overshoot_fails_closed() {
    for (const std::size_t remaining : {0U, 1U}) {
        TestSession session;
        session.start_to_active();
        session.open_peer_stream();
        const auto open = ytp1::EncodeOpen(
            {ytp1::ServiceKind::ByteStream, "echo", {}});
        CHECK(open.ok());
        auto budget = ytp1::kMinEpochPayloadBytes - remaining -
                      capability_bytes().size() - open.value->size();
        std::uint64_t sequence = 2U;
        std::size_t delivered = 0U;
        while (budget != 0U) {
            const auto size = std::min<std::size_t>(budget, 64U * 1024U);
            session.handler->responder->async_read({},
                [&](Result<ReceivedRecord> result) {
                    CHECK(result.ok());
                    delivered += result.value().payload().size();
                });
            const auto payload = require(Buffer::allocate(size, size));
            session.carrier->deliver(protected_wire(
                0U, sequence++, frame(
                    ytp1::RecordType::Data, 1U, payload.bytes())));
            budget -= size;
        }
        CHECK(session.engine->state() == SessionState::Active);
        CHECK(delivered == ytp1::kMinEpochPayloadBytes - remaining -
                               capability_bytes().size() - open.value->size());
        int rejected = 0;
        session.handler->responder->async_read({},
            [&](Result<ReceivedRecord> result) {
                CHECK(!result.ok());
                ++rejected;
            });
        const auto payload = require(Buffer::allocate(
            remaining + 1U, remaining + 1U));
        session.carrier->deliver(protected_wire(
            0U, sequence, frame(ytp1::RecordType::Data, 1U, payload.bytes())));
        CHECK(session.engine->state() == SessionState::Failed);
        CHECK(rejected == 1);
        CHECK(session.trace->cancelled);
    }
}

void test_inbound_rekey_size_checked_before_provider() {
    for (const bool acknowledgement : {false, true}) {
        TestSession session;
        session.start_to_active();
        if (acknowledgement) CHECK(session.engine->initiate_rekey().ok());
        const auto size = (acknowledgement ? ytp1::kRekeyAckMessageBytes
                                          : ytp1::kRekeyInitMessageBytes) + 1U;
        // If the engine calls this permissive fake with the oversized message,
        // its trace records acceptance. Production size rejection belongs at
        // both the engine resource boundary and the cryptographic provider.
        session.trace->init_message_size = size;
        session.trace->ack_message_size = size;
        const auto payload = rekey_payload(
            1U, acknowledgement ? std::byte{2} : std::byte{1}, size);
        auto wire = frame(acknowledgement ? ytp1::RecordType::RekeyAck
                                         : ytp1::RecordType::RekeyInit,
                          0U, payload.bytes());
        session.carrier->deliver(acknowledgement ? std::move(wire)
            : protected_wire(0U, 1U, std::move(wire)));
        CHECK(session.engine->state() == SessionState::Failed);
        CHECK(session.trace->rekey_accepted.empty());
        CHECK(session.trace->rekey_finished.empty());
    }
}

struct DeferredAllocationPause final {
    std::size_t allocation_size{0U};
    std::size_t remaining{2U};
    std::binary_semaphore reached{0};
    std::binary_semaphore resume{0};
};

thread_local DeferredAllocationPause* deferred_allocation_pause = nullptr;

void pause_deferred_allocation(std::size_t size) {
    auto& pause = *deferred_allocation_pause;
    if (size != pause.allocation_size || --pause.remaining != 0U) return;
    yume::test::before_allocate = nullptr;
    pause.reached.release();
    pause.resume.acquire();
}

void test_rekey_ack_waits_for_deferred_publication() {
    TestSession session;
    session.start_to_active();
    expire_outbound_epoch();
    CHECK(session.engine->initiate_rekey().ok());
    const auto open = ytp1::EncodeOpen(
        {ytp1::ServiceKind::ByteStream, "echo", {}});
    CHECK(open.ok());
    DeferredAllocationPause pause;
    pause.allocation_size = open.value->size();
    std::exception_ptr publisher_failure;
    int open_completions = 0;
    std::jthread publisher([&] {
        deferred_allocation_pause = &pause;
        yume::test::before_allocate = pause_deferred_allocation;
        try {
            session.engine->async_open("echo", ServiceKind::ByteStream,
                [&](Result<std::shared_ptr<StreamResponder>> result) {
                    CHECK(result.ok());
                    ++open_completions;
                });
        } catch (...) {
            publisher_failure = std::current_exception();
        }
        yume::test::before_allocate = nullptr;
        deferred_allocation_pause = nullptr;
    });
    struct ResumeOnExit final {
        DeferredAllocationPause& pause;
        bool resumed{false};
        void release() noexcept {
            if (!resumed) { resumed = true; pause.resume.release(); }
        }
        ~ResumeOnExit() { release(); }
    } resume{pause};
    // EncodeOpen owns the first matching allocation. The second is the
    // deferred copy after the engine has checked its outbound rekey barrier.
    CHECK(pause.reached.try_acquire_for(std::chrono::seconds(2)));
    const auto payload = rekey_payload(1U, std::byte{2});
    auto acknowledgement = frame(
        ytp1::RecordType::RekeyAck, 0U, payload.bytes());
    std::binary_semaphore ack_complete{0};
    std::exception_ptr ack_failure;
    std::jthread receiver([&] {
        try {
            session.carrier->deliver(std::move(acknowledgement));
        } catch (...) {
            ack_failure = std::current_exception();
        }
        ack_complete.release();
    });
    // An unsynchronized ACK returns while the deferred deque is still empty.
    // A synchronized ACK waits until the publisher has installed its record.
    static_cast<void>(ack_complete.try_acquire_for(
        std::chrono::milliseconds(100)));
    resume.release();
    publisher.join();
    receiver.join();
    if (publisher_failure) std::rethrow_exception(publisher_failure);
    if (ack_failure) std::rethrow_exception(ack_failure);
    CHECK(session.engine->state() == SessionState::Active);
    CHECK(protected_record_type(session.carrier->sent.back()) ==
          ytp1::RecordType::Open);
    CHECK((session.trace->sealed.back() == RecordKeyToken{1U, 3U}));
    session.carrier->deliver(protected_wire(
        0U, 1U, credit_frame(ytp1::RecordType::StreamCredit, 2U, 16U)));
    CHECK(open_completions == 1);
}

void test_rekey_flush_preserves_unpublished_reservations() {
    SessionLimits limits;
    limits.max_security_overhead = 0U;
    const std::size_t control_reserve =
        2U * (ytp1::kFrameHeaderSize + 4U) + 16U +
        ytp1::kRekeyInitMessageBytes + ytp1::kRekeyAckMessageBytes;
    const std::size_t ordinary_budget = 512U;
    limits.max_queued_bytes = control_reserve + ordinary_budget +
                              ytp1::kFrameHeaderSize + kProtectedEnvelopeBytes +
                              4U;
    limits.max_stream_queued_bytes = ordinary_budget;
    fit_receive_windows(limits);
    TestSession session(true, false, limits);
    session.start_to_active();
    session.open_peer_stream();
    expire_outbound_epoch();
    CHECK(session.engine->initiate_rekey().ok());
    const std::array<std::byte, 8> ping{};
    session.carrier->deliver(protected_wire(
        0U, 2U, frame(ytp1::RecordType::Ping, 0U, ping)));
    int opens = 0;
    session.engine->async_open("echo", ServiceKind::ByteStream,
        [&](Result<std::shared_ptr<StreamResponder>> result) {
            CHECK(result.ok());
            ++opens;
        });
    int reentrant_writes = 0;
    StatusCode write_code = StatusCode::Internal;
    session.carrier->on_send = [&] {
        if (protected_record_type(session.carrier->sent.back()) !=
            ytp1::RecordType::Pong) return;
        const auto payload_size =
            ordinary_budget - session.carrier->sent.back().size();
        session.handler->responder->async_write(
            require(Buffer::allocate(payload_size, payload_size)), {},
            [&](Status status, std::size_t) {
                write_code = status.code();
                ++reentrant_writes;
            });
    };
    const auto acknowledgement = rekey_payload(1U, std::byte{2});
    session.carrier->deliver(frame(
        ytp1::RecordType::RekeyAck, 0U, acknowledgement.bytes()));
    session.carrier->on_send = {};
    CHECK(session.engine->state() == SessionState::Active);
    // The re-entrant write waits instead of taking the deferred OPEN's room.
    CHECK(reentrant_writes == 0);
    CHECK(protected_record_type(session.carrier->sent.back()) ==
          ytp1::RecordType::Open);
    session.carrier->deliver(protected_wire(
        0U, 3U, credit_frame(ytp1::RecordType::StreamCredit, 2U, 16U)));
    CHECK(opens == 1);
    session.engine->stop();
    CHECK(reentrant_writes == 1 && write_code == StatusCode::Cancelled);
}

void test_stop_during_rekey_flush_settles_remaining_records() {
    TestSession session;
    session.start_to_active();
    expire_outbound_epoch();
    CHECK(session.engine->initiate_rekey().ok());
    const std::array<std::byte, 8> ping{};
    session.carrier->deliver(protected_wire(
        0U, 1U, frame(ytp1::RecordType::Ping, 0U, ping)));
    int opens = 0;
    StatusCode open_code = StatusCode::Internal;
    session.engine->async_open("echo", ServiceKind::ByteStream,
        [&](Result<std::shared_ptr<StreamResponder>> result) {
            open_code = result.status().code();
            ++opens;
        });
    session.carrier->on_send = [&] { session.engine->stop(); };
    const auto acknowledgement = rekey_payload(1U, std::byte{2});
    session.carrier->deliver(frame(
        ytp1::RecordType::RekeyAck, 0U, acknowledgement.bytes()));
    session.carrier->on_send = {};
    CHECK(session.engine->state() == SessionState::Closed);
    CHECK(opens == 1);
    CHECK(open_code == StatusCode::Cancelled);
    CHECK(session.trace->cancelled);
    session.engine->stop();
    CHECK(opens == 1);
}

// The byte budget bounds queued and held bytes, not one buffer, so it has
// its own ceiling above the largest buffer.
void test_session_budget_ceiling() {
    static_assert(kMaxSessionQueuedBytes > kAbsoluteMaxBufferBytes);
    SessionLimits limits;
    limits.max_queued_bytes = kMaxSessionQueuedBytes;
    fit_receive_windows(limits);
    CHECK(validate_session_limits(limits).ok());
    TestSession session(true, false, limits);
    session.start_to_active();
    CHECK(session.engine->state() == SessionState::Active);
    limits.max_queued_bytes = kMaxSessionQueuedBytes + 1U;
    CHECK(validate_session_limits(limits).code() ==
          StatusCode::InvalidArgument);
}

void test_rekey_deadline_boundary_and_stale_timer() {
    SessionLimits invalid;
    invalid.rekey_ack_timeout = std::chrono::milliseconds(0);
    CHECK(validate_session_limits(invalid).code() == StatusCode::InvalidArgument);
    invalid.rekey_ack_timeout = kMaxRekeyAckTimeout + std::chrono::milliseconds(1);
    CHECK(validate_session_limits(invalid).code() == StatusCode::InvalidArgument);
    TestSession session;
    session.start_to_active();
    CHECK(!session.engine->rekey_deadline());
    CHECK(session.engine->initiate_rekey().ok());
    const auto old_deadline = session.engine->rekey_deadline();
    CHECK(old_deadline);
    CHECK(!session.engine->expire_rekey(*old_deadline - std::chrono::nanoseconds(1)));
    const auto acknowledgement = rekey_payload(1U, std::byte{2});
    session.carrier->deliver(frame(
        ytp1::RecordType::RekeyAck, 0U, acknowledgement.bytes()));
    CHECK(!session.engine->rekey_deadline());
    CHECK(!session.engine->expire_rekey(*old_deadline));
    CHECK(session.engine->state() == SessionState::Active);
    CHECK(session.engine->initiate_rekey().ok());
    const auto deadline = session.engine->rekey_deadline();
    CHECK(deadline && *deadline >= *old_deadline);
    int closed = 0;
    CHECK(session.engine->notify_when_closed([&](Status status) {
        CHECK(status.code() == StatusCode::FailedPrecondition);
        ++closed;
    }).ok());
    CHECK(session.engine->expire_rekey(*deadline));
    CHECK(session.engine->state() == SessionState::Failed);
    CHECK(session.trace->cancelled);
    CHECK(closed == 1);
    CHECK(!session.engine->rekey_deadline());
    CHECK(!session.engine->expire_rekey(*deadline));
    session.engine->stop();
    CHECK(closed == 1);
}

void test_rekey_deadline_covers_provider_queue_and_late_ack() {
    for (const int scenario : {0, 1, 2, 3}) {
        SessionLimits limits;
        limits.rekey_ack_timeout = std::chrono::milliseconds(100);
        TestSession session(true, false, limits);
        session.start_to_active();
        if (scenario == 0) {
            session.trace->begin_rekey_delay = std::chrono::milliseconds(120);
            CHECK(!session.engine->initiate_rekey().ok());
            CHECK(session.trace->rekey_finished.empty());
        } else {
            session.carrier->hold_sends = scenario == 1;
            CHECK(session.engine->initiate_rekey().ok());
            const auto deadline = session.engine->rekey_deadline();
            CHECK(deadline);
            if (scenario == 1) {
                int opened = 0;
                session.engine->async_open("echo", ServiceKind::ByteStream,
                    [&](Result<std::shared_ptr<StreamResponder>> result) {
                        CHECK(!result.ok());
                        ++opened;
                    });
                CHECK(session.engine->expire_rekey(*deadline));
                CHECK(opened == 1);
            } else {
                const auto acknowledgement = rekey_payload(1U, std::byte{2});
                if (scenario == 2) std::this_thread::sleep_until(*deadline);
                else session.trace->finish_rekey_delay = std::chrono::milliseconds(120);
                session.carrier->deliver(frame(
                    ytp1::RecordType::RekeyAck, 0U, acknowledgement.bytes()));
                CHECK(session.trace->rekey_finished.size() == (scenario == 2 ? 0U : 1U));
            }
        }
        CHECK(session.engine->state() == SessionState::Failed);
        CHECK(session.trace->cancelled);
        CHECK(session.engine->terminal_status().code() == StatusCode::FailedPrecondition);
        CHECK(!session.engine->rekey_deadline());
    }
}

void test_rekey_ack_wire_contract() {
    TestSession session;
    session.start_to_active();

    const std::size_t sent_before_rekey = session.carrier->sent.size();
    CHECK(session.engine->initiate_rekey().ok());
    CHECK(session.trace->rekey_begun.size() == 1U);
    CHECK(session.trace->rekey_begun.back() == 1U);
    CHECK(session.carrier->sent.size() == sent_before_rekey + 1U);
    CHECK(session.trace->sealed.size() == 3U);
    CHECK((session.trace->sealed.back() == RecordKeyToken{0U, 2U}));
    const auto outbound_init = protected_record(
        session.carrier->sent.back());
    CHECK(outbound_init.header.type == ytp1::RecordType::RekeyInit);
    CHECK(outbound_init.header.stream_id.is_control());
    CHECK(outbound_init.payload.size() == 5U);
    CHECK(outbound_init.payload[4] == 1U);

    // Cross a peer INIT while the local outbound ratchet is pending. INIT is
    // opened under the old inbound epoch, but the generated ACK is a raw YTP
    // control record and therefore consumes no outbound AEAD token.
    Buffer peer_init = rekey_payload(1U, std::byte{1});
    const std::size_t sealed_before_peer_init =
        session.trace->sealed.size();
    session.carrier->deliver(protected_wire(
        0U, 1U, frame(ytp1::RecordType::RekeyInit, 0U,
                      peer_init.bytes())));
    CHECK(session.engine->state() == SessionState::Active);
    CHECK(session.trace->rekey_accepted.size() == 1U);
    CHECK(session.trace->rekey_accepted.back() == 1U);
    CHECK((session.trace->opened.back() == RecordKeyToken{0U, 1U}));
    CHECK(session.trace->sealed.size() == sealed_before_peer_init);
    CHECK(session.carrier->sent.size() == sent_before_rekey + 2U);
    const auto outbound_ack = raw_record(session.carrier->sent.back());
    CHECK(outbound_ack.header.type == ytp1::RecordType::RekeyAck);
    CHECK(outbound_ack.header.stream_id.is_control());
    CHECK(outbound_ack.payload.size() == 5U);
    CHECK(outbound_ack.payload[4] == 2U);

    // The fake peer emits the same authenticated provider marker. A raw ACK
    // completes the pending outbound ratchet without open_record() or a seal
    // token, which is the property needed for simultaneous opposite-direction
    // rekeys.
    Buffer peer_ack = copy_bytes(session.carrier->sent.back().bytes());
    const std::size_t opened_before_ack = session.trace->opened.size();
    const std::size_t sealed_before_ack = session.trace->sealed.size();
    session.carrier->deliver(std::move(peer_ack));
    CHECK(session.engine->state() == SessionState::Active);
    CHECK(session.trace->rekey_finished.size() == 1U);
    CHECK(session.trace->rekey_finished.back() == 1U);
    CHECK(session.trace->opened.size() == opened_before_ack);
    CHECK(session.trace->sealed.size() == sealed_before_ack);

    // Epochs advance while sequence numbers remain monotonic for the entire
    // direction. Neither side restarts its sequence at zero after rekey.
    const std::array<std::byte, 8> ping{};
    const std::size_t sent_before_ping = session.carrier->sent.size();
    session.carrier->deliver(protected_wire(
        1U, 2U, frame(ytp1::RecordType::Ping, 0U, ping)));
    CHECK(session.engine->state() == SessionState::Active);
    CHECK((session.trace->opened.back() == RecordKeyToken{1U, 2U}));
    CHECK((session.trace->sealed.back() == RecordKeyToken{1U, 3U}));
    CHECK(session.carrier->sent.size() == sent_before_ping + 1U);
    CHECK(protected_record_type(session.carrier->sent.back()) ==
          ytp1::RecordType::Pong);
}

void test_rekey_ack_admission_fail_closed() {
    {
        TestSession protected_ack;
        protected_ack.start_to_active();
        CHECK(protected_ack.engine->initiate_rekey().ok());
        Buffer payload = rekey_payload(1U, std::byte{2});
        const std::size_t opened_before =
            protected_ack.trace->opened.size();
        protected_ack.carrier->deliver(protected_wire(
            0U, 1U, frame(ytp1::RecordType::RekeyAck, 0U,
                          payload.bytes())));
        CHECK(protected_ack.engine->state() == SessionState::Failed);
        CHECK(protected_ack.trace->opened.size() == opened_before + 1U);
        CHECK(protected_ack.trace->rekey_finished.empty());
    }
    {
        TestSession raw_ping;
        raw_ping.start_to_active();
        const std::array<std::byte, 8> ping{};
        const std::size_t opened_before = raw_ping.trace->opened.size();
        raw_ping.carrier->deliver(
            frame(ytp1::RecordType::Ping, 0U, ping));
        CHECK(raw_ping.engine->state() == SessionState::Failed);
        CHECK(raw_ping.trace->opened.size() == opened_before);
        CHECK(raw_ping.trace->rekey_finished.empty());
    }
    {
        TestSession wrong_stream;
        wrong_stream.start_to_active();
        CHECK(wrong_stream.engine->initiate_rekey().ok());
        Buffer payload = rekey_payload(1U, std::byte{2});
        Buffer ack = frame(ytp1::RecordType::RekeyAck, 0U,
                           payload.bytes());
        ack.mutable_bytes()[7] = std::byte{1};
        const std::size_t opened_before = wrong_stream.trace->opened.size();
        wrong_stream.carrier->deliver(std::move(ack));
        CHECK(wrong_stream.engine->state() == SessionState::Failed);
        CHECK(wrong_stream.trace->opened.size() == opened_before);
        CHECK(wrong_stream.trace->rekey_finished.empty());
    }
    {
        TestSession wrong_epoch;
        wrong_epoch.start_to_active();
        CHECK(wrong_epoch.engine->initiate_rekey().ok());
        Buffer payload = rekey_payload(2U, std::byte{2});
        const std::size_t opened_before = wrong_epoch.trace->opened.size();
        wrong_epoch.carrier->deliver(frame(
            ytp1::RecordType::RekeyAck, 0U, payload.bytes()));
        CHECK(wrong_epoch.engine->state() == SessionState::Failed);
        CHECK(wrong_epoch.trace->opened.size() == opened_before);
        CHECK(wrong_epoch.trace->rekey_finished.empty());
    }
    {
        TestSession short_payload;
        short_payload.start_to_active();
        CHECK(short_payload.engine->initiate_rekey().ok());
        const std::array<std::byte, 4> epoch{
            std::byte{0}, std::byte{0}, std::byte{0}, std::byte{1}};
        const std::size_t opened_before =
            short_payload.trace->opened.size();
        short_payload.carrier->deliver(frame(
            ytp1::RecordType::RekeyAck, 0U, epoch));
        CHECK(short_payload.engine->state() == SessionState::Failed);
        CHECK(short_payload.trace->opened.size() == opened_before);
        CHECK(short_payload.trace->rekey_finished.empty());
    }
    {
        TestSession truncated;
        truncated.start_to_active();
        CHECK(truncated.engine->initiate_rekey().ok());
        Buffer payload = rekey_payload(1U, std::byte{2});
        Buffer complete = frame(ytp1::RecordType::RekeyAck, 0U,
                                payload.bytes());
        Buffer wire = copy_bytes(
            complete.bytes().first(complete.size() - 1U));
        const std::size_t opened_before = truncated.trace->opened.size();
        truncated.carrier->deliver(std::move(wire));
        CHECK(truncated.engine->state() == SessionState::Failed);
        CHECK(truncated.trace->opened.size() == opened_before);
        CHECK(truncated.trace->rekey_finished.empty());
    }
    {
        TestSession oversized;
        oversized.start_to_active();
        CHECK(oversized.engine->initiate_rekey().ok());
        std::vector<std::byte> payload(
            64U * 1024U + 1U, std::byte{0});
        payload[3] = std::byte{1};
        payload[4] = std::byte{2};
        const std::size_t opened_before = oversized.trace->opened.size();
        oversized.carrier->deliver(frame(
            ytp1::RecordType::RekeyAck, 0U, payload));
        CHECK(oversized.engine->state() == SessionState::Failed);
        CHECK(oversized.trace->opened.size() == opened_before);
        CHECK(oversized.trace->rekey_finished.empty());
    }
}

void test_open_acceptance_refusal_and_pending_cancellation() {
    TestSession session;
    session.start_to_active();
    int completions = 0;
    StatusCode status = StatusCode::Ok;
    std::shared_ptr<StreamResponder> opened;
    auto capture = [&](Result<std::shared_ptr<StreamResponder>> result) {
        ++completions;
        status = result.status().code();
        if (result.ok()) opened = std::move(result).take_value();
    };
    const auto before = session.carrier->sent.size();
    session.engine->async_open("echo", ServiceKind::ByteStream, capture);
    CHECK(completions == 0);
    CHECK(session.carrier->sent.size() == before + 1U);
    const std::array<std::byte, 1U> unauthorized{std::byte{1}};
    session.carrier->deliver(protected_wire(
        0U, 1U, frame(ytp1::RecordType::Close, 2U, unauthorized)));
    CHECK(completions == 1);
    CHECK(status == StatusCode::FailedPrecondition);
    CHECK(session.engine->state() == SessionState::Active);
    session.engine->async_open("echo", ServiceKind::ByteStream, capture);
    CHECK(completions == 1);
    session.carrier->deliver(protected_wire(
        0U, 2U, credit_frame(ytp1::RecordType::StreamCredit, 4U, 16U)));
    CHECK(completions == 2);
    CHECK(opened);
    CHECK(session.engine->state() == SessionState::Active);

    CancellationSource cancellation;
    session.engine->async_open("echo", ServiceKind::ByteStream, std::nullopt,
                               cancellation.token(), capture);
    CHECK(completions == 2);
    CHECK(cancellation.cancel());
    CHECK(completions == 3);
    CHECK(status == StatusCode::Cancelled);
    // Acceptance crossed the abort; it must not revive or complete the OPEN.
    session.carrier->deliver(protected_wire(
        0U, 3U, credit_frame(ytp1::RecordType::StreamCredit, 6U, 16U)));
    CHECK(completions == 3);
    const std::array<std::byte, 1U> settled{std::byte{5}};
    session.carrier->deliver(protected_wire(
        0U, 4U, frame(ytp1::RecordType::Close, 6U, settled)));
    CHECK(session.engine->state() == SessionState::Active);
    session.engine->async_open("echo", ServiceKind::ByteStream, capture);
    session.engine->stop();
    CHECK(completions == 4);
    CHECK(status == StatusCode::Cancelled);
}

void test_receiver_waits_for_handler_acceptance() {
    for (const auto outcome : {StatusCode::Ok, StatusCode::FailedPrecondition,
                               StatusCode::PermissionDenied, StatusCode::Internal,
                               StatusCode::Cancelled}) {
        TestSession session;
        session.start_to_active();
        session.handler->defer_acceptance = true;
        const auto before = session.carrier->sent.size();
        session.open_peer_stream();
        CHECK(session.handler->pending_acceptance);
        CHECK(session.carrier->sent.size() == before);
        if (outcome == StatusCode::Cancelled) {
            const std::array<std::byte, 1U> abort{std::byte{4}};
            session.carrier->deliver(protected_wire(
                0U, 2U, frame(ytp1::RecordType::Close, 1U, abort)));
            CHECK(session.engine->state() == SessionState::Active);
        }
        auto completion = std::move(session.handler->pending_acceptance);
        // A provider completing after peer cancellation cannot publish credit
        // or revive the removed application owner.
        completion(Status(outcome == StatusCode::Cancelled ? StatusCode::Ok : outcome));
        CHECK(session.engine->state() == SessionState::Active);
        CHECK(session.carrier->sent.size() == before + 1U);
        CHECK(protected_record_type(session.carrier->sent.back()) ==
              (outcome == StatusCode::Ok ? ytp1::RecordType::StreamCredit
                                        : ytp1::RecordType::Close));
        if (outcome != StatusCode::Ok) {
            const auto record = protected_record(session.carrier->sent.back());
            CHECK(record.payload.size() == 1U);
            CHECK(record.payload[0] == (outcome == StatusCode::PermissionDenied ? 1U
                                     : outcome == StatusCode::Cancelled ? 5U : 3U));
        }
    }
}

void test_crossed_abort_data_credit_and_terminal_barrier() {
    TestSession session;
    session.start_to_active();
    session.open_peer_stream();
    session.handler->responder->close(Status(StatusCode::Cancelled));
    CHECK(session.engine->state() == SessionState::Active);
    const std::array<std::byte, 4U> payload{};
    session.carrier->deliver(protected_wire(
        0U, 2U, frame(ytp1::RecordType::Data, 1U, payload)));
    // Discarded data spent flow credit, so the traffic totals include it.
    CHECK(session.engine->traffic().payload_bytes_received == payload.size());
    session.carrier->deliver(protected_wire(
        0U, 3U, credit_frame(ytp1::RecordType::StreamCredit, 1U, 16U)));
    const std::array<std::byte, 1U> aborted{std::byte{4}};
    session.carrier->deliver(protected_wire(
        0U, 4U, frame(ytp1::RecordType::Close, 1U, aborted)));
    CHECK(session.engine->state() == SessionState::Active);
    const std::array<std::byte, 1U> settled{std::byte{5}};
    session.carrier->deliver(protected_wire(
        0U, 5U, frame(ytp1::RecordType::Close, 1U, settled)));
    CHECK(session.engine->state() == SessionState::Active);
    session.carrier->deliver(protected_wire(
        0U, 6U, credit_frame(ytp1::RecordType::StreamCredit, 1U, 16U)));
    CHECK(session.engine->state() == SessionState::Failed);
}

void test_crossed_fin_abort_keeps_peer_settlement() {
    enum class InboundData { None, Queued, ApplicationHeld };
    const std::array<std::byte, 1U> fin{std::byte{0}};
    const std::array<std::byte, 1U> aborted{std::byte{4}};
    const std::array<std::byte, 1U> settled{std::byte{5}};
    const std::array<std::byte, 4U> data{};
    for (const auto role : {EndpointRole::Server, EndpointRole::Client}) {
        for (const bool local_fin_first : {true, false}) {
            for (const bool hold_settlement : {false, true}) {
                for (const auto inbound :
                     {InboundData::None, InboundData::Queued,
                      InboundData::ApplicationHeld}) {
                    SessionLimits limits;
                    limits.initial_stream_credit = data.size();
                    limits.max_stream_credit = data.size();
                    limits.initial_connection_credit = 2U * data.size();
                    limits.max_connection_credit = 2U * data.size();
                    TestSession session(true, false, limits, 0U,
                                        ServiceKind::ByteStream, role);
                    session.start_to_active();
                    std::uint64_t sequence = 1U;
                    const std::uint32_t id =
                        role == EndpointRole::Server ? 1U : 2U;
                    auto responder =
                        open_competing_stream(session, id, sequence);
                    const std::weak_ptr<StreamResponder> owner = responder;
                    std::optional<ReceivedRecord> held;
                    if (inbound != InboundData::None) {
                        session.carrier->deliver(protected_wire(
                            0U, sequence++,
                            frame(ytp1::RecordType::Data, id, data)));
                        if (inbound == InboundData::ApplicationHeld) {
                            responder->async_read({}, [&](auto result) {
                                if (result.ok())
                                    held.emplace(
                                        std::move(result).take_value());
                            });
                            CHECK(held.has_value());
                        }
                    }
                    const auto sent_before = session.carrier->sent.size();
                    if (local_fin_first) {
                        CHECK(responder->shutdown_write().ok());
                    } else {
                        session.carrier->deliver(protected_wire(
                            0U, sequence++,
                            frame(ytp1::RecordType::Close, id, fin)));
                    }
                    // Exercise ABORT before the local settlement finishes
                    // sending as well as after its synchronous completion.
                    session.carrier->hold_sends = hold_settlement;
                    if (local_fin_first) {
                        session.carrier->deliver(protected_wire(
                            0U, sequence++,
                            frame(ytp1::RecordType::Close, id, fin)));
                    } else {
                        CHECK(responder->shutdown_write().ok());
                    }
                    // Peer credit may cross the local settlement. It cannot
                    // reopen the stream or publish another application record.
                    grant_competing_credit(session, sequence, id, 16U);
                    session.carrier->deliver(protected_wire(
                        0U, sequence++,
                        frame(ytp1::RecordType::Close, id, aborted)));
                    CHECK(session.engine->state() == SessionState::Active);
                    CHECK(responder->terminated());
                    CHECK(read_code(*responder) == StatusCode::Closed);
                    responder.reset();
                    session.handler->responder.reset();
                    session.carrier->deliver(protected_wire(
                        0U, sequence++,
                        frame(ytp1::RecordType::Close, id, settled)));
                    if (session.engine->state() != SessionState::Active) {
                        throw TestFailure(
                            "crossed settlement ended the session: " +
                            session.engine->terminal_status().message());
                    }
                    if (hold_settlement) {
                        CHECK(!owner.expired());
                        session.carrier->hold_sends = false;
                        session.carrier->complete_send();
                    }
                    CHECK(owner.expired());
                    held.reset();
                    std::array<std::size_t, 6U> closes{};
                    std::uint64_t returned_connection = 0U;
                    for (std::size_t i = sent_before;
                         i < session.carrier->sent.size(); ++i) {
                        const auto record =
                            protected_record(session.carrier->sent[i]);
                        if (record.header.type == ytp1::RecordType::Close) {
                            CHECK(record.header.stream_id.value() == id);
                            CHECK(record.payload.size() == 1U);
                            CHECK(record.payload[0] < closes.size());
                            ++closes[record.payload[0]];
                        } else {
                            CHECK(record.header.type ==
                                  ytp1::RecordType::ConnectionCredit);
                            const auto credit =
                                ytp1::DecodeCreditUpdate(record.payload);
                            CHECK(credit.ok());
                            returned_connection += *credit.value;
                        }
                    }
                    CHECK((closes == std::array<std::size_t, 6U>{1U, 0U, 0U, 0U,
                                                                 0U, 1U}));
                    CHECK(returned_connection ==
                          (inbound == InboundData::None ? 0U : data.size()));
                    open_competing_stream(session, id + 2U, sequence);
                    CHECK(session.engine->state() == SessionState::Active);
                }
            }
        }
    }
}

void test_ordinary_abort_retires_and_completes_io_once() {
    const std::array<std::byte, 4U> data{};
    const std::array<std::byte, 1U> aborted{std::byte{4}};
    const std::array<std::byte, 1U> settled{std::byte{5}};
    for (const auto role : {EndpointRole::Server, EndpointRole::Client}) {
        for (const bool local_abort : {false, true}) {
            std::array<int, 2U> completions{};
            std::array<StatusCode, 2U> codes{};
            std::size_t transferred = data.size();
            TestSession session(true, false, {}, 0U, ServiceKind::ByteStream,
                                role);
            session.start_to_active();
            std::uint64_t sequence = 1U;
            const std::uint32_t id = role == EndpointRole::Server ? 1U : 2U;
            auto responder = open_competing_stream(session, id, sequence);
            const std::weak_ptr<StreamResponder> owner = responder;
            responder->async_read({}, [&](auto result) {
                ++completions[0];
                codes[0] = result.status().code();
            });
            responder->async_write(copy_bytes(data), {},
                                   [&](Status status, std::size_t bytes) {
                                       ++completions[1];
                                       codes[1] = status.code();
                                       transferred = bytes;
                                   });
            CHECK((completions == std::array<int, 2U>{0, 0}));
            const auto sent_before = session.carrier->sent.size();
            if (local_abort) {
                responder->close(Status::diagnostic(StatusCode::Cancelled));
            } else {
                session.carrier->deliver(protected_wire(
                    0U, sequence++,
                    frame(ytp1::RecordType::Close, id, aborted)));
            }
            CHECK((completions == std::array<int, 2U>{1, 1}));
            CHECK(codes[0] == StatusCode::Cancelled &&
                  codes[1] == StatusCode::Cancelled && transferred == 0U);
            CHECK(session.carrier->sent.size() == sent_before + 1U);
            const auto close = protected_record(session.carrier->sent.back());
            CHECK(close.header.type == ytp1::RecordType::Close);
            CHECK(close.payload.size() == 1U &&
                  close.payload[0] == (local_abort ? 4U : 5U));
            responder.reset();
            session.handler->responder.reset();
            if (local_abort) {
                CHECK(!owner.expired());
                session.carrier->deliver(protected_wire(
                    0U, sequence++,
                    frame(ytp1::RecordType::Close, id, settled)));
            }
            CHECK(owner.expired());
            open_competing_stream(session, id + 2U, sequence);
            session.engine->stop();
            CHECK((completions == std::array<int, 2U>{1, 1}));
        }
    }
}

void test_closing_entry_rejects_invalid_peer_records() {
    enum class InvalidRecord {
        UnknownSettlement,
        UnexpectedSettlement,
        DuplicateSettlement,
        RepeatedFin,
        DataAfterFin,
        DataAfterAbort,
        CreditAfterAbort,
        EmptyClose,
        LongClose,
        UnknownCloseCode,
        WrongCrossedDataKind,
        ExcessCrossedCredit,
    };
    const std::array<std::byte, 1U> fin{std::byte{0}};
    const std::array<std::byte, 1U> aborted{std::byte{4}};
    const std::array<std::byte, 1U> settled{std::byte{5}};
    const std::array<std::byte, 4U> data{};
    for (const auto role : {EndpointRole::Server, EndpointRole::Client}) {
        for (const auto invalid :
             {InvalidRecord::UnknownSettlement,
              InvalidRecord::UnexpectedSettlement,
              InvalidRecord::DuplicateSettlement, InvalidRecord::RepeatedFin,
              InvalidRecord::DataAfterFin, InvalidRecord::DataAfterAbort,
              InvalidRecord::CreditAfterAbort, InvalidRecord::EmptyClose,
              InvalidRecord::LongClose, InvalidRecord::UnknownCloseCode,
              InvalidRecord::WrongCrossedDataKind,
              InvalidRecord::ExcessCrossedCredit}) {
            TestSession session(true, false, {}, 0U, ServiceKind::ByteStream,
                                role);
            session.start_to_active();
            std::uint64_t sequence = 1U;
            const std::uint32_t id = role == EndpointRole::Server ? 1U : 2U;
            const auto responder = open_competing_stream(session, id, sequence);
            const bool crossed_local_abort =
                invalid == InvalidRecord::WrongCrossedDataKind ||
                invalid == InvalidRecord::ExcessCrossedCredit;
            if (crossed_local_abort) {
                responder->close(Status::diagnostic(StatusCode::Cancelled));
            } else if (invalid != InvalidRecord::UnknownSettlement &&
                       invalid != InvalidRecord::UnexpectedSettlement) {
                CHECK(responder->shutdown_write().ok());
                session.carrier->deliver(protected_wire(
                    0U, sequence++, frame(ytp1::RecordType::Close, id, fin)));
                if (invalid != InvalidRecord::RepeatedFin &&
                    invalid != InvalidRecord::DataAfterFin) {
                    session.carrier->deliver(protected_wire(
                        0U, sequence++,
                        frame(ytp1::RecordType::Close, id, aborted)));
                }
            }
            CHECK(session.engine->state() == SessionState::Active);
            switch (invalid) {
                case InvalidRecord::UnknownSettlement:
                    session.carrier->deliver(protected_wire(
                        0U, sequence++,
                        frame(ytp1::RecordType::Close, id + 2U, settled)));
                    break;
                case InvalidRecord::UnexpectedSettlement:
                    session.carrier->deliver(protected_wire(
                        0U, sequence++,
                        frame(ytp1::RecordType::Close, id, settled)));
                    break;
                case InvalidRecord::DuplicateSettlement:
                    session.carrier->deliver(protected_wire(
                        0U, sequence++,
                        frame(ytp1::RecordType::Close, id, settled)));
                    CHECK(session.engine->state() == SessionState::Active);
                    session.carrier->deliver(protected_wire(
                        0U, sequence++,
                        frame(ytp1::RecordType::Close, id, settled)));
                    break;
                case InvalidRecord::RepeatedFin:
                    session.carrier->deliver(protected_wire(
                        0U, sequence++,
                        frame(ytp1::RecordType::Close, id, fin)));
                    break;
                case InvalidRecord::DataAfterFin:
                case InvalidRecord::DataAfterAbort:
                    session.carrier->deliver(protected_wire(
                        0U, sequence++,
                        frame(ytp1::RecordType::Data, id, data)));
                    break;
                case InvalidRecord::CreditAfterAbort:
                    session.carrier->deliver(protected_wire(
                        0U, sequence++,
                        credit_frame(ytp1::RecordType::StreamCredit, id, 16U)));
                    break;
                case InvalidRecord::EmptyClose:
                    session.carrier->deliver(
                        protected_wire(0U, sequence++,
                                       frame(ytp1::RecordType::Close, id, {})));
                    break;
                case InvalidRecord::LongClose: {
                    const std::array<std::byte, 2U> payload{std::byte{5},
                                                            std::byte{0}};
                    session.carrier->deliver(protected_wire(
                        0U, sequence++,
                        frame(ytp1::RecordType::Close, id, payload)));
                    break;
                }
                case InvalidRecord::UnknownCloseCode: {
                    const std::array<std::byte, 1U> payload{std::byte{6}};
                    session.carrier->deliver(protected_wire(
                        0U, sequence++,
                        frame(ytp1::RecordType::Close, id, payload)));
                    break;
                }
                case InvalidRecord::WrongCrossedDataKind:
                    session.carrier->deliver(protected_wire(
                        0U, sequence++,
                        frame(ytp1::RecordType::Packet, id, data)));
                    break;
                case InvalidRecord::ExcessCrossedCredit:
                    grant_competing_credit(session, sequence, id,
                                           ytp1::kMaxCreditIncrement);
                    session.carrier->deliver(protected_wire(
                        0U, sequence++,
                        credit_frame(ytp1::RecordType::StreamCredit, id, 1U)));
                    break;
            }
            CHECK(session.engine->state() == SessionState::Failed);
            CHECK(session.engine->terminal_status().code() ==
                  StatusCode::FailedPrecondition);
        }
    }
}

void test_withheld_crossed_settlement_keeps_streams_bounded() {
    const std::array<std::byte, 1U> fin{std::byte{0}};
    const std::array<std::byte, 1U> aborted{std::byte{4}};
    const std::array<std::byte, 1U> settled{std::byte{5}};
    for (const auto role : {EndpointRole::Server, EndpointRole::Client}) {
        TestSession session(true, false, {}, 0U, ServiceKind::ByteStream, role);
        session.start_to_active();
        std::uint64_t sequence = 1U;
        const std::uint32_t first_id = role == EndpointRole::Server ? 1U : 2U;
        std::array<std::weak_ptr<StreamResponder>, 4U> owners;
        for (std::size_t i = 0U; i < owners.size(); ++i) {
            const auto id = first_id + static_cast<std::uint32_t>(2U * i);
            auto responder = open_competing_stream(session, id, sequence);
            owners[i] = responder;
            CHECK(responder->shutdown_write().ok());
            session.carrier->deliver(protected_wire(
                0U, sequence++, frame(ytp1::RecordType::Close, id, fin)));
            session.carrier->deliver(protected_wire(
                0U, sequence++, frame(ytp1::RecordType::Close, id, aborted)));
            responder.reset();
            session.handler->responder.reset();
            CHECK(!owners[i].expired());
        }
        int completions = 0;
        StatusCode code = StatusCode::Ok;
        std::shared_ptr<StreamResponder> opened;
        const auto capture = [&](auto result) {
            ++completions;
            code = result.status().code();
            if (result.ok()) opened = std::move(result).take_value();
        };
        session.engine->async_open("echo", ServiceKind::ByteStream, capture);
        CHECK(completions == 1 && code == StatusCode::ResourceExhausted);
        CHECK(session.engine->state() == SessionState::Active);
        session.carrier->deliver(protected_wire(
            0U, sequence++, frame(ytp1::RecordType::Close, first_id, settled)));
        CHECK(owners[0].expired());
        // One received settlement releases exactly the slot needed for a
        // subsequent authorized OPEN, without replacing the session.
        session.engine->async_open("echo", ServiceKind::ByteStream, capture);
        CHECK(completions == 1);
        const std::uint32_t local_id = role == EndpointRole::Server ? 2U : 1U;
        grant_competing_credit(session, sequence, local_id, 16U);
        CHECK(completions == 2 && code == StatusCode::Ok && opened);
        opened->close(Status::diagnostic(StatusCode::Cancelled));
        session.carrier->deliver(protected_wire(
            0U, sequence++, frame(ytp1::RecordType::Close, local_id, settled)));
        for (std::size_t i = 1U; i < owners.size(); ++i) {
            const auto id = first_id + static_cast<std::uint32_t>(2U * i);
            CHECK(!owners[i].expired());
            session.carrier->deliver(protected_wire(
                0U, sequence++, frame(ytp1::RecordType::Close, id, settled)));
            CHECK(owners[i].expired());
        }
        open_competing_stream(session, first_id + 8U, sequence);
        CHECK(session.engine->state() == SessionState::Active);
    }
}

void test_crossed_settlement() {
    test_crossed_fin_abort_keeps_peer_settlement();
    test_ordinary_abort_retires_and_completes_io_once();
    test_closing_entry_rejects_invalid_peer_records();
    test_withheld_crossed_settlement_keeps_streams_bounded();
}

void test_graceful_settlement_keeps_crossed_credit_ordered() {
    TestSession session;
    session.start_to_active();
    session.open_peer_stream();
    CHECK(session.handler->responder->shutdown_write().ok());
    const std::array<std::byte, 1U> fin{std::byte{0}};
    session.carrier->deliver(protected_wire(
        0U, 2U, frame(ytp1::RecordType::Close, 1U, fin)));
    session.carrier->deliver(protected_wire(
        0U, 3U, credit_frame(ytp1::RecordType::StreamCredit, 1U, 16U)));
    CHECK(session.engine->state() == SessionState::Active);
    const std::array<std::byte, 1U> settled{std::byte{5}};
    session.carrier->deliver(protected_wire(
        0U, 4U, frame(ytp1::RecordType::Close, 1U, settled)));
    CHECK(session.engine->state() == SessionState::Active);
}

void test_unacknowledged_streams_remain_bounded() {
    TestSession session;
    session.start_to_active();
    int completions = 0;
    StatusCode code = StatusCode::Ok;
    for (int i = 0; i < 4; ++i) {
        CancellationSource cancellation;
        session.engine->async_open("echo", ServiceKind::ByteStream, std::nullopt,
            cancellation.token(), [&](auto result) {
                ++completions;
                code = result.status().code();
            });
        CHECK(cancellation.cancel());
        CHECK(code == StatusCode::Cancelled);
    }
    CHECK(completions == 4);
    session.engine->async_open("echo", ServiceKind::ByteStream, [&](auto result) {
        ++completions;
        code = result.status().code();
    });
    CHECK(completions == 5);
    CHECK(code == StatusCode::ResourceExhausted);
    CHECK(session.engine->state() == SessionState::Active);
}

void test_cancel_unpublished_open_behind_rekey() {
    TestSession session;
    session.start_to_active();
    expire_outbound_epoch();
    CHECK(session.engine->initiate_rekey().ok());
    const auto before_open = session.carrier->sent.size();
    CancellationSource cancellation;
    int completions = 0;
    StatusCode code = StatusCode::Ok;
    session.engine->async_open("echo", ServiceKind::ByteStream, std::nullopt,
        cancellation.token(), [&](auto result) {
            ++completions;
            code = result.status().code();
        });
    CHECK(completions == 0);
    CHECK(session.carrier->sent.size() == before_open);
    CHECK(cancellation.cancel());
    CHECK(completions == 1);
    CHECK(code == StatusCode::Cancelled);
    Buffer acknowledgement = rekey_payload(1U, std::byte{2});
    session.carrier->deliver(frame(ytp1::RecordType::RekeyAck, 0U,
                                   acknowledgement.bytes()));
    CHECK(session.engine->state() == SessionState::Active);
    // The peer never received OPEN, so neither OPEN nor orphaned CLOSE may
    // be emitted when the rekey barrier releases its deferred queue.
    CHECK(session.carrier->sent.size() == before_open);
    session.engine->async_open("echo", ServiceKind::ByteStream, [&](auto result) {
        CHECK(result.ok());
        ++completions;
    });
    CHECK(session.carrier->sent.size() == before_open + 1U);
    session.carrier->deliver(protected_wire(
        0U, 1U, credit_frame(ytp1::RecordType::StreamCredit, 4U, 16U)));
    CHECK(completions == 2);
    CHECK(session.engine->state() == SessionState::Active);
}

void test_destination_policy_and_canonical_outbound_open() {
    TestSession inbound;
    inbound.start_to_active();

    ytp1::Destination incoming_destination;
    incoming_destination.transport = ytp1::TransportProtocol::Tcp;
    incoming_destination.address_kind = ytp1::AddressKind::Dns;
    incoming_destination.dns_name = "example.com";
    incoming_destination.port = 443U;
    ytp1::OpenRequest incoming{
        ytp1::ServiceKind::ByteStream, "echo", incoming_destination};
    auto encoded_incoming = ytp1::EncodeOpen(incoming);
    CHECK(encoded_incoming.ok());
    const std::size_t sent_before = inbound.carrier->sent.size();
    inbound.carrier->deliver(protected_wire(
        0U, 1U,
        frame(ytp1::RecordType::Open, 1U,
              {reinterpret_cast<const std::byte*>(
                   encoded_incoming.value->data()),
               encoded_incoming.value->size()})));
    CHECK(inbound.handler->authorized == 1);
    CHECK(inbound.handler->opened == 0);
    CHECK(inbound.handler->destination.has_value());
    CHECK(inbound.handler->destination->protocol() == NetworkProtocol::Tcp);
    CHECK(inbound.handler->destination->address_kind() ==
          RouteAddressKind::DnsName);
    CHECK(inbound.handler->destination->dns_name() == "example.com");
    CHECK(inbound.handler->destination->port() == 443U);
    CHECK(inbound.carrier->sent.size() == sent_before + 1U);
    CHECK(protected_record_type(inbound.carrier->sent.back()) ==
          ytp1::RecordType::Close);

    TestSession routed(true, true);
    routed.start_to_active();
    auto encoded_routed = ytp1::EncodeOpen(incoming);
    CHECK(encoded_routed.ok());
    const std::size_t routed_before = routed.carrier->sent.size();
    routed.carrier->deliver(protected_wire(
        0U, 1U,
        frame(ytp1::RecordType::Open, 1U,
              {reinterpret_cast<const std::byte*>(
                   encoded_routed.value->data()),
               encoded_routed.value->size()})));
    CHECK(routed.handler->authorized == 1);
    CHECK(routed.handler->opened == 0);
    CHECK(routed.handler->routed == 1);
    CHECK(routed.handler->selected_route == routed.selected_route);
    CHECK(routed.handler->responder);
    CHECK(routed.handler->route_request.has_value());
    CHECK(routed.handler->route_request->stream_id().value() == 1U);
    CHECK(routed.handler->route_request->service_name() == "echo");
    CHECK(routed.handler->route_request->peer_evidence().identity() ==
          "device-1");
    CHECK(routed.handler->route_request->destination().dns_name() ==
          "example.com");
    CHECK(routed.carrier->sent.size() == routed_before + 1U);
    CHECK(protected_record_type(routed.carrier->sent.back()) ==
          ytp1::RecordType::StreamCredit);

    TestSession outbound;
    outbound.start_to_active();
    auto route = require(RouteDestination::ipv4(
        NetworkProtocol::Tcp, {203U, 0U, 113U, 9U}, 8443U));
    const std::size_t outbound_before = outbound.carrier->sent.size();
    int completions = 0;
    outbound.engine->async_open(
        "echo", ServiceKind::ByteStream,
        std::optional<RouteDestination>(std::move(route)), {},
        [&completions](Result<std::shared_ptr<StreamResponder>> result) {
            CHECK(result.ok());
            ++completions;
        });
    CHECK(completions == 0);
    CHECK(outbound.carrier->sent.size() == outbound_before + 1U);
    outbound.carrier->deliver(protected_wire(
        0U, 1U, credit_frame(ytp1::RecordType::StreamCredit, 2U, 16U)));
    CHECK(completions == 1);
    CHECK(outbound.carrier->sent.size() == outbound_before + 2U);
    const auto outbound_open = protected_open_request(
        outbound.carrier->sent[outbound_before]);
    CHECK(outbound_open.destination.transport ==
          ytp1::TransportProtocol::Tcp);
    CHECK(outbound_open.destination.address_kind ==
          ytp1::AddressKind::Ipv4);
    CHECK(outbound_open.destination.address_length == 4U);
    CHECK(outbound_open.destination.address[0] == 203U);
    CHECK(outbound_open.destination.address[1] == 0U);
    CHECK(outbound_open.destination.address[2] == 113U);
    CHECK(outbound_open.destination.address[3] == 9U);
    CHECK(outbound_open.destination.port == 8443U);
}

// Receive windows small enough that a peer can fill and refill them many
// times within one inbound epoch.
SessionLimits small_window_limits() {
    SessionLimits limits;
    limits.max_frame_payload = 4U * 1024U;
    limits.max_packet_size = 4U * 1024U;
    limits.initial_stream_credit = 16U * 1024U;
    limits.max_stream_credit = 64U * 1024U;
    limits.initial_connection_credit = 32U * 1024U;
    limits.max_connection_credit = 128U * 1024U;
    return limits;
}

// Credit the engine has granted on the connection and on stream 1, read from
// its sent records. Scanning starts after the two bare AUTH flights. An
// outbound rekey is confirmed at once, as a peer would, so later grants are
// not held behind the rekey barrier.
struct GrantedCredit final {
    std::size_t scanned{2U};
    std::uint64_t connection{0U};
    std::uint64_t stream{0U};
    std::vector<std::uint32_t> connection_increments;
    std::vector<std::uint32_t> stream_increments;
};

void scan_granted_credit(TestSession& session, GrantedCredit& granted) {
    while (granted.scanned < session.carrier->sent.size()) {
        const auto record =
            protected_record(session.carrier->sent[granted.scanned++]);
        const auto type = record.header.type;
        if (type == ytp1::RecordType::RekeyInit) {
            CHECK(record.payload.size() >= 4U);
            const std::uint32_t epoch =
                (std::uint32_t{record.payload[0]} << 24U) |
                (std::uint32_t{record.payload[1]} << 16U) |
                (std::uint32_t{record.payload[2]} << 8U) |
                std::uint32_t{record.payload[3]};
            const auto acknowledgement = rekey_payload(epoch, std::byte{2});
            session.carrier->deliver(
                frame(ytp1::RecordType::RekeyAck, 0U, acknowledgement.bytes()));
            CHECK(session.engine->state() == SessionState::Active);
            continue;
        }
        if (type != ytp1::RecordType::ConnectionCredit &&
            type != ytp1::RecordType::StreamCredit) {
            continue;
        }
        const auto increment = ytp1::DecodeCreditUpdate(record.payload);
        CHECK(increment.ok());
        if (type == ytp1::RecordType::ConnectionCredit) {
            granted.connection += *increment.value;
            granted.connection_increments.push_back(*increment.value);
        } else if (record.header.stream_id.value() == 1U) {
            granted.stream += *increment.value;
            granted.stream_increments.push_back(*increment.value);
        }
    }
}

// The peer sends one DATA record on stream 1 and the application consumes it
// at once, releasing its credit.
void deliver_consumed(TestSession& session, std::uint64_t& sequence,
                      std::size_t size) {
    std::optional<ReceivedRecord> received;
    session.handler->responder->async_read(
        {}, [&](Result<ReceivedRecord> result) {
            if (result.ok()) received.emplace(std::move(result).take_value());
        });
    const std::vector<std::byte> payload(size, std::byte{0x5a});
    session.carrier->deliver(protected_wire(
        0U, sequence++, frame(ytp1::RecordType::Data, 1U, payload)));
    CHECK(received.has_value());
    received.reset();
    CHECK(session.engine->state() == SessionState::Active);
}

// Keep the same 512-byte application budget as the queue-refusal fixtures.
// CREDIT needs 4 bytes plus the fixed protected-record overhead; its one
// reserved slot is separate from the two directional rekey controls.
SessionLimits control_queue_limits() {
    SessionLimits limits;
    limits.max_security_overhead = 0U;
    const auto rekey = 2U * (ytp1::kFrameHeaderSize + 4U) +
                       kProtectedEnvelopeBytes + ytp1::kRekeyInitMessageBytes +
                       ytp1::kRekeyAckMessageBytes;
    limits.max_queued_bytes =
        rekey + 512U + ytp1::kFrameHeaderSize + kProtectedEnvelopeBytes + 4U;
    limits.max_stream_queued_bytes = 512U;
    fit_receive_windows(limits);
    return limits;
}

constexpr std::size_t kHeldControlTestPayload =
    512U - ytp1::kFrameHeaderSize - kProtectedEnvelopeBytes;

void hold_full_application_queue(TestSession& session,
                                 const std::shared_ptr<StreamResponder>& stream,
                                 std::uint64_t& sequence, int& completions) {
    grant_competing_credit(session, sequence, 0U, kHeldControlTestPayload);
    grant_competing_credit(session, sequence, 1U, kHeldControlTestPayload);
    session.carrier->hold_sends = true;
    stream->async_write(
        require(
            Buffer::allocate(kHeldControlTestPayload, kHeldControlTestPayload)),
        {}, [&completions](Status status, std::size_t bytes) {
            CHECK(status.ok() && bytes == kHeldControlTestPayload);
            ++completions;
        });
    CHECK(session.engine->state() == SessionState::Active);
}

void test_engine_controls_wait_behind_full_data_queue() {
    TestSession session(true, false, control_queue_limits());
    session.start_to_active();
    session.open_peer_stream();
    const auto first = session.handler->responder;
    std::uint64_t sequence = 2U;
    int writes = 0;
    hold_full_application_queue(session, first, sequence, writes);
    const auto sealed = session.trace->sealed.size();
    const auto third = open_competing_stream(session, 3U, sequence);
    const auto fifth = open_competing_stream(session, 5U, sequence);
    CHECK(session.trace->sealed.size() == sealed + 1U);
    // Only the first acceptance fits. A FIN for it and the next acceptance
    // stay as bounded obligations, without taking another record token.
    CHECK(third->shutdown_write().ok());
    CHECK(session.trace->sealed.size() == sealed + 1U);
    CHECK(session.engine->state() == SessionState::Active && writes == 0);
    session.carrier->hold_sends = false;
    session.carrier->complete_send();
    CHECK(writes == 1 && session.engine->state() == SessionState::Active);
    std::array<int, 2U> grants{};
    int fins = 0;
    for (std::size_t i = 2U; i < session.carrier->sent.size(); ++i) {
        const auto record = protected_record(session.carrier->sent[i]);
        if (record.header.type == ytp1::RecordType::StreamCredit) {
            if (record.header.stream_id.value() == 3U) ++grants[0];
            if (record.header.stream_id.value() == 5U) ++grants[1];
        } else if (record.header.type == ytp1::RecordType::Close &&
                   record.header.stream_id.value() == 3U) {
            CHECK(record.payload[0] == 0U && grants[0] == 1);
            ++fins;
        }
    }
    CHECK((grants == std::array<int, 2U>{1, 1}) && fins == 1);
    CHECK(fifth->shutdown_write().ok());
    session.engine->stop();
    CHECK(writes == 1);
}

void test_pending_writes_leave_room_for_engine_controls() {
    TestSession session(true, false, control_queue_limits());
    session.start_to_active();
    session.open_peer_stream();
    const auto first = session.handler->responder;
    int pending = 0;
    first->async_write(
        require(
            Buffer::allocate(kHeldControlTestPayload, kHeldControlTestPayload)),
        {}, [&pending](Status status, std::size_t bytes) {
            CHECK(status.code() == StatusCode::Cancelled && bytes == 0U);
            ++pending;
        });
    CHECK(pending == 0);
    std::uint64_t sequence = 2U;
    const auto third = open_competing_stream(session, 3U, sequence);
    // Neither the full budget nor a write waiting for it holds up the
    // engine's own records.
    CancellationSource waiting;
    int cancelled = 0;
    third->async_write(
        require(Buffer::allocate(1U, 1U)), waiting.token(),
        [&cancelled](Status status, std::size_t bytes) {
            CHECK(status.code() == StatusCode::Cancelled && bytes == 0U);
            ++cancelled;
        });
    int refused = 0;
    third->async_write(
        require(Buffer::allocate(1U, 1U)), {},
        [&refused](Status status, std::size_t bytes) {
            CHECK(status.code() == StatusCode::ResourceExhausted &&
                  bytes == 0U);
            ++refused;
        });
    CHECK(refused == 1 && pending == 0 && cancelled == 0);
    open_competing_stream(session, 5U, sequence);
    CHECK(session.engine->state() == SessionState::Active);
    CHECK(waiting.cancel() && cancelled == 1);
    CHECK(third->shutdown_write().ok());
    session.engine->stop();
    CHECK(pending == 1);
}

void test_credit_debt_is_returned_once_after_full_queue() {
    const auto limits = control_queue_limits();
    TestSession session(true, false, limits);
    session.start_to_active();
    session.open_peer_stream();
    std::uint64_t sequence = 2U;
    int writes = 0;
    hold_full_application_queue(session, session.handler->responder, sequence,
                                writes);
    const auto sealed = session.trace->sealed.size();
    deliver_consumed(session, sequence, 64U);
    deliver_consumed(session, sequence, 64U);
    CHECK(session.trace->sealed.size() == sealed + 1U);
    CHECK(writes == 0);
    session.carrier->hold_sends = false;
    session.carrier->complete_send();
    CHECK(writes == 1 && session.engine->state() == SessionState::Active);
    GrantedCredit grants;
    scan_granted_credit(session, grants);
    CHECK(grants.connection == limits.initial_connection_credit + 128U);
    CHECK(grants.stream == limits.initial_stream_credit + 128U);

    std::optional<ReceivedRecord> held;
    session.handler->responder->async_read({}, [&](auto result) {
        CHECK(result.ok());
        held.emplace(std::move(result).take_value());
    });
    const std::array<std::byte, 64U> payload{};
    session.carrier->deliver(protected_wire(
        0U, sequence++, frame(ytp1::RecordType::Data, 1U, payload)));
    CHECK(held.has_value());
    session.handler->responder->close(
        Status::diagnostic(StatusCode::Cancelled));
    held.reset();
    scan_granted_credit(session, grants);
    CHECK(grants.connection == limits.initial_connection_credit + 192U);
    CHECK(grants.stream == limits.initial_stream_credit + 128U);
    CHECK(session.engine->state() == SessionState::Active);
}

void test_queued_settlement_keeps_stream_capacity_charged() {
    TestSession session(true, false, control_queue_limits());
    session.start_to_active();
    session.open_peer_stream();
    const auto first = session.handler->responder;
    std::uint64_t sequence = 2U;
    std::uint32_t next_peer = 3U;
    int writes = 0;
    for (int round = 0; round < 4; ++round) {
        hold_full_application_queue(session, first, sequence, writes);
        const auto sealed = session.trace->sealed.size();
        const std::array<std::byte, 1U> aborted{std::byte{4}};
        for (int stream = 0; stream < 3; ++stream) {
            const auto id = next_peer;
            next_peer += 2U;
            open_competing_stream(session, id, sequence);
            session.carrier->deliver(protected_wire(
                0U, sequence++, frame(ytp1::RecordType::Close, id, aborted)));
            CHECK(session.engine->state() == SessionState::Active);
        }
        CHECK(session.trace->sealed.size() == sealed + 1U);
        int refused = 0;
        session.engine->async_open(
            "echo", ServiceKind::ByteStream, [&](auto result) {
                CHECK(result.status().code() == StatusCode::ResourceExhausted);
                ++refused;
            });
        CHECK(refused == 1 && session.engine->state() == SessionState::Active);
        session.carrier->hold_sends = false;
        session.carrier->complete_send();
        CHECK(writes == round + 1);
        CHECK(session.engine->state() == SessionState::Active);
    }
    // The same bounded slots were usable again after each carrier drain.
    int settlements = 0;
    for (std::size_t i = 2U; i < session.carrier->sent.size(); ++i) {
        const auto record = protected_record(session.carrier->sent[i]);
        if (record.header.type == ytp1::RecordType::Close &&
            record.payload[0] == 5U)
            ++settlements;
    }
    CHECK(settlements == 12);
}

void test_local_open_queue_refusal_preserves_session() {
    TestSession session(true, false, control_queue_limits());
    session.start_to_active();
    session.open_peer_stream();
    std::uint64_t sequence = 2U;
    int writes = 0;
    hold_full_application_queue(session, session.handler->responder, sequence,
                                writes);
    const auto sealed = session.trace->sealed.size();
    int opens = 0;
    session.engine->async_open(
        "echo", ServiceKind::ByteStream, [&](auto result) {
            CHECK(result.status().code() == StatusCode::ResourceExhausted);
            ++opens;
        });
    CHECK(opens == 1 && session.engine->state() == SessionState::Active);
    CHECK(session.trace->sealed.size() == sealed);
    session.carrier->hold_sends = false;
    session.carrier->complete_send();
    CHECK(writes == 1);
    session.engine->stop();
    CHECK(opens == 1);
}

void test_connection_credit_does_not_share_pong_slots() {
    auto limits = control_queue_limits();
    limits.max_control_messages = 3U;
    TestSession session(true, false, limits);
    session.start_to_active();
    session.open_peer_stream();
    session.carrier->hold_sends = true;
    std::uint64_t sequence = 2U;
    const std::array<std::byte, 8U> ping{};
    session.carrier->deliver(protected_wire(
        0U, sequence++, frame(ytp1::RecordType::Ping, 0U, ping)));
    deliver_consumed(session, sequence, 64U);
    CHECK(session.engine->state() == SessionState::Active);
    session.carrier->hold_sends = false;
    session.carrier->complete_send();
    GrantedCredit grants;
    scan_granted_credit(session, grants);
    CHECK(grants.connection == limits.initial_connection_credit + 64U);
    CHECK(grants.stream == limits.initial_stream_credit + 64U);
}

void test_deferred_credit_survives_stream_abort_only_for_connection() {
    const auto limits = control_queue_limits();
    TestSession session(true, false, limits);
    session.start_to_active();
    session.open_peer_stream();
    expire_outbound_epoch();
    CHECK(session.engine->initiate_rekey().ok());
    std::uint64_t sequence = 2U;
    deliver_consumed(session, sequence, 64U);
    session.handler->responder->close(
        Status::diagnostic(StatusCode::Cancelled));
    const auto ack = rekey_payload(1U, std::byte{2});
    session.carrier->deliver(
        frame(ytp1::RecordType::RekeyAck, 0U, ack.bytes()));
    CHECK(session.engine->state() == SessionState::Active);
    std::uint64_t connection = 0U;
    std::uint64_t stream = 0U;
    int terminals = 0;
    for (std::size_t i = 2U; i < session.carrier->sent.size(); ++i) {
        const auto record = protected_record(session.carrier->sent[i]);
        if (record.header.type == ytp1::RecordType::ConnectionCredit ||
            record.header.type == ytp1::RecordType::StreamCredit) {
            const auto credit = ytp1::DecodeCreditUpdate(record.payload);
            CHECK(credit.ok());
            if (record.header.type == ytp1::RecordType::ConnectionCredit)
                connection += *credit.value;
            else
                stream += *credit.value;
        } else if (record.header.type == ytp1::RecordType::Close) {
            CHECK(record.payload[0] == 4U);
            ++terminals;
        }
    }
    CHECK(connection == limits.initial_connection_credit + 64U);
    CHECK(stream == limits.initial_stream_credit && terminals == 1);
}

// While the carrier holds a send, a window queues one grant per return up to
// credit_returns_per_window, as an uncongested receiver would, and coalesces
// later returns into the next grant once one leaves.
void test_grants_queue_up_to_the_return_count_then_coalesce() {
    SessionLimits limits = small_window_limits();
    limits.max_stream_credit = limits.initial_stream_credit;
    limits.max_connection_credit = limits.initial_connection_credit;
    TestSession session(true, false, limits);
    session.start_to_active();
    session.open_peer_stream();
    GrantedCredit granted;
    scan_granted_credit(session, granted);
    session.carrier->hold_sends = true;
    const auto sealed = session.trace->sealed.size();
    std::uint64_t sequence = 2U;
    constexpr std::size_t kRecord = 4U * 1024U;
    for (int record = 0; record < 8; ++record) {
        deliver_consumed(session, sequence, kRecord);
    }
    // Two 8 KiB stream returns and two 16 KiB connection returns are queued.
    // The third and fourth stream returns wait for a free grant slot.
    CHECK(session.trace->sealed.size() == sealed + 4U);
    session.carrier->hold_sends = false;
    session.carrier->complete_send();
    CHECK(session.engine->state() == SessionState::Active);
    scan_granted_credit(session, granted);
    CHECK((granted.stream_increments ==
           std::vector<std::uint32_t>{16U * 1024U, 8U * 1024U, 8U * 1024U,
                                      16U * 1024U}));
    CHECK((granted.connection_increments ==
           std::vector<std::uint32_t>{32U * 1024U, 16U * 1024U, 16U * 1024U}));
}

void test_engine_control_backpressure() {
    test_engine_controls_wait_behind_full_data_queue();
    test_grants_queue_up_to_the_return_count_then_coalesce();
    test_pending_writes_leave_room_for_engine_controls();
    test_credit_debt_is_returned_once_after_full_queue();
    test_queued_settlement_keeps_stream_capacity_charged();
    test_local_open_queue_refusal_preserves_session();
    test_connection_credit_does_not_share_pong_slots();
    test_deferred_credit_survives_stream_abort_only_for_connection();
}

// Exercise the receiver from grants actually published on the wire. One stream
// retains its full window while three other streams consume checked payloads.
// Neither a test-side credit injection nor a sleep can make useful progress.
void test_shared_credit_progress_with_held_stream() {
    constexpr std::uint32_t kFrame = 4U * 1024U;
    constexpr std::uint32_t kStream = 64U * 1024U;
    constexpr std::uint32_t kConnection = 96U * 1024U;
    for (const auto role : {EndpointRole::Server, EndpointRole::Client}) {
        for (const bool application_held : {false, true}) {
            for (const bool close_held : {false, true}) {
                for (const bool held_last : {false, true}) {
                    // Cover an exhausted grant and a remainder too short for
                    // the next frame, including the arrival-after-consumption
                    // case.
                    const std::uint32_t capacity =
                        kConnection + (held_last ? kFrame / 2U : 0U);
                    SessionLimits limits = small_window_limits();
                    limits.max_queued_bytes = capacity;
                    limits.max_stream_queued_bytes = kStream;
                    limits.initial_stream_credit = kStream;
                    limits.max_stream_credit = kStream;
                    limits.initial_connection_credit = capacity;
                    limits.max_connection_credit = capacity;
                    TestSession session(true, false, limits, 0U,
                                        ServiceKind::ByteStream, role);
                    session.start_to_active();
                    std::uint64_t sequence = 1U;
                    const std::uint32_t first_id =
                        role == EndpointRole::Server ? 1U : 2U;
                    std::array<std::shared_ptr<StreamResponder>, 4U> streams;
                    for (std::size_t i = 0; i < streams.size(); ++i) {
                        streams[i] = open_competing_stream(
                            session,
                            first_id + static_cast<std::uint32_t>(2U * i),
                            sequence);
                    }
                    std::size_t scanned =
                        role == EndpointRole::Server ? 2U : 1U;
                    std::uint64_t connection_granted = 0U;
                    std::uint64_t connection_sent = 0U;
                    std::array<std::uint64_t, 4U> stream_granted{};
                    std::array<std::uint64_t, 4U> stream_sent{};
                    std::array<std::uint64_t, 4U> held_bytes{};
                    auto scan = [&] {
                        while (scanned < session.carrier->sent.size()) {
                            const auto record = protected_record(
                                session.carrier->sent[scanned++]);
                            if (record.header.type ==
                                ytp1::RecordType::ConnectionCredit) {
                                const auto increment =
                                    ytp1::DecodeCreditUpdate(record.payload);
                                CHECK(increment.ok());
                                connection_granted += *increment.value;
                            } else if (record.header.type ==
                                       ytp1::RecordType::StreamCredit) {
                                const auto id = record.header.stream_id.value();
                                CHECK(id >= first_id &&
                                      (id - first_id) % 2U == 0U);
                                const auto index = (id - first_id) / 2U;
                                CHECK(index < stream_granted.size());
                                const auto increment =
                                    ytp1::DecodeCreditUpdate(record.payload);
                                CHECK(increment.ok());
                                stream_granted[index] += *increment.value;
                            }
                        }
                        CHECK(connection_granted >= connection_sent);
                        std::uint64_t total_held = 0U;
                        for (std::size_t i = 0; i < streams.size(); ++i) {
                            CHECK(stream_granted[i] >= stream_sent[i]);
                            CHECK(stream_granted[i] - stream_sent[i] +
                                      held_bytes[i] <=
                                  kStream);
                            total_held += held_bytes[i];
                        }
                        CHECK(connection_granted - connection_sent +
                                  total_held <=
                              capacity);
                        CHECK(session.engine->state() == SessionState::Active);
                    };
                    auto read_checked = [&](std::size_t index) {
                        std::optional<ReceivedRecord> received;
                        streams[index]->async_read(
                            {}, [&](Result<ReceivedRecord> result) {
                                CHECK(result.ok());
                                received.emplace(
                                    std::move(result).take_value());
                            });
                        CHECK(received.has_value());
                        CHECK(received->payload().size() == kFrame);
                        for (const auto byte : received->payload().bytes()) {
                            CHECK(byte ==
                                  static_cast<std::byte>(0x40U + index));
                        }
                        return std::move(*received);
                    };
                    auto send = [&](std::size_t index) {
                        scan();
                        CHECK(stream_granted[index] - stream_sent[index] >=
                              kFrame);
                        // This is the useful-progress assertion: the peer obeys
                        // both grants, and cannot send another frame when this
                        // fails.
                        if (connection_granted - connection_sent < kFrame) {
                            std::cerr
                                << "shared-credit blocked: role="
                                << (role == EndpointRole::Server ? "server"
                                                                 : "client")
                                << " application_held=" << application_held
                                << " close_held=" << close_held
                                << " held_last=" << held_last
                                << " connection_granted=" << connection_granted
                                << " connection_sent=" << connection_sent
                                << " held=" << held_bytes[0] << " useful_sent="
                                << connection_sent - stream_sent[0]
                                << " useful_stream_credit="
                                << stream_granted[index] - stream_sent[index]
                                << '\n';
                        }
                        CHECK(connection_granted - connection_sent >= kFrame);
                        const std::vector<std::byte> payload(
                            kFrame, static_cast<std::byte>(0x40U + index));
                        stream_sent[index] += kFrame;
                        connection_sent += kFrame;
                        held_bytes[index] += kFrame;
                        session.carrier->deliver(protected_wire(
                            0U, sequence++,
                            frame(ytp1::RecordType::Data,
                                  first_id +
                                      static_cast<std::uint32_t>(2U * index),
                                  payload)));
                        CHECK(session.engine->state() == SessionState::Active);
                    };
                    // Park consumed connection credit before the unread stream
                    // spends the final grants. There is no later application
                    // release to rescue a return policy checked only on
                    // release.
                    const std::uint32_t prior_consumed =
                        held_last ? kConnection - kStream : 0U;
                    for (std::uint32_t bytes = 0; bytes < prior_consumed;
                         bytes += kFrame) {
                        send(1U);
                        auto received = read_checked(1U);
                        held_bytes[1] -= kFrame;
                    }
                    std::vector<ReceivedRecord> retained;
                    for (std::uint32_t bytes = 0; bytes < kStream;
                         bytes += kFrame) {
                        send(0U);
                        if (application_held)
                            retained.push_back(read_checked(0U));
                    }
                    scan();
                    CHECK(held_bytes[0] == kStream);
                    CHECK(stream_granted[0] == kStream);
                    for (std::size_t round = 0;
                         round < 3U * kConnection / kFrame; ++round) {
                        const std::size_t useful = 1U + round % 3U;
                        send(useful);
                        {
                            auto received = read_checked(useful);
                            held_bytes[useful] -= kFrame;
                        }
                        scan();
                        CHECK(held_bytes[0] == kStream);
                        CHECK(stream_granted[0] == kStream);
                    }
                    for (std::size_t i = 1U; i < streams.size(); ++i) {
                        CHECK(stream_sent[i] ==
                              kConnection + (i == 1U ? prior_consumed : 0U));
                    }
                    if (close_held) {
                        // Closed-stream leases restore only connection credit,
                        // whether queued in the engine or held by an
                        // application.
                        if (!application_held) held_bytes[0] = 0U;
                        streams[0]->close(Status(StatusCode::Cancelled));
                    }
                    if (application_held) {
                        held_bytes[0] = 0U;
                        retained.clear();
                    } else if (!close_held) {
                        while (held_bytes[0] != 0U) {
                            auto received = read_checked(0U);
                            held_bytes[0] -= kFrame;
                        }
                    }
                    scan();
                    CHECK(held_bytes[0] == 0U);
                    if (close_held) CHECK(stream_granted[0] == kStream);
                    // Recovery must carry another checked connection window in
                    // the same session after the blocked owner releases its
                    // bytes.
                    for (std::size_t round = 0; round < kConnection / kFrame;
                         ++round) {
                        const std::size_t useful = 1U + round % 3U;
                        send(useful);
                        {
                            auto received = read_checked(useful);
                            held_bytes[useful] -= kFrame;
                        }
                    }
                    scan();
                    session.engine->stop(Status(StatusCode::Cancelled));
                    CHECK(session.engine->state() == SessionState::Closed);
                    CHECK(session.carrier->closed);
                }
            }
        }
    }
}

void test_receive_credit_returns_after_half_a_window() {
    const SessionLimits limits = small_window_limits();
    TestSession session(true, false, limits);
    session.start_to_active();
    session.open_peer_stream();
    GrantedCredit granted;
    scan_granted_credit(session, granted);
    CHECK((granted.connection_increments ==
           std::vector<std::uint32_t>{32U * 1024U}));
    CHECK(
        (granted.stream_increments == std::vector<std::uint32_t>{16U * 1024U}));

    // Half the 16 KiB stream window goes back in one grant, not per record.
    std::uint64_t sequence = 2U;
    constexpr std::size_t kRecord = 4U * 1024U;
    deliver_consumed(session, sequence, kRecord);
    scan_granted_credit(session, granted);
    CHECK(granted.stream_increments.size() == 1U);
    deliver_consumed(session, sequence, kRecord);
    scan_granted_credit(session, granted);
    CHECK((granted.stream_increments ==
           std::vector<std::uint32_t>{16U * 1024U, 8U * 1024U}));
    CHECK(granted.connection_increments.size() == 1U);

    // Returns further apart than two round trips leave the window alone.
    // The connection returns half of its own 32 KiB window.
    for (int record = 0; record < 2; ++record) {
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
        deliver_consumed(session, sequence, kRecord);
    }
    scan_granted_credit(session, granted);
    CHECK((granted.stream_increments ==
           std::vector<std::uint32_t>{16U * 1024U, 8U * 1024U, 8U * 1024U}));
    CHECK((granted.connection_increments ==
           std::vector<std::uint32_t>{32U * 1024U, 16U * 1024U}));
}

// The peer sends 1 KiB records, consumed at once, until stream 1 returns
// credit, and the function reports how much was consumed by then.
std::size_t consumed_before_stream_return(TestSession& session) {
    std::uint64_t sequence = 2U;
    GrantedCredit granted;
    scan_granted_credit(session, granted);
    CHECK(granted.stream_increments.size() == 1U);
    std::size_t consumed = 0U;
    while (granted.stream_increments.size() == 1U &&
           consumed < granted.stream) {
        deliver_consumed(session, sequence, 1024U);
        consumed += 1024U;
        scan_granted_credit(session, granted);
    }
    CHECK(granted.stream_increments.size() == 2U);
    CHECK(granted.stream_increments.back() == consumed);
    return consumed;
}

// A window at its maximum returns credit every 1/n of itself for n updates
// per window. A window that can still grow returns at half whatever n is.
void test_receive_credit_returns_per_window_at_the_maximum() {
    for (const std::uint32_t updates : {2U, 4U, 8U}) {
        SessionLimits limits = small_window_limits();
        limits.initial_stream_credit = 32U * 1024U;
        limits.max_stream_credit = 32U * 1024U;
        limits.credit_returns_per_window = updates;
        TestSession session(true, false, limits);
        session.start_to_active();
        session.open_peer_stream();
        CHECK(consumed_before_stream_return(session) == 32U * 1024U / updates);
    }

    SessionLimits growing = small_window_limits();
    growing.credit_returns_per_window = 8U;
    TestSession session(true, false, growing);
    session.start_to_active();
    session.open_peer_stream();
    CHECK(consumed_before_stream_return(session) ==
          growing.initial_stream_credit / 2U);

    for (const std::uint32_t invalid : {0U, 1U, 3U, 6U, 16U}) {
        SessionLimits limits;
        limits.credit_returns_per_window = invalid;
        CHECK(validate_session_limits(limits).code() ==
              StatusCode::InvalidArgument);
    }
}

// A packet cannot be split to spend the last of a window, so a packet
// channel's peer uses only the whole packets that fit. Six 2730-byte packets
// fit a 16 KiB window, 16380 bytes, and credit goes back at half of those:
// after the third packet, 8190 bytes, two short of half the window. Waiting
// for half the window would take a fourth packet, and a peer then gets one
// return, about half a window, per round trip.
void test_packet_credit_returns_at_half_the_usable_window() {
    SessionLimits limits = small_window_limits();
    limits.initial_stream_credit = 16U * 1024U;
    TestSession session(true, false, limits, 0U, ServiceKind::PacketChannel);
    session.start_to_active();
    session.open_peer_stream(1U, ytp1::ServiceKind::Packet);
    constexpr std::size_t kPacket = 2730U;
    std::uint64_t sequence = 2U;
    GrantedCredit granted;
    for (int packet = 0; packet < 3; ++packet) {
        std::optional<ReceivedRecord> received;
        session.handler->responder->async_read(
            {}, [&](Result<ReceivedRecord> result) {
                if (result.ok())
                    received.emplace(std::move(result).take_value());
            });
        const std::vector<std::byte> payload(kPacket, std::byte{0x5a});
        session.carrier->deliver(protected_wire(
            0U, sequence++, frame(ytp1::RecordType::Packet, 1U, payload)));
        CHECK(received.has_value());
        received.reset();
        CHECK(session.engine->state() == SessionState::Active);
    }
    scan_granted_credit(session, granted);
    CHECK((granted.stream_increments ==
           std::vector<std::uint32_t>{16U * 1024U, 3U * kPacket}));
}

void test_receive_credit_returns_before_a_blocked_peer_could_stall() {
    // A 6 KiB window with 4 KiB frames. After spending 2.5 KiB the peer
    // holds 3.5 KiB, less than a full frame. Waiting for half the window
    // would strand it, so credit goes back once the window less one frame
    // (2 KiB) is consumed.
    SessionLimits limits = small_window_limits();
    limits.initial_stream_credit = 6U * 1024U;
    TestSession session(true, false, limits);
    session.start_to_active();
    session.open_peer_stream();
    std::uint64_t sequence = 2U;
    deliver_consumed(session, sequence, 2560U);
    GrantedCredit granted;
    scan_granted_credit(session, granted);
    CHECK((granted.stream_increments ==
           std::vector<std::uint32_t>{6U * 1024U, 2560U}));

    // A window no larger than one frame returns every record.
    SessionLimits frame_window = small_window_limits();
    frame_window.initial_stream_credit = 4U * 1024U;
    TestSession single(true, false, frame_window);
    single.start_to_active();
    single.open_peer_stream();
    std::uint64_t single_sequence = 2U;
    deliver_consumed(single, single_sequence, 1024U);
    GrantedCredit single_granted;
    scan_granted_credit(single, single_granted);
    CHECK((single_granted.stream_increments ==
           std::vector<std::uint32_t>{4U * 1024U, 1024U}));
}

// A service's receive cap holds the windows of streams opened to it below
// the session's stream maximum however fast they drain, and a cap below one
// frame still lets the peer send a frame.
void test_service_receive_cap_bounds_its_windows() {
    const SessionLimits limits = small_window_limits();
    for (const auto& [cap, expected] :
         {std::pair<std::uint32_t, std::uint32_t>{8U * 1024U, 8U * 1024U},
          std::pair<std::uint32_t, std::uint32_t>{1024U, 4U * 1024U}}) {
        TestSession session(true, false, limits, cap);
        session.start_to_active(std::chrono::milliseconds(20));
        session.open_peer_stream();
        GrantedCredit granted;
        scan_granted_credit(session, granted);
        CHECK(!granted.stream_increments.empty() &&
              granted.stream_increments.front() == expected);
        std::uint64_t sequence = 2U;
        std::uint64_t sent = 0U;
        std::uint64_t largest = 0U;
        constexpr std::size_t kRecord = 1024U;
        for (int burst = 0; burst < 8; ++burst) {
            scan_granted_credit(session, granted);
            const std::uint64_t stream = granted.stream - sent;
            largest = std::max(largest, stream);
            CHECK(stream <= expected);
            for (std::uint64_t spent = 0U; spent + kRecord <= stream;
                 spent += kRecord) {
                deliver_consumed(session, sequence, kRecord);
                sent += kRecord;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
        }
        CHECK(largest == expected);
        CHECK(session.engine->state() == SessionState::Active);
    }
}

void test_receive_window_grows_to_its_bound_while_drained_quickly() {
    const SessionLimits limits = small_window_limits();
    TestSession session(true, false, limits);
    // The engine times the delayed AUTH answer as a 20 ms round trip.
    session.start_to_active(std::chrono::milliseconds(20));
    session.open_peer_stream();
    GrantedCredit granted;
    std::uint64_t sequence = 2U;
    std::uint64_t sent = 0U;
    std::uint64_t largest_stream = 0U;
    std::uint64_t largest_connection = 0U;
    constexpr std::size_t kRecord = 4U * 1024U;
    // Each burst spends the credit the peer held when it began, then waits
    // one emulated round trip for the grants the burst released. The
    // application consumes every record at once.
    for (int burst = 0; burst < 8; ++burst) {
        scan_granted_credit(session, granted);
        const std::uint64_t stream = granted.stream - sent;
        const std::uint64_t connection = granted.connection - sent;
        CHECK(stream <= limits.max_stream_credit);
        CHECK(connection <= limits.max_connection_credit);
        largest_stream = std::max(largest_stream, stream);
        largest_connection = std::max(largest_connection, connection);
        const std::uint64_t usable = std::min(stream, connection);
        for (std::uint64_t spent = 0U; spent + kRecord <= usable;
             spent += kRecord) {
            deliver_consumed(session, sequence, kRecord);
            sent += kRecord;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    CHECK(largest_stream == limits.max_stream_credit);
    // The connection window keeps one and a half stream windows available.
    CHECK(largest_connection >=
          limits.max_stream_credit + limits.max_stream_credit / 2U);

    // Growth does not let the peer make this side buffer more than the
    // window. With the application no longer reading, the peer can send the
    // credit it holds and not one byte more.
    scan_granted_credit(session, granted);
    const std::vector<std::byte> payload(kRecord);
    auto held = [&] {
        return std::min(granted.stream, granted.connection) - sent;
    };
    CHECK(held() <= limits.max_stream_credit);
    while (held() >= kRecord) {
        session.carrier->deliver(protected_wire(
            0U, sequence++, frame(ytp1::RecordType::Data, 1U, payload)));
        sent += kRecord;
        CHECK(session.engine->state() == SessionState::Active);
    }
    scan_granted_credit(session, granted);
    CHECK(held() < kRecord);
    const std::vector<std::byte> excess(held() + 1U);
    session.carrier->deliver(protected_wire(
        0U, sequence, frame(ytp1::RecordType::Data, 1U, excess)));
    CHECK(session.engine->state() == SessionState::Failed);
}

void test_receive_window_holds_while_the_application_is_slow() {
    const SessionLimits limits = small_window_limits();
    TestSession session(true, false, limits);
    session.start_to_active(std::chrono::milliseconds(20));
    session.open_peer_stream();
    // The application drains half the window every 80 ms, slower than two
    // 20 ms round trips, so the window was not what held the peer back.
    std::uint64_t sequence = 2U;
    constexpr std::size_t kRecord = 4U * 1024U;
    for (int half = 0; half < 3; ++half) {
        deliver_consumed(session, sequence, kRecord);
        deliver_consumed(session, sequence, kRecord);
        std::this_thread::sleep_for(std::chrono::milliseconds(80));
    }
    GrantedCredit granted;
    scan_granted_credit(session, granted);
    CHECK((granted.stream_increments ==
           std::vector<std::uint32_t>{16U * 1024U, 8U * 1024U, 8U * 1024U,
                                      8U * 1024U}));
    CHECK((granted.connection_increments ==
           std::vector<std::uint32_t>{32U * 1024U, 16U * 1024U}));
}

void test_peer_grants_are_bounded_by_the_protocol_not_local_windows() {
    const SessionLimits limits = small_window_limits();
    for (const std::uint32_t stream : {0U, 1U}) {
        TestSession session(true, false, limits);
        session.start_to_active();
        session.open_peer_stream();
        // The peer sizes its own receive windows, so grants far above this
        // side's 128 KiB and 64 KiB maxima are valid.
        std::uint64_t sequence = 2U;
        grant_competing_credit(session, sequence, stream, 16U * 1024U * 1024U);
        // Holding more than 2^30 octets of credit is a protocol failure.
        session.carrier->deliver(protected_wire(
            0U, sequence,
            credit_frame(stream == 0U ? ytp1::RecordType::ConnectionCredit
                                      : ytp1::RecordType::StreamCredit,
                         stream, ytp1::kMaxCreditIncrement)));
        CHECK(session.engine->state() == SessionState::Failed);
    }
}

void test_aged_epoch_rotates_without_a_send() {
    TestSession session;
    session.start_to_active();
    // CAPABILITIES and the connection grant opened epoch 0.
    const auto deadline = session.engine->rotation_deadline();
    CHECK(deadline.has_value());
    int epoch_starts = 0;
    CHECK(session.engine->notify_on_epoch_start([&] { ++epoch_starts; }).ok());
    CHECK(session.engine->notify_on_epoch_start([] {}).code() ==
          StatusCode::AlreadyExists);
    const std::size_t sent = session.carrier->sent.size();
    CHECK(session.engine
              ->rotate_aged_epoch(*deadline - std::chrono::milliseconds(1))
              .ok());
    CHECK(session.carrier->sent.size() == sent);
    CHECK(session.engine->rotate_aged_epoch(*deadline).ok());
    CHECK(session.carrier->sent.size() == sent + 1U);
    CHECK(protected_record_type(session.carrier->sent.back()) ==
          ytp1::RecordType::RekeyInit);
    // Nothing more is due while the rotation waits for its ACK.
    CHECK(!session.engine->rotation_deadline().has_value());
    CHECK(session.engine->rotate_aged_epoch(*deadline + std::chrono::seconds(1))
              .ok());
    CHECK(session.carrier->sent.size() == sent + 1U);
    const auto acknowledgement = rekey_payload(1U, std::byte{2});
    session.carrier->deliver(
        frame(ytp1::RecordType::RekeyAck, 0U, acknowledgement.bytes()));
    CHECK(session.engine->state() == SessionState::Active);

    // An unused epoch never rotates, however old.
    CHECK(!session.engine->rotation_deadline().has_value());
    CHECK(session.engine->rotate_aged_epoch(*deadline + std::chrono::hours(1))
              .ok());
    CHECK(session.carrier->sent.size() == sent + 1U);
    CHECK(epoch_starts == 0);

    // The record that opens epoch 1 reports it once.
    const std::array<std::byte, 8> ping{};
    session.carrier->deliver(
        protected_wire(0U, 1U, frame(ytp1::RecordType::Ping, 0U, ping)));
    CHECK(epoch_starts == 1);
    CHECK((session.trace->sealed.back().epoch == 1U));
    CHECK(session.engine->rotation_deadline().has_value());
    session.carrier->deliver(
        protected_wire(0U, 2U, frame(ytp1::RecordType::Ping, 0U, ping)));
    CHECK(epoch_starts == 1);

    TestSession stopped;
    stopped.start_to_active();
    stopped.engine->stop();
    CHECK(stopped.engine->notify_on_epoch_start([] {}).code() ==
          StatusCode::Closed);
    CHECK(!stopped.engine->rotation_deadline().has_value());
}

void test_session_uses_the_smaller_advertised_epoch() {
    constexpr std::uint32_t kMiB = 1024U * 1024U;
    struct Case final {
        std::uint32_t local;
        std::uint32_t peer;
        std::uint32_t used;
    };
    for (const Case epochs : {Case{4U * kMiB, 2U * kMiB, 2U * kMiB},
                              Case{2U * kMiB, 64U * kMiB, 2U * kMiB}}) {
        SessionLimits limits;
        limits.max_epoch_bytes = epochs.local;
        TestSession session(true, false, limits);
        session.trace->peer_epoch_bytes = epochs.peer;
        session.engine->async_start([](Status) {});
        CHECK(!session.engine->epoch_bytes().has_value());
        const Buffer response = auth_message(ytp1::AuthMessageType::Response,
                                             ytp1::EndpointRole::Client);
        session.carrier->deliver(
            frame(ytp1::RecordType::Auth, 0U, response.bytes()));
        CHECK(session.engine->epoch_bytes() == epochs.used);
        // The peer repeats its own authenticated manifest.
        const auto peer_manifest = capability_bytes(epochs.peer);
        session.carrier->deliver(protected_wire(
            0U, 0U, frame(ytp1::RecordType::Capabilities, 0U, peer_manifest)));
        CHECK(session.engine->state() == SessionState::Active);

        session.open_peer_stream();
        session.carrier->deliver(protected_wire(
            0U, 2U,
            credit_frame(ytp1::RecordType::ConnectionCredit, 0U, 4U * kMiB)));
        session.carrier->deliver(protected_wire(
            0U, 3U,
            credit_frame(ytp1::RecordType::StreamCredit, 1U, 4U * kMiB)));
        const auto send = [&](std::size_t size) {
            session.handler->responder->async_write(
                require(Buffer::allocate(size, size)), {},
                [](Status status, std::size_t) { CHECK(status.ok()); });
        };
        // Rotation starts past half the negotiated epoch, which for 2 MiB is
        // already past the whole of the old fixed 1 MiB.
        auto budget =
            epochs.used / 2U - sent_epoch_payload_bytes(*session.carrier);
        while (budget != 0U) {
            const auto size = std::min<std::size_t>(budget, 64U * 1024U);
            send(size);
            budget -= size;
        }
        CHECK(session.engine->state() == SessionState::Active);
        CHECK(session.trace->rekey_begun.empty());
        send(1U);
        CHECK(session.trace->rekey_begun == std::vector<std::uint32_t>{1U});
    }
}

// Neither side can raise the other's maximum. Limits that leave no common
// epoch end the session after AUTH as Incompatible, before it goes active,
// whichever side's minimum is unmet. A minimum the session epoch meets exactly
// is accepted.
void test_session_refuses_epochs_below_either_minimum() {
    constexpr std::uint32_t kMiB = 1024U * 1024U;
    struct Case final {
        std::uint32_t local_max;
        std::uint32_t local_min;
        std::uint32_t peer_max;
        std::uint32_t peer_min;
        bool compatible;
    };
    for (const Case limits_case :
         {Case{16U * kMiB, 16U * kMiB, 1U * kMiB, 1U * kMiB, false},
          Case{1U * kMiB, 1U * kMiB, 16U * kMiB, 16U * kMiB, false},
          Case{16U * kMiB, 4U * kMiB, 4U * kMiB, 1U * kMiB, true},
          Case{4U * kMiB, 1U * kMiB, 16U * kMiB, 4U * kMiB, true}}) {
        SessionLimits limits;
        limits.max_epoch_bytes = limits_case.local_max;
        limits.min_epoch_bytes = limits_case.local_min;
        // Ending the session completes a pending start, so its result
        // outlives it.
        std::optional<StatusCode> started;
        TestSession session(true, false, limits);
        session.trace->peer_epoch_bytes = limits_case.peer_max;
        session.trace->peer_min_epoch_bytes = limits_case.peer_min;
        session.engine->async_start(
            [&](Status status) { started = status.code(); });
        const Buffer response = auth_message(ytp1::AuthMessageType::Response,
                                             ytp1::EndpointRole::Client);
        session.carrier->deliver(
            frame(ytp1::RecordType::Auth, 0U, response.bytes()));
        if (limits_case.compatible) {
            CHECK(session.engine->epoch_bytes() == 4U * kMiB);
            CHECK(!started.has_value() || *started == StatusCode::Ok);
        } else {
            CHECK(started == StatusCode::Incompatible);
            CHECK(!session.engine->epoch_bytes().has_value());
            CHECK(session.engine->state() != SessionState::Active);
        }
    }

    SessionLimits inverted;
    inverted.max_epoch_bytes = 1U * kMiB;
    inverted.min_epoch_bytes = 2U * kMiB;
    CHECK(validate_session_limits(inverted).code() ==
          StatusCode::InvalidArgument);
}

void test_receive_windows_fit_the_queue_budget() {
    SessionLimits limits;
    CHECK(validate_session_limits(limits).ok());
    limits.max_connection_credit =
        static_cast<std::uint32_t>(limits.max_queued_bytes) + 1U;
    CHECK(validate_session_limits(limits).code() ==
          StatusCode::InvalidArgument);
    limits = {};
    limits.max_stream_credit = limits.max_connection_credit + 1U;
    CHECK(validate_session_limits(limits).code() ==
          StatusCode::InvalidArgument);
    CHECK(validate_session_limits(small_window_limits()).ok());
}

void run_test() {
    test_scoped_byte_wipe();
    test_one_use_records_and_cancellation();
    test_traffic_counts_payload_and_records();
    test_write_half_close_preserves_reads();
    test_shutdown_orders_fin_after_queued_writes();
    test_peer_half_close_preserves_writes();
    test_end_of_stream_is_distinct_from_abort_and_session_end();
    test_authenticated_peer_is_available_only_while_active();
    test_termination_overrides_an_earlier_fin();
    test_partial_credit_does_not_reorder_queued_writes();
    test_pending_write_capacity_admission_and_release();
    test_write_cancelled_during_stream_removal_is_released_once();
    test_pending_write_capacity_is_shared_across_streams();
    test_writes_wait_for_outbound_room();
    test_competing_streams_rotate_across_credit_updates();
    test_competing_streams_skip_stalled_reader();
    test_competing_small_writes_cannot_take_reserved_connection_credit();
    test_reentrant_write_cannot_bypass_competing_stream();
    test_competing_streams_keep_turns_while_a_rekey_is_pending();
    test_stop_retains_engine_through_owner_releasing_callbacks();
    test_session_closed_notification();
    test_pending_read_settled_after_allocation_failure();
    test_stream_registration_allocation_failures();
    test_stream_cancellation_under_allocation_failure();
    test_live_write_publication_allocation_failures();
    test_queue_refusal_survives_diagnostic_allocation_failure();
    test_live_write_inline_completion_reentry();
    test_terminal_responder_allocation_failures();
    test_carrier_failure_settles_write_before_close_notice();
    test_stop_and_destruction_under_allocation_failure();
    test_start_completion_survives_long_failure_status();
    test_stream_cleanup_under_allocation_failure();
    test_dropped_deferred_data_returns_connection_credit();
    test_stop_drains_active_queued_and_rekey_deferred_writes();
    test_peer_stream_construction_allocation_failures();
    test_outer_channel_identity_and_exporter_boundary();
    test_transport_instance_provenance();
    test_rekey_resource_limit_contract();
    test_automatic_rekey_record_limit_and_crossed_rotation();
    test_peer_epoch_stays_open_until_its_first_new_record();
    test_automatic_rekey_byte_limit_and_synchronous_ack();
    test_rotation_keeps_the_room_of_an_admitted_write();
    test_automatic_rekey_send_lifetime();
    test_rekey_controls_have_reserved_queue_capacity();
    test_peer_epoch_record_overshoot_fails_closed();
    test_peer_epoch_byte_overshoot_fails_closed();
    test_inbound_rekey_size_checked_before_provider();
    test_rekey_ack_waits_for_deferred_publication();
    test_rekey_flush_preserves_unpublished_reservations();
    test_stop_during_rekey_flush_settles_remaining_records();
    test_session_budget_ceiling();
    test_rekey_deadline_boundary_and_stale_timer();
    test_rekey_deadline_covers_provider_queue_and_late_ack();
    test_rekey_ack_wire_contract();
    test_rekey_ack_admission_fail_closed();
    test_destination_policy_and_canonical_outbound_open();
    test_open_acceptance_refusal_and_pending_cancellation();
    test_receiver_waits_for_handler_acceptance();
    test_crossed_abort_data_credit_and_terminal_barrier();
    test_crossed_settlement();
    test_graceful_settlement_keeps_crossed_credit_ordered();
    test_unacknowledged_streams_remain_bounded();
    test_cancel_unpublished_open_behind_rekey();
    test_engine_control_backpressure();
    test_shared_credit_progress_with_held_stream();
    test_receive_credit_returns_after_half_a_window();
    test_receive_credit_returns_per_window_at_the_maximum();
    test_receive_credit_returns_before_a_blocked_peer_could_stall();
    test_packet_credit_returns_at_half_the_usable_window();
    test_receive_window_grows_to_its_bound_while_drained_quickly();
    test_service_receive_cap_bounds_its_windows();
    test_receive_window_holds_while_the_application_is_slow();
    test_peer_grants_are_bounded_by_the_protocol_not_local_windows();
    test_receive_windows_fit_the_queue_budget();
    test_aged_epoch_rotates_without_a_send();
    test_peer_rekey_starts_an_aged_rotation();
    test_session_uses_the_smaller_advertised_epoch();
    test_session_refuses_epochs_below_either_minimum();
}

}  // namespace
}  // namespace yume::engine

int main(int argc, char** argv) {
    yume::test::before_allocate_on_any_thread.store(check_test_allocation);

    try {
        if (argc == 2 &&
            std::string_view(argv[1]) == "--shared-credit-progress") {
            yume::engine::test_shared_credit_progress_with_held_stream();
        } else if (argc == 2 &&
                   std::string_view(argv[1]) == "--crossed-settlement") {
            yume::engine::test_crossed_settlement();
        } else if (argc == 2 &&
                   std::string_view(argv[1]) == "--control-backpressure") {
            yume::engine::test_engine_control_backpressure();
        } else {
            if (argc != 1) throw std::invalid_argument("unknown test selector");
            yume::engine::run_test();
        }
        std::cout << "session_engine_test: PASS\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "session_engine_test: FAIL: " << error.what() << '\n';
        return 1;
    }
}
