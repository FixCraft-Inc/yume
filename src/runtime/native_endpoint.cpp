/*
 * YUME - Yume Universal Multiprotocol Engine
 * Copyright (C) 2026 FixCraft Inc.
 * Licensed under the GNU Affero General Public License v3.0 or later.
 */

#include "runtime/native_endpoint.hpp"

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <limits>
#include <optional>
#include <utility>

#if !defined(_WIN32)
#include <sys/resource.h>
#endif

#include <boost/asio/post.hpp>
#include <boost/asio/steady_timer.hpp>

#include "common/service_name.hpp"
#include "engine/buffer.hpp"
#include "runtime/accept_scheduler.hpp"
#include "runtime/cluster_state.hpp"
#include "runtime/egress_limiter.hpp"
#include "runtime/native_credentials.hpp"
#include "providers/socks5_upstream.hpp"
#include "runtime/native_egress_policy.hpp"
#include "runtime/paced_stream.hpp"
#include "providers/h2_duplex_carrier.hpp"
#include "providers/h2_web_front_door.hpp"
#include "providers/openssl_security_provider.hpp"
#include "providers/asio_direct_route_provider.hpp"
#include "providers/direct_route_handler.hpp"
#include "ytp/security.hpp"
#include "stealth/cover_profile.hpp"

namespace yume::runtime {
namespace {
using namespace engine;
using namespace providers;
using Timer = boost::asio::basic_waitable_timer<
    std::chrono::steady_clock, boost::asio::wait_traits<std::chrono::steady_clock>,
    AsioExecutionContext::Executor>;

constexpr std::chrono::seconds kMaxAcceptRetryDelay{10};
// A budget the parser accepts must be one the session engine accepts.
static_assert(config::v1::kMaxQueuedBytes <= kMaxSessionQueuedBytes);
// Every accepted budget gets an H2 carrier window of twice its size.
static_assert(config::v1::kMaxQueuedBytes <= kMaxH2DuplexSessionBudgetBytes);
// The configured credit returns are ones the engine accepts.
static_assert(config::v1::kDefaultCreditReturns ==
                  SessionLimits{}.credit_returns_per_window &&
              config::v1::kMaxCreditReturns == kMaxSessionCreditReturns);
// The configured epoch range is the one YTP/1 advertises and accepts.
static_assert(config::v1::kMinEpochBytes == ytp1::kMinEpochPayloadBytes &&
              config::v1::kMaxEpochBytes == ytp1::kMaxEpochPayloadBytes);

template <typename T>
T require(Result<T> result) {
    if (!result.ok()) throw result.status();
    return std::move(result).take_value();
}

void require(Status status) {
    if (!status.ok()) throw std::move(status);
}

Status copy_status(const Status& status) noexcept {
    return Status::diagnostic(status.code(), status.message());
}

void complete_noexcept(NativeEndpoint::Completion completion,
                       Result<std::shared_ptr<SessionEngine>> result) noexcept {
    if (!completion) return;
    try { completion(std::move(result)); } catch (...) {}
}

// The current credential policy, shared by every service wrapper so that a
// credential reload reaches the next OPEN of sessions already established.
class PolicyHolder final {
public:
    explicit PolicyHolder(std::shared_ptr<const NativeAuthorizationPolicy> policy) noexcept
        : policy_(std::move(policy)) {}
    std::shared_ptr<const NativeAuthorizationPolicy> get() const noexcept {
        std::lock_guard<std::mutex> lock(mutex_);
        return policy_;
    }
    // The replaced policy is released after the lock.
    void set(std::shared_ptr<const NativeAuthorizationPolicy> policy) noexcept {
        std::lock_guard<std::mutex> lock(mutex_);
        policy_.swap(policy);
    }

private:
    mutable std::mutex mutex_;
    std::shared_ptr<const NativeAuthorizationPolicy> policy_;
};

// A server's current session credentials. Accepts stay armed across a
// reload with the graph they were created from, and each session they start
// creates its security provider here, so it authenticates against the
// credentials loaded last.
class CurrentSecurityFactory final : public SessionSecurityProviderFactory {
public:
    explicit CurrentSecurityFactory(
        std::shared_ptr<SessionSecurityProviderFactory> factory)
        : descriptor_(factory->descriptor()), factory_(std::move(factory)) {}

    const ProviderDescriptor& descriptor() const noexcept override {
        return descriptor_;
    }

    Result<std::unique_ptr<SessionSecurityProvider>> create(
        EndpointRole local_role) override {
        std::shared_ptr<SessionSecurityProviderFactory> current;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            current = factory_;
        }
        return current->create(local_role);
    }

    // A factory for another provider or version is refused, as the graph
    // was checked against this descriptor. The replaced factory is released
    // after the lock.
    Status set(
        std::shared_ptr<SessionSecurityProviderFactory> factory) noexcept {
        const auto& next = factory->descriptor();
        if (next.provider_id() != descriptor_.provider_id() ||
            next.kind() != descriptor_.kind() ||
            next.api_version() != descriptor_.api_version() ||
            next.capabilities().bits() != descriptor_.capabilities().bits())
            return Status(StatusCode::ProviderMismatch);
        std::lock_guard<std::mutex> lock(mutex_);
        factory_.swap(factory);
        return Status::success();
    }

private:
    ProviderDescriptor descriptor_;
    mutable std::mutex mutex_;
    std::shared_ptr<SessionSecurityProviderFactory> factory_;
};

// A server's configured egress rate. Every served stream shares it by the
// weight of its authenticated identity.
struct EgressPacing final {
    std::shared_ptr<AsioExecutionContext> context;
    std::shared_ptr<EgressLimiter> limiter;
};

void refuse(StreamHandler::AcceptanceCompletion& completion,
            const std::shared_ptr<StreamResponder>& stream, StatusCode code) noexcept {
    if (completion) {
        try { completion(Status(code)); } catch (...) {}
    }
    if (stream) stream->close(Status(code));
}

// Authentication chooses an identity; it never grants all advertised services.
// Both the current credential policy and the application's policy must pass.
// With a configured egress rate, the handler receives the stream paced by the
// identity's current weight.
class AuthorizedHandler final : public StreamHandler {
public:
    AuthorizedHandler(std::shared_ptr<StreamHandler> handler,
                      std::shared_ptr<const PolicyHolder> policy,
                      std::optional<EgressPacing> pacing)
        : handler_(std::move(handler)), policy_(std::move(policy)), pacing_(std::move(pacing)) {}
    const ProviderDescriptor& descriptor() const noexcept override {
        return handler_->descriptor();
    }
    ServiceKind service_kind() const noexcept override { return handler_->service_kind(); }
    Status authorize(const StreamOpenContext& context) override {
        auto status = policy_->get()->authorize(context);
        return status.ok() ? handler_->authorize(context) : std::move(status);
    }
    void on_open(StreamOpenContext context,
                 std::shared_ptr<StreamResponder> stream) override {
        auto paced = pace(context.peer_evidence().identity(), stream);
        if (!paced.ok()) {
            if (stream) stream->close(Status(paced.status().code()));
            return;
        }
        handler_->on_open(std::move(context), std::move(paced).take_value());
    }
    void async_open(StreamOpenContext context,
                    std::shared_ptr<StreamResponder> stream,
                    AcceptanceCompletion completion) override {
        auto paced = pace(context.peer_evidence().identity(), stream);
        if (!paced.ok()) {
            refuse(completion, stream, paced.status().code());
            return;
        }
        handler_->async_open(std::move(context), std::move(paced).take_value(),
                             std::move(completion));
    }
    void async_route(AuthorizedRouteRequest request,
                     std::shared_ptr<RouteProvider> route_provider,
                     std::shared_ptr<StreamResponder> stream,
                     AcceptanceCompletion completion) override {
        auto paced = pace(request.peer_evidence().identity(), stream);
        if (!paced.ok()) {
            refuse(completion, stream, paced.status().code());
            return;
        }
        handler_->async_route(std::move(request), std::move(route_provider),
                              std::move(paced).take_value(), std::move(completion));
    }
private:
    Result<std::shared_ptr<StreamResponder>> pace(const std::string& identity,
                                                  std::shared_ptr<StreamResponder> stream) {
        if (!pacing_ || !stream) return Result<std::shared_ptr<StreamResponder>>(std::move(stream));
        try {
            return pace_stream(pacing_->context, pacing_->limiter, identity,
                               [policy = policy_, identity] {
                                   return policy->get()->egress_weight(identity);
                               },
                               std::move(stream));
        } catch (const std::bad_alloc&) {
            return Result<std::shared_ptr<StreamResponder>>(Status(StatusCode::ResourceExhausted));
        }
    }

    std::shared_ptr<StreamHandler> handler_;
    std::shared_ptr<const PolicyHolder> policy_;
    std::optional<EgressPacing> pacing_;
};

ProviderRequirement requirement(ProviderKind kind, std::string_view id) {
    auto capabilities = mandatory_capabilities(kind);
    if (kind == ProviderKind::SecureChannel) capabilities = capabilities.with(Capability::Tls13);
    return require(ProviderRequirement::create(kind, std::string(id), 1U, capabilities));
}

// The one provider of each engine layer that every native endpoint composes.
std::vector<ProviderRequirement> composition_requirements() {
    std::vector<ProviderRequirement> requirements;
    requirements.push_back(
        requirement(ProviderKind::ByteChannel, kAsioTcpByteChannelProviderId));
    requirements.push_back(requirement(ProviderKind::SecureChannel,
                                       kTls13SecureChannelProviderId));
    requirements.push_back(
        requirement(ProviderKind::FrontDoor, config::v1::kFrontDoorProvider));
    requirements.push_back(
        requirement(ProviderKind::Carrier, kH2DuplexCarrierProviderId));
    requirements.push_back(
        requirement(ProviderKind::SessionSecurity, kOpenSslSecurityProviderId));
    requirements.push_back(
        requirement(ProviderKind::RouteProvider, kAsioDirectRouteProviderId));
    return requirements;
}

bool valid_options(const NativeEndpointOptions& options) noexcept {
    return options.max_sessions != 0U && options.max_sessions <= 1024U &&
           options.max_pending_starts != 0U &&
           options.max_pending_starts <= 32U &&
           options.max_pending_starts <= options.max_sessions &&
           options.start_timeout > std::chrono::milliseconds::zero() &&
           options.start_timeout <= std::chrono::minutes(5) &&
           options.rekey_ack_timeout > std::chrono::milliseconds::zero() &&
           options.rekey_ack_timeout <= kMaxRekeyAckTimeout;
}

// How a client endpoint reaches its server: the name TLS and the carrier
// authenticate, the port, the address dialed, an optional SOCKS5 proxy with
// its credentials, the TLS provider, the admission key and the byte budget
// the carrier's windows follow.
struct ClientTransport final {
    std::string_view host;
    std::uint16_t port;
    std::string_view dial;
    const config::v1::Socks5Proxy* proxy;
    std::optional<common::Socks5Credentials>* proxy_credentials;
    std::shared_ptr<Tls13SecureChannelProvider> tls;
    std::span<const std::byte, 32> admission;
    std::uint32_t max_queued_bytes;
};

SessionLimits session_limits(const config::v1::ResourceLimits& config) {
    SessionLimits limits;
    limits.max_frame_payload = config.max_frame_bytes();
    limits.max_streams = config.max_streams();
    limits.max_pending_opens = config.max_pending_opens();
    limits.max_control_messages = config.max_control_messages();
    limits.max_queued_bytes = config.max_queued_bytes();
    limits.max_stream_queued_bytes = std::min(limits.max_stream_queued_bytes,
                                              limits.max_queued_bytes);
    limits.max_packet_size = config.max_packet_bytes();
    limits.max_concurrent_rekeys = config.max_rekey_jobs();
    limits.max_epoch_bytes = config.max_epoch_bytes();
    limits.min_epoch_bytes = config.min_epoch_bytes();
    limits.credit_returns_per_window = config.credit_returns_per_window();
    // Receive windows start small and grow while the application keeps up.
    // The connection window may reach the whole byte budget. A stream may
    // reach two thirds of it, the share Chromium allows, so one stalled
    // reader leaves credit for the other streams, but never less than one
    // frame, which the peer must be able to send.
    const std::uint32_t budget = config.max_queued_bytes();
    limits.max_connection_credit = budget;
    limits.initial_connection_credit =
        std::min(limits.initial_connection_credit, budget);
    limits.max_stream_credit =
        std::max(budget - budget / 3U, limits.max_frame_payload);
    limits.initial_stream_credit =
        std::min(limits.initial_stream_credit, limits.max_stream_credit);
    return limits;
}
}  // namespace

engine::Result<std::shared_ptr<const CoverSite>> load_native_cover(
    const config::v1::Config& config,
    const std::filesystem::path& config_base_directory) {
    using Loaded = engine::Result<std::shared_ptr<const CoverSite>>;
    const auto* cover = std::get_if<config::v1::StaticCover>(&config.cover());
    if (cover == nullptr)
        return Loaded(Status(StatusCode::FailedPrecondition,
                             "native reverse-proxy cover is not implemented"));
    auto root = std::filesystem::path(cover->root().path());
    if (root.is_relative()) root = config_base_directory / root;
    return providers::load_profile_cover(root, cover_profile::active());
}

namespace {

// The sessions of each authenticated identity across a server's contexts,
// in admission order, for max_sessions. Victims are chosen under the lock
// and stopped by the caller after it, since stop runs teardown callbacks.
// An endpoint whose sessions the registry may mark replaced. It stops them
// on its own context, since a session's teardown runs its completions on
// the calling thread.
class ReplacementOwner {
public:
    // Any thread, without allocating.
    virtual void replacements_marked() noexcept = 0;

protected:
    ~ReplacementOwner() = default;
};

class SessionRegistry final {
public:
    using Owners = std::vector<std::shared_ptr<ReplacementOwner>>;

    // Records an admitted session of `owner`, then marks the identity's
    // oldest sessions beyond `limit` (zero: none) replaced and returns their
    // owners, to be told after the call. Throws std::bad_alloc, recording
    // nothing.
    Owners admit(const std::string& identity, std::size_t limit,
                 const std::shared_ptr<SessionEngine>& session,
                 std::weak_ptr<ReplacementOwner> owner) {
        std::lock_guard lock(mutex_);
        auto& entries = by_identity_[identity];
        Owners owners;
        owners.reserve(entries.size() + 1U);
        entries.push_back(
            {++admissions_, session, session.get(), std::move(owner), false});
        mark_beyond_locked(entries, limit, owners);
        return owners;
    }

    // Marks one oldest excess session at a time, then notifies its owner
    // outside the lock. A lowered bound must hold even when allocating an
    // owner-return vector would fail. No entry reference crosses the unlock.
    void trim(const std::string& identity, std::size_t limit) noexcept {
        if (limit == 0U) return;
        for (;;) {
            std::shared_ptr<ReplacementOwner> owner;
            {
                std::lock_guard lock(mutex_);
                const auto found = by_identity_.find(identity);
                if (found == by_identity_.end()) return;
                auto& entries = found->second;
                const auto counts = [](const Entry& entry) {
                    return !entry.replaced && !entry.session.expired();
                };
                std::size_t live = 0U;
                for (const auto& entry : entries)
                    live += counts(entry) ? 1U : 0U;
                for (auto& entry : entries) {
                    if (live <= limit) return;
                    if (!counts(entry)) continue;
                    entry.replaced = true;
                    --live;
                    owner = entry.owner.lock();
                    if (owner) break;
                }
            }
            if (owner) owner->replacements_marked();
        }
    }

    // Whether a newer session of the identity replaced `session`.
    bool replaced(const std::string& identity,
                  const SessionEngine* session) noexcept {
        std::lock_guard lock(mutex_);
        const auto found = by_identity_.find(identity);
        if (found == by_identity_.end()) return false;
        for (const auto& entry : found->second) {
            if (entry.address == session && !entry.session.expired())
                return entry.replaced;
        }
        return false;
    }

    void forget(const std::string& identity,
                const SessionEngine* session) noexcept {
        std::lock_guard lock(mutex_);
        const auto found = by_identity_.find(identity);
        if (found == by_identity_.end()) return;
        auto& entries = found->second;
        std::erase_if(entries, [session](const Entry& entry) {
            return entry.address == session || entry.session.expired();
        });
        if (entries.empty()) by_identity_.erase(found);
    }

private:
    struct Entry final {
        std::uint64_t admitted;
        // An expired entry no longer counts, so a later session at the same
        // address never matches it.
        std::weak_ptr<SessionEngine> session;
        const SessionEngine* address;
        std::weak_ptr<ReplacementOwner> owner;
        bool replaced;
    };

    // Owners has room for every entry, so this does not allocate.
    static void mark_beyond_locked(std::vector<Entry>& entries,
                                   std::size_t limit, Owners& owners) noexcept {
        if (limit == 0U) return;
        std::size_t live = 0U;
        const auto counts = [](const Entry& entry) {
            return !entry.replaced && !entry.session.expired();
        };
        for (const auto& entry : entries) live += counts(entry) ? 1U : 0U;
        // Entries stay in admission order, so the oldest come first.
        for (auto& entry : entries) {
            if (live <= limit) break;
            if (!counts(entry)) continue;
            entry.replaced = true;
            --live;
            if (auto owner = entry.owner.lock())
                owners.push_back(std::move(owner));
        }
    }

    std::mutex mutex_;
    std::uint64_t admissions_{0U};
    std::unordered_map<std::string, std::vector<Entry>> by_identity_;
};

void tell_owners(const SessionRegistry::Owners& owners) noexcept {
    for (const auto& owner : owners) owner->replacements_marked();
}

}  // namespace

struct NativeServerShare::Impl final {
    std::vector<std::shared_ptr<H2WebListenerShare>> listeners;
    std::shared_ptr<admission::ReplayCache> replay;
    SessionRegistry sessions;
    // Filled by the first endpoint created with the share, then only read.
    std::mutex mutex;
    std::shared_ptr<PolicyHolder> policy;
    std::shared_ptr<CurrentSecurityFactory> security;
    std::shared_ptr<EgressLimiter> limiter;
};

Result<std::shared_ptr<NativeServerShare>> NativeServerShare::create(
    std::vector<std::shared_ptr<H2WebListenerShare>> listeners) {
    if (listeners.empty() ||
        std::any_of(listeners.begin(), listeners.end(),
                    [](const auto& listener) { return !listener; }))
        return Result<std::shared_ptr<NativeServerShare>>(
            Status(StatusCode::InvalidArgument));
    try {
        auto impl = std::make_unique<Impl>();
        impl->listeners = std::move(listeners);
        const auto sizing = native_admission_replay_sizing(
            H2WebFrontDoorLimits{}.connection_timeout);
        impl->replay = std::make_shared<admission::ReplayCache>(
            sizing.max_entries, sizing.ttl_seconds);
        return Result<std::shared_ptr<NativeServerShare>>(
            std::shared_ptr<NativeServerShare>(
                new NativeServerShare(std::move(impl))));
    } catch (const std::bad_alloc&) {
        return Result<std::shared_ptr<NativeServerShare>>(
            Status(StatusCode::ResourceExhausted));
    }
}

NativeServerShare::NativeServerShare(std::unique_ptr<Impl> impl) noexcept
    : impl_(std::move(impl)) {}
NativeServerShare::~NativeServerShare() noexcept = default;

struct NativeEndpoint::State final : std::enable_shared_from_this<State>,
                                     AcceptScheduler::Driver,
                                     ReplacementOwner {
    // The engine can stop on another thread. Reserve its delivery task before
    // publishing the session, so shutdown does not allocate an Asio handler.
    struct SessionEnd final {
        SessionEnd(std::shared_ptr<AsioExecutionContext> execution,
                   std::weak_ptr<State> endpoint, std::size_t slot, std::uint64_t version)
            : context(std::move(execution)), owner(std::move(endpoint)), index(slot), generation(version),
              delivery([](void* value) noexcept {
                  auto& notice = *static_cast<SessionEnd*>(value);
                  if (const auto endpoint_owner = notice.owner.lock())
                      endpoint_owner->ended(notice.index, notice.generation, std::move(notice.reason));
              }) {}
        std::shared_ptr<AsioExecutionContext> context;
        std::weak_ptr<State> owner;
        std::size_t index;
        std::uint64_t generation;
        Status reason;
        ControlTask delivery;
    };

    // The engine reports a fresh outbound epoch on its sending thread, so the
    // re-arm of the rekey watchdog also travels in a reserved task.
    struct EpochStart final {
        EpochStart(std::shared_ptr<AsioExecutionContext> execution,
                   std::weak_ptr<State> endpoint, std::size_t slot,
                   std::uint64_t version)
            : context(std::move(execution)),
              owner(std::move(endpoint)),
              index(slot),
              generation(version),
              delivery([](void* value) noexcept {
                  auto& notice = *static_cast<EpochStart*>(value);
                  if (const auto endpoint_owner = notice.owner.lock())
                      endpoint_owner->epoch_started(notice.index,
                                                    notice.generation);
              }) {}
        std::shared_ptr<AsioExecutionContext> context;
        std::weak_ptr<State> owner;
        std::size_t index;
        std::uint64_t generation;
        ControlTask delivery;
    };

    struct Slot final {
        explicit Slot(AsioExecutionContext::Executor executor)
            : timer(executor), rekey_timer(executor) {}
        Timer timer;
        Timer rekey_timer;
        std::shared_ptr<SessionBootstrap> bootstrap;
        std::shared_ptr<SessionEngine> session;
        Completion completion;
        std::uint64_t generation{0U};
        // Server sessions: the authenticated identity, the admission order and
        // whether a newer session of that identity already replaced this one.
        std::string peer_identity;
        std::uint64_t admitted{0U};
        std::chrono::steady_clock::time_point admitted_at{};
        bool evicted{false};
        bool starting{false};
        bool timed_out{false};
        bool deadline_armed{false};
        Timer::time_point deadline{};
        // Automatic accepts settle through the scheduler, not a completion.
        AcceptScheduler::Clock::time_point armed_at{};
        std::size_t listener{0U};
        bool automatic{false};
    };

    State(std::shared_ptr<AsioExecutionContext> execution,
          EndpointRole endpoint_role, NativeEndpointOptions bounds,
          SessionLimits limits)
        : context(std::move(execution)),
          role(endpoint_role),
          options(std::move(bounds)),
          session_bounds(limits),
          close_task([](void* value) noexcept {
              static_cast<State*>(value)->close_on_context();
          }),
          replace_task([](void* value) noexcept {
              static_cast<State*>(value)->replace_on_context();
          }),
          sweep_task([](void* value) noexcept {
              static_cast<State*>(value)->end_unrecognized();
          }) {
        slots.reserve(options.max_sessions);
        for (std::size_t index = 0U; index < options.max_sessions; ++index)
            slots.push_back(std::make_unique<Slot>(context->executor()));
    }

    ~State() noexcept {
        // Also covers construction failing after a listener has been opened.
        for (const auto& listener : listeners) listener->close();
        if (tcp) tcp->cancel();
    }

    NativeServerShare::Impl* share() const noexcept {
        return options.served ? &options.served->impl() : nullptr;
    }

    void request_close() noexcept {
        if (closing.exchange(true, std::memory_order_acq_rel)) return;
        context->submit(close_task, shared_from_this());
    }

    // The publishing context must reach every endpoint after switching the
    // credential holders without allocating another Asio handler. The
    // reserved mailbox task coalesces requests and reads the latest policy.
    void request_sweep() noexcept {
        if (closing.load(std::memory_order_acquire)) return;
        if (context->running_in_this_thread()) {
            end_unrecognized();
        } else {
            context->submit(sweep_task, shared_from_this());
        }
    }

    // Served endpoints: the registry marked sessions of this endpoint
    // replaced, possibly from another context's thread.
    void replacements_marked() noexcept override {
        if (replace_queued.exchange(true, std::memory_order_acq_rel)) return;
        context->submit(replace_task, shared_from_this());
    }

    // On the context: stops each session the registry marked replaced.
    void replace_on_context() noexcept {
        replace_queued.store(false, std::memory_order_release);
        auto* served = share();
        if (!served) return;
        for (const auto& slot : slots) {
            if (!slot->session || slot->evicted ||
                !served->sessions.replaced(slot->peer_identity,
                                           slot->session.get()))
                continue;
            slot->evicted = true;
            slot->session->stop(Status::diagnostic(
                StatusCode::ResourceExhausted,
                "a newer session for this identity replaced it"));
        }
    }

    // Registers a client endpoint's byte channel, secure channel and carrier.
    void register_client_transport(EngineBuilder& builder,
                                   const ClientTransport& transport) {
        if (transport.proxy) {
            // The proxy reaches the server, so only the proxy's own numeric
            // address is dialed here and nothing is resolved.
            tcp = require(AsioTcpByteChannelProvider::create(
                context, transport.proxy->address(), transport.proxy->port(),
                {}, options.socket_protector));
            require(builder.register_byte_channel_provider(
                require(Socks5UpstreamProvider::create(
                    context, tcp, std::string(transport.dial), transport.port,
                    std::move(*transport.proxy_credentials)))));
        } else {
            tcp = require(AsioTcpByteChannelProvider::create(
                context, std::string(transport.dial), transport.port, {},
                options.socket_protector, options.resolver));
            require(builder.register_byte_channel_provider(tcp));
        }
        require(builder.register_secure_channel_provider(transport.tls));
        require(builder.register_carrier_provider(
            require(H2DuplexCarrierProvider::create(
                context->affinity(), make_asio_h2_dispatch(context),
                {std::string(transport.host), transport.port,
                 h2_duplex_limits_for_budget(transport.max_queued_bytes),
                 options.outer_carrier_trace},
                transport.admission))));
    }

    void close_on_context() noexcept {
        for (const auto& listener : listeners) listener->close();
        for (const auto& timer : retry_timers) {
            providers::cancel_timer(*timer);
        }
        for (const auto& slot : slots) {
            providers::cancel_timer(slot->timer);
            providers::cancel_timer(slot->rekey_timer);
            if (slot->bootstrap) slot->bootstrap->cancel();
            if (slot->session) slot->session->stop(Status(StatusCode::Closed));
        }
        // Bootstraps cancel their pending connects, and each session ends its
        // own connection. The client's I/O is not cancelled here, so a
        // graceful carrier close still reaches the server.
        if (owns_route_provider) options.route_provider->cancel();
        if (owns_resolver) options.resolver->close();
    }

    void settled(std::size_t index, std::uint64_t generation,
                 Result<std::shared_ptr<SessionEngine>> result) noexcept {
        auto& slot = *slots[index];
        if (!slot.starting || slot.generation != generation) {
            if (result.ok()) result.value()->stop(Status(StatusCode::Closed));
            return;
        }
        providers::cancel_timer(slot.timer);
        slot.starting = false;
        --pending_starts;
        auto bootstrap = std::move(slot.bootstrap);
        // A moved-from std::function may still own its captures on libc++.
        // Release the slot's startup owner before invoking its one-shot result.
        auto completion = std::exchange(slot.completion, {});
        // A busy executor can deliver completion before an expired timer's
        // handler. Cancellation of that handler must not turn an overrun into
        // success. Idle server accepts have no armed deadline to inspect.
        slot.timed_out = slot.timed_out ||
            (slot.deadline_armed && Timer::clock_type::now() >= slot.deadline);
        if (closing.load(std::memory_order_acquire) || slot.timed_out) {
            if (result.ok()) result.value()->stop(Status(StatusCode::Cancelled));
            result = Result<std::shared_ptr<SessionEngine>>(Status::diagnostic(
                slot.timed_out ? StatusCode::Cancelled : StatusCode::Closed,
                slot.timed_out ? "native session start deadline expired"
                               : "native endpoint closed"));
        }
        if (result.ok()) {
            auto status = observe_session(index, result.value());
            if (status.ok()) status = observe_epochs(index, result.value());
            if (status.ok()) {
                slot.session = result.value();
                status = arm_rekey_watchdog(index, generation);
            }
            if (status.ok()) status = admit_identity(index);
            if (!status.ok()) {
                slot.session.reset();
                result.value()->stop(copy_status(status));
                result = Result<std::shared_ptr<SessionEngine>>(std::move(status));
            } else {
                live_sessions.fetch_add(1U);
            }
        }
        if (slot.automatic) {
            accepts->settled(slot.listener, slot.armed_at, result.ok());
            return;
        }
        complete_noexcept(std::move(completion), std::move(result));
    }

    // A new server session whose identity is at its configured max_sessions
    // replaces that identity's oldest sessions. A client reconnecting after a
    // network change thus replaces its own half-open session instead of being
    // refused until the server notices it.
    Status admit_identity(std::size_t index) noexcept {
        auto& slot = *slots[index];
        slot.admitted = ++admissions;
        slot.admitted_at = std::chrono::steady_clock::now();
        slot.evicted = false;
        slot.peer_identity.clear();
        if (role != EndpointRole::Server || !policy) return Status::success();
        try {
            const auto peer = slot.session->authenticated_peer();
            if (!peer.ok()) return copy_status(peer.status());
            slot.peer_identity = peer.value().identity();
        } catch (const std::bad_alloc&) {
            return Status(StatusCode::ResourceExhausted);
        } catch (...) {
            return Status(StatusCode::Internal);
        }
        const auto current = policy->get();
        // A session that authenticated against the previous graph while a
        // reload removed its identity must not survive the reload.
        if (!current->recognizes(slot.peer_identity))
            return Status::diagnostic(StatusCode::PermissionDenied,
                                      "credential was revoked");
        const auto limit = current->max_sessions(slot.peer_identity);
        if (auto* served = share()) {
            // The identity's sessions may live on other contexts, and the
            // registry chooses among all of them.
            SessionRegistry::Owners owners;
            try {
                owners = served->sessions.admit(slot.peer_identity, limit,
                                                slot.session, weak_from_this());
            } catch (...) {
                return Status(StatusCode::ResourceExhausted);
            }
            tell_owners(owners);
            return Status::success();
        }
        evict_beyond_limit(slot.peer_identity, limit);
        return Status::success();
    }

    // Ends the identity's oldest sessions until at most limit remain. Zero
    // means no configured bound.
    void evict_beyond_limit(const std::string& identity, std::size_t limit) noexcept {
        if (limit == 0U) return;
        for (;;) {
            std::size_t count = 0U;
            Slot* oldest = nullptr;
            for (const auto& other : slots) {
                if (!other->session || other->evicted || other->peer_identity != identity) continue;
                ++count;
                if (!oldest || other->admitted < oldest->admitted) oldest = other.get();
            }
            if (count <= limit || !oldest) return;
            oldest->evicted = true;
            oldest->session->stop(Status::diagnostic(
                StatusCode::ResourceExhausted,
                "a newer session for this identity replaced it"));
        }
    }

    // Server only, on the context. Loads the credential stores again, gives
    // every later session the new security factory, publishes the new policy
    // to every established session's next OPEN, and ends sessions whose
    // identity is gone or beyond a lowered max_sessions. The listener's TLS
    // material stays loaded, and a changed admission key is refused because
    // clients using the new key could not be admitted. On any failure the
    // previous credentials remain in force.
    Status reload(
        const NativeEndpoint::PrepareClusterReload& prepare) noexcept {
        if (role != EndpointRole::Server || !reload_inputs)
            return Status::diagnostic(
                StatusCode::FailedPrecondition,
                "only a server endpoint reloads credentials");
        if (closing.load(std::memory_order_acquire)) return Status(StatusCode::Closed);
        try {
            auto& inputs = *reload_inputs;
            auto credentials = require(load_native_credentials(inputs.config, inputs.base_directory, {}));
            const auto next = credentials.admission_key.bytes();
            const auto loaded = inputs.admission_key.bytes();
            if (!std::equal(next.begin(), next.end(), loaded.begin()))
                throw Status(StatusCode::FailedPrecondition,
                    "the admission key changed; restart the daemon to apply it");
            if (cluster && credentials.cluster) {
                if (credentials.cluster->cluster != cluster->cluster)
                    throw Status(StatusCode::FailedPrecondition,
                                 "the cluster list names another operator; "
                                 "restart the daemon to apply it");
                if (credentials.cluster->serial < cluster->serial)
                    throw Status(StatusCode::FailedPrecondition,
                                 "the cluster list's serial is older than the "
                                 "loaded list's");
            }
            if (prepare) {
                auto prepared = prepare(
                    credentials.cluster ? &*credentials.cluster : nullptr);
                if (!prepared.ok()) return prepared;
            }
            // The newer serial is saved before anything switches, so a
            // failed write leaves the previous credentials in force.
            if (credentials.cluster && credentials.cluster->serial >
                                           credentials.cluster->saved_serial) {
                require(yume::runtime::cluster::write_state(
                    credentials.cluster->state, {credentials.cluster->cluster,
                                                 credentials.cluster->serial}));
                credentials.cluster->saved_serial = credentials.cluster->serial;
            }
            require(inputs.security->set(credentials.security_factory));
            policy->set(credentials.authorization);
            cluster = std::move(credentials.cluster);
            end_unrecognized();
            return Status::success();
        } catch (const Status& status) {
            return copy_status(status);
        } catch (const std::bad_alloc&) {
            return Status(StatusCode::ResourceExhausted);
        } catch (...) {
            return Status(StatusCode::Internal);
        }
    }

    // Ends sessions whose identity the current policy no longer recognizes,
    // then the oldest beyond each identity's limit.
    void end_unrecognized() noexcept {
        if (closing.load(std::memory_order_acquire) ||
            role != EndpointRole::Server || !policy)
            return;
        const auto current = policy->get();
        for (const auto& slot : slots) {
            if (!slot->session || slot->evicted ||
                current->recognizes(slot->peer_identity))
                continue;
            slot->evicted = true;
            slot->session->stop(Status::diagnostic(StatusCode::PermissionDenied,
                                                   "credential was revoked"));
        }
        for (const auto& slot : slots) {
            if (!slot->session || slot->evicted) continue;
            const auto limit = current->max_sessions(slot->peer_identity);
            if (auto* served = share()) {
                served->sessions.trim(slot->peer_identity, limit);
            } else {
                evict_beyond_limit(slot->peer_identity, limit);
            }
        }
    }

    void epoch_started(std::size_t index, std::uint64_t generation) noexcept {
        auto& slot = *slots[index];
        if (slot.generation != generation || !slot.session ||
            closing.load(std::memory_order_acquire))
            return;
        const auto armed = arm_rekey_watchdog(index, generation);
        if (!armed.ok()) slot.session->stop(copy_status(armed));
    }

    Status observe_epochs(
        std::size_t index,
        const std::shared_ptr<SessionEngine>& session) noexcept {
        try {
            auto notice = std::make_shared<EpochStart>(
                context, weak_from_this(), index, slots[index]->generation);
            return session->notify_on_epoch_start([notice]() noexcept {
                notice->context->submit(notice->delivery, notice);
            });
        } catch (const std::bad_alloc&) {
            return Status(StatusCode::ResourceExhausted);
        } catch (...) {
            return Status(StatusCode::Internal);
        }
    }

    Status observe_session(std::size_t index, const std::shared_ptr<SessionEngine>& session) noexcept {
        try {
            auto notice = std::make_shared<SessionEnd>(context, weak_from_this(), index, slots[index]->generation);
            return session->notify_when_closed([notice](Status reason) noexcept {
                notice->reason = std::move(reason);
                notice->context->submit(notice->delivery, notice);
            });
        } catch (const std::bad_alloc&) {
            return Status(StatusCode::ResourceExhausted);
        } catch (...) {
            return Status(StatusCode::Internal);
        }
    }

    void ended(std::size_t index, std::uint64_t generation, Status reason) noexcept {
        auto& slot = *slots[index];
        if (slot.generation != generation || !slot.session) return;
        providers::cancel_timer(slot.rekey_timer);
        auto session = std::move(slot.session);
        live_sessions.fetch_sub(1U);
        if (auto* served = share())
            served->sessions.forget(slot.peer_identity, session.get());
        if (options.session_ended) {
            try { options.session_ended(std::move(session), std::move(reason)); } catch (...) {}
        }
    }

    Status arm_rekey_watchdog(std::size_t index, std::uint64_t generation) noexcept {
        try {
            auto& slot = *slots[index];
            if (!slot.session || closing.load(std::memory_order_acquire))
                return Status(StatusCode::Closed);
            const auto now = Timer::clock_type::now();
            auto next = now + session_bounds.rekey_ack_timeout;
            if (const auto deadline = slot.session->rekey_deadline())
                next = std::min(next, *deadline);
            // With limits.idle_epoch_rotation, an epoch that has carried
            // records rotates at its age limit here, so the next send need not
            // wait for REKEY_ACK. A later epoch re-arms this timer through
            // epoch_started(). Without it the next send rotates the epoch.
            if (const auto rotation = slot.session->rotation_deadline();
                rotation && rotate_idle_epochs)
                next = std::min(next, *rotation);
            // A new INIT starts at or after this poll, so its deadline cannot
            // precede now + timeout. An existing earlier deadline is selected
            // above. Polling therefore adds no timeout interval to expiry.
            slot.rekey_timer.expires_at(next);
            const auto self = shared_from_this();
            slot.rekey_timer.async_wait(
                [self, index, generation](boost::system::error_code error) noexcept {
                    auto& current = *self->slots[index];
                    if (current.generation != generation || !current.session ||
                        self->closing.load(std::memory_order_acquire)) return;
                    auto session = current.session;
                    if (error) {
                        if (error != boost::asio::error::operation_aborted)
                            session->stop(Status::diagnostic(
                                StatusCode::Internal,
                                "native rekey watchdog failed"));
                        return;
                    }
                    if (session->expire_rekey(Timer::clock_type::now()) ||
                        session->state() != SessionState::Active) return;
                    // A failed start has already failed the session.
                    if (self->rotate_idle_epochs &&
                        !session->rotate_aged_epoch(Timer::clock_type::now())
                             .ok())
                        return;
                    const auto armed = self->arm_rekey_watchdog(index, generation);
                    if (!armed.ok()) session->stop(copy_status(armed));
                });
            return Status::success();
        } catch (const std::bad_alloc&) {
            return Status(StatusCode::ResourceExhausted);
        } catch (...) {
            return Status(StatusCode::Internal);
        }
    }

    Status arm_deadline(std::size_t index, std::uint64_t generation) noexcept {
        try {
            auto& slot = *slots[index];
            const auto self = shared_from_this();
            slot.deadline = Timer::clock_type::now() + options.start_timeout;
            slot.timer.expires_at(slot.deadline);
            slot.timer.async_wait([self, index, generation](boost::system::error_code error) noexcept {
                auto& current = *self->slots[index];
                if (error || !current.starting || current.generation != generation) return;
                current.timed_out = true;
                if (current.bootstrap) current.bootstrap->cancel();
            });
            slot.deadline_armed = true;
            return Status::success();
        } catch (const std::bad_alloc&) {
            return Status(StatusCode::ResourceExhausted);
        } catch (...) {
            return Status(StatusCode::Internal);
        }
    }

    Status start(Completion completion, std::size_t listener_index) {
        context->require_context();
        if (!completion || (role == EndpointRole::Client ? listener_index != 0U
                                  : listener_index >= listeners.size()))
            return Status(StatusCode::InvalidArgument);
        if (closing.load(std::memory_order_acquire)) return Status(StatusCode::Closed);
        if (accepts && accepts->started()) return Status(StatusCode::FailedPrecondition);
        return begin_start(std::move(completion), listener_index, false, {});
    }

    // Manual starts deliver their completion. Automatic starts report to the
    // accept scheduler and carry no completion.
    Status begin_start(Completion completion, std::size_t listener_index, bool automatic,
                       AcceptScheduler::Clock::time_point armed_at) {
        if (closing.load(std::memory_order_acquire)) return Status(StatusCode::Closed);
        if (pending_starts >= options.max_pending_starts)
            return Status(StatusCode::ResourceExhausted);
        std::size_t index = 0U;
        for (; index < slots.size(); ++index)
            if (!slots[index]->starting && !slots[index]->session) break;
        if (index == slots.size()) return Status(StatusCode::ResourceExhausted);
        auto& slot = *slots[index];
        // Never wrap a generation while cancelled timer callbacks may exist.
        if (slot.generation == std::numeric_limits<std::uint64_t>::max())
            return Status(StatusCode::ResourceExhausted);
        slot.session.reset();
        slot.deadline_armed = false;
        Completion handler;
        SessionBootstrap::CarrierReady carrier_ready;
        const auto generation = ++slot.generation;
        try {
            auto bootstrap = role == EndpointRole::Client
                ? SessionBootstrap::create(graph, session_bounds)
                : SessionBootstrap::create(graph, listeners[listener_index], session_bounds);
            if (!bootstrap.ok()) return copy_status(bootstrap.status());
            const auto self = shared_from_this();
            // Prepare callback ownership before accepting the operation. The
            // server arms its deadline only after FrontDoor promotes a carrier;
            // failing to arm it then refuses startup and closes that carrier.
            handler = [self, index, generation](auto result) noexcept {
                self->settled(index, generation, std::move(result));
            };
            if (role == EndpointRole::Server) {
                carrier_ready = [self, index, generation]() noexcept {
                    const auto& current = *self->slots[index];
                    if (self->closing.load(std::memory_order_acquire) ||
                        !current.starting || current.generation != generation)
                        return Status(StatusCode::Closed);
                    return self->arm_deadline(index, generation);
                };
            } else {
                const auto armed = arm_deadline(index, generation);
                if (!armed.ok()) return armed;
            }
            slot.bootstrap = std::move(bootstrap).take_value();
            slot.completion = std::move(completion);
            slot.armed_at = armed_at;
            slot.listener = listener_index;
            slot.automatic = automatic;
            slot.starting = true;
            slot.timed_out = false;
            ++pending_starts;
        } catch (const std::bad_alloc&) {
            return Status(StatusCode::ResourceExhausted);
        } catch (...) {
            return Status(StatusCode::Internal);
        }
        auto owner = slot.bootstrap; // Completion is permitted inline.
        // Bootstrap contains failures after accepting completion and waits for
        // owned provider settlement. Only synchronous refusal permits local
        // settlement. Never translate a post-acceptance exception into refusal
        // or cancellation into early slot reuse.
        const auto status = owner->async_start({}, std::move(handler),
                                               std::move(carrier_ready));
        if (!status.ok()) settled(index, generation,
            Result<std::shared_ptr<SessionEngine>>(copy_status(status)));
        return Status::success();
    }

    Status start_accepting(NativeAcceptOptions accept, NativeEndpoint::AcceptFailure on_failure) {
        context->require_context();
        if (!accepts || !on_failure || accept.pending_per_listener == 0U ||
            accept.pending_per_listener > options.max_pending_starts / listeners.size() ||
            accept.retry_delay <= std::chrono::milliseconds::zero() ||
            accept.retry_delay > kMaxAcceptRetryDelay)
            return Status(StatusCode::InvalidArgument);
        if (closing.load(std::memory_order_acquire)) return Status(StatusCode::Closed);
        if (accepts->started() || pending_starts != 0U)
            return Status(StatusCode::FailedPrecondition);
        accept_failure = std::move(on_failure);
        auto started = accepts->start(accept.pending_per_listener, accept.retry_delay);
        if (!started.ok()) accept_failure = nullptr;
        return started;
    }

    // AcceptScheduler::Driver. Every call runs on the endpoint context.
    Status start_accept(std::size_t lane, AcceptScheduler::Clock::time_point armed_at) noexcept override {
        try {
            return begin_start({}, lane, true, armed_at);
        } catch (...) {
            return Status::diagnostic(
                StatusCode::Internal,
                "automatic native accept could not start");
        }
    }
    bool schedule_retry(std::size_t lane, std::chrono::milliseconds delay) noexcept override {
        try {
            auto& timer = *retry_timers[lane];
            const auto self = shared_from_this();
            timer.expires_after(delay);
            // Close cancels this wait. Its handler still runs during drain and
            // then starts nothing, releasing the state it retains.
            timer.async_wait([self, lane](boost::system::error_code) noexcept {
                self->accepts->retry_due(lane);
            });
            return true;
        } catch (...) {
            return false;
        }
    }
    bool listener_stopped(std::size_t lane) const noexcept override {
        return listeners[lane]->closed();
    }
    bool owner_closing() const noexcept override {
        return closing.load(std::memory_order_acquire);
    }
    AcceptScheduler::Clock::time_point now() const noexcept override {
        return AcceptScheduler::Clock::now();
    }
    void failed(Status status) noexcept override {
        request_close();
        auto report = std::move(accept_failure);
        if (!report) return;
        try { report(std::move(status)); } catch (...) {}
    }

    std::shared_ptr<AsioExecutionContext> context;
    EndpointRole role;
    NativeEndpointOptions options;
    SessionLimits session_bounds;
    // limits.idle_epoch_rotation of this endpoint's configuration.
    bool rotate_idle_epochs{false};
    std::shared_ptr<const EngineGraph> graph;
    std::shared_ptr<AsioTcpByteChannelProvider> tcp;
    std::vector<std::shared_ptr<H2WebFrontDoor>> listeners;
    std::vector<std::unique_ptr<Slot>> slots;
    std::vector<std::unique_ptr<Timer>> retry_timers; // One per server listener.
    std::optional<AcceptScheduler> accepts; // Servers with listeners only.
    NativeEndpoint::AcceptFailure accept_failure;
    std::size_t pending_starts{0U};
    // Delivered sessions not yet ended, for load() from any thread.
    std::atomic<std::size_t> live_sessions{0U};
    std::atomic<bool> closing{false};
    bool owns_route_provider{false}; // Acquired only after endpoint publication can succeed.
    bool owns_resolver{false}; // Likewise.
    // Current credential policy, shared with the service wrappers, and the
    // admission counter that orders sessions for replacement.
    std::shared_ptr<PolicyHolder> policy;
    std::uint64_t admissions{0U};
    // What a server reload reads and replaces. The admission key must not
    // change.
    struct ReloadInputs final {
        config::v1::Config config;
        std::filesystem::path base_directory;
        std::shared_ptr<CurrentSecurityFactory> security;
        NativeAdmissionKey admission_key;
    };
    std::optional<ReloadInputs> reload_inputs;
    // A server's verified cluster membership, replaced by a reload.
    std::optional<NativeClusterCredentials> cluster;
    // A client's circuits credentials.
    std::optional<NativeCircuitCredentials> circuits;
    ControlTask close_task;
    ControlTask replace_task;
    ControlTask sweep_task;
    std::atomic<bool> replace_queued{false};
};

Result<std::shared_ptr<NativeEndpoint>> NativeEndpoint::create(
    std::shared_ptr<AsioExecutionContext> context, const config::v1::Config& config,
    const std::filesystem::path& base_directory, std::vector<NativeServiceBinding> services,
    NativeEndpointOptions options) {
    if (!context || !valid_options(options))
        return Result<std::shared_ptr<NativeEndpoint>>(Status(StatusCode::InvalidArgument));
    context->require_context();
    if (services.size() > config.services().size())
        return Result<std::shared_ptr<NativeEndpoint>>(Status(StatusCode::InvalidArgument));
    // The endpoint keeps no reference to them after registration.
    auto builtins = std::move(options.builtin_services);
    options.builtin_services.clear();
    for (std::size_t index = 0U; index < builtins.size(); ++index) {
        const auto& builtin = builtins[index];
        if (config.role() != config::v1::Role::Server ||
            !common::valid_service_name(builtin.name) ||
            !common::reserved_service_name(builtin.name) || !builtin.handler ||
            builtin.max_concurrent_streams == 0U ||
            std::any_of(builtins.begin(),
                        builtins.begin() + static_cast<std::ptrdiff_t>(index),
                        [&](const auto& earlier) {
                            return earlier.name == builtin.name;
                        }))
            return Result<std::shared_ptr<NativeEndpoint>>(
                Status(StatusCode::InvalidArgument));
    }
    std::shared_ptr<State> state;
    try {
        if (options.caller_runs_socks5_adapters &&
            std::none_of(config.adapters().begin(), config.adapters().end(), [](const auto& adapter) {
                return std::holds_alternative<config::v1::Socks5Adapter>(adapter);
            }))
            throw Status(StatusCode::InvalidArgument, "no configured SOCKS5 adapter needs a caller");
        if (options.caller_runs_forward_adapters &&
            std::none_of(config.adapters().begin(), config.adapters().end(), [](const auto& adapter) {
                return std::holds_alternative<config::v1::ForwardAdapter>(adapter);
            }))
            throw Status(StatusCode::InvalidArgument, "no configured forward adapter needs a caller");
        if (options.caller_runs_module_adapters &&
            std::none_of(config.adapters().begin(), config.adapters().end(), [](const auto& adapter) {
                return std::holds_alternative<config::v1::ModuleAdapter>(adapter);
            }))
            throw Status(StatusCode::InvalidArgument, "no configured module adapter needs a caller");
        if (options.caller_runs_packet_adapters &&
            std::none_of(config.adapters().begin(), config.adapters().end(), [](const auto& adapter) {
                return std::holds_alternative<config::v1::PacketAdapter>(adapter);
            }))
            throw Status(StatusCode::InvalidArgument, "no configured packet adapter needs a caller");
        for (const auto& adapter : config.adapters()) {
            const auto* tcp = std::get_if<config::v1::DirectTcpAdapter>(&adapter);
            const auto* udp = std::get_if<config::v1::DirectUdpAdapter>(&adapter);
            if (std::holds_alternative<config::v1::Socks5Adapter>(adapter) &&
                options.caller_runs_socks5_adapters)
                continue;
            if (std::holds_alternative<config::v1::ForwardAdapter>(adapter) &&
                options.caller_runs_forward_adapters)
                continue;
            if (std::holds_alternative<config::v1::ModuleAdapter>(adapter) &&
                options.caller_runs_module_adapters)
                continue;
            if (std::holds_alternative<config::v1::PacketAdapter>(adapter) &&
                options.caller_runs_packet_adapters)
                continue;
            if (!tcp && !udp)
                throw Status(StatusCode::FailedPrecondition,
                    "SOCKS5, forward, module and packet adapters need a caller that runs them");
            if (!options.route_provider)
                throw Status(StatusCode::FailedPrecondition,
                    "direct adapters require an explicit route provider");
            if (!options.egress_policy)
                throw Status(StatusCode::FailedPrecondition,
                    "direct adapters require the egress policy their route provider checks");
            const auto& name = tcp ? tcp->service() : udp->service();
            const auto kind = tcp ? ServiceKind::ByteStream : ServiceKind::PacketChannel;
            if (std::any_of(services.begin(), services.end(), [&](const auto& binding) {
                    return binding.name == name && binding.handler &&
                        binding.handler->service_kind() == kind;
                }))
                throw Status(StatusCode::InvalidArgument,
                    "direct adapter service already has a handler binding");
            auto capabilities = mandatory_capabilities(ProviderKind::StreamHandler)
                .with(tcp ? Capability::DirectTcp : Capability::DirectUdp);
            if (udp) capabilities = capabilities.with(Capability::PacketChannels);
            auto descriptor = require(ProviderDescriptor::create(
                tcp ? "yume.direct-tcp" : "yume.direct-udp",
                ProviderKind::StreamHandler, 1U, capabilities));
            // Configured destinations decide first. The application callback
            // can only refuse more.
            DirectRouteHandler::AuthorizationPolicy authorization =
                [egress = options.egress_policy, application = options.route_authorization](
                    const StreamOpenContext& context) -> Status {
                    auto status = egress->authorize_request(context);
                    if (!status.ok() || !application) return status;
                    return application(context);
                };
            services.push_back({name, require(DirectRouteHandler::create(
                std::move(descriptor), kind, std::move(authorization)))});
        }
        const bool has_direct_adapter = std::any_of(
            config.adapters().begin(), config.adapters().end(), [](const auto& adapter) {
                return std::holds_alternative<config::v1::DirectTcpAdapter>(adapter) ||
                       std::holds_alternative<config::v1::DirectUdpAdapter>(adapter);
            });
        if (services.size() != config.services().size() ||
            (!has_direct_adapter && (options.route_authorization || options.egress_policy)))
            throw Status(StatusCode::InvalidArgument,
                "service bindings or route policy do not match configured adapters");
        const auto role = config.role() == config::v1::Role::Client
            ? EndpointRole::Client : EndpointRole::Server;
        const std::string_view server_name = role == EndpointRole::Client
            ? std::get<config::v1::ClientEndpoint>(config.endpoint()).host() : std::string_view{};
        auto credentials = require(load_native_credentials(config, base_directory, server_name));
        if (options.served) {
            if (role != EndpointRole::Server)
                throw Status(StatusCode::InvalidArgument,
                             "only a server endpoint is served");
            if (credentials.cluster)
                throw Status(StatusCode::InvalidArgument,
                             "a cluster member serves on one context");
        }
        auto limits = session_limits(config.limits());
        limits.rekey_ack_timeout = options.rekey_ack_timeout;
        require(validate_session_limits(limits));
        if (limits.max_frame_payload < ytp1::kMaxAuthRecordSize)
            throw Status(StatusCode::InvalidArgument,
                "native session frame limit must fit the complete YTP/1 AUTH envelope");
        state = std::make_shared<State>(context, role, std::move(options), limits);
        state->rotate_idle_epochs = config.limits().idle_epoch_rotation();
        // The first endpoint created with a share fills it. The others take
        // its credential holders and limiter, so a reload of the first
        // reaches every session and one egress rate holds for all of them.
        auto* const served = state->share();
        std::unique_lock<std::mutex> share_lock;
        if (served) share_lock = std::unique_lock<std::mutex>(served->mutex);
        const bool loads_share = !served || !served->policy;
        state->policy =
            loads_share
                ? std::make_shared<PolicyHolder>(credentials.authorization)
                : served->policy;
        std::optional<EgressPacing> pacing;
        if (const auto& mbps = config.limits().max_egress_mbps();
            mbps && role == EndpointRole::Server) {
            auto limiter =
                served && served->limiter
                    ? served->limiter
                    : std::make_shared<EgressLimiter>(
                          static_cast<std::uint64_t>(*mbps) * 125'000U);
            if (served) served->limiter = limiter;
            pacing.emplace(EgressPacing{context, std::move(limiter)});
        }
        auto requirements = composition_requirements();
        std::vector<ServiceRequirement> service_requirements;
        std::vector<NativeServiceBinding> handlers;
        for (const auto& service : config.services()) {
            const auto kind = service.kind() == config::v1::ServiceKind::Stream
                ? ServiceKind::ByteStream : ServiceKind::PacketChannel;
            auto match = std::find_if(services.begin(), services.end(), [&](const auto& binding) {
                return binding.name == service.name() && binding.handler &&
                    binding.handler->service_kind() == kind;
            });
            if (match == services.end())
                throw Status(StatusCode::InvalidArgument, "configured service has no matching handler");
            const auto& descriptor = match->handler->descriptor();
            if (!state->options.route_provider &&
                (descriptor.capabilities().contains(Capability::DirectTcp) ||
                 descriptor.capabilities().contains(Capability::DirectUdp)))
                throw Status(StatusCode::FailedPrecondition, "destination routing requires a composed route adapter");
            service_requirements.push_back(require(ServiceRequirement::create(service.name(), kind,
                descriptor.provider_id(), descriptor.api_version(), service.max_concurrent_streams(),
                descriptor.capabilities())));
            handlers.push_back({service.name(), std::make_shared<AuthorizedHandler>(
                std::move(match->handler), state->policy, pacing)});
        }
        for (auto& builtin : builtins) {
            const auto& descriptor = builtin.handler->descriptor();
            service_requirements.push_back(require(ServiceRequirement::create(
                builtin.name, builtin.handler->service_kind(),
                descriptor.provider_id(), descriptor.api_version(),
                builtin.max_concurrent_streams, descriptor.capabilities(),
                builtin.max_receive_credit)));
            handlers.push_back(
                {builtin.name,
                 std::make_shared<AuthorizedHandler>(std::move(builtin.handler),
                                                     state->policy, pacing)});
        }
        builtins.clear();
        auto suite = require(TransportSuiteDescriptor::create(std::string(config.suite().id()),
            "YTP/1", std::move(requirements), std::move(service_requirements)));
        std::shared_ptr<SessionSecurityProviderFactory> security =
            credentials.security_factory;
        if (role == EndpointRole::Server && !loads_share) {
            security = served->security;
        } else if (role == EndpointRole::Server) {
            auto current = std::make_shared<CurrentSecurityFactory>(
                credentials.security_factory);
            security = current;
            if (served) {
                served->policy = state->policy;
                served->security = current;
            }
            state->reload_inputs.emplace(State::ReloadInputs{
                config, base_directory, std::move(current),
                NativeAdmissionKey(credentials.admission_key.bytes())});
            state->cluster = std::move(credentials.cluster);
            if (state->cluster &&
                state->cluster->serial > state->cluster->saved_serial) {
                require(yume::runtime::cluster::write_state(
                    state->cluster->state,
                    {state->cluster->cluster, state->cluster->serial}));
                state->cluster->saved_serial = state->cluster->serial;
            }
        }
        if (share_lock.owns_lock()) share_lock.unlock();
        EngineBuilder builder(role, std::move(suite));
        require(builder.register_session_security_provider_factory(
            std::move(security)));
        if (state->options.route_provider)
            require(builder.register_route_provider(state->options.route_provider));
        for (auto& handler : handlers)
            require(builder.register_stream_handler(std::move(handler.name), std::move(handler.handler)));
        if (role == EndpointRole::Client) {
            state->circuits = std::move(credentials.circuits);
            const auto& endpoint = std::get<config::v1::ClientEndpoint>(config.endpoint());
            const auto& configured_dial = endpoint.connect_address();
            if (!state->options.connection_address.empty() && configured_dial &&
                *configured_dial != state->options.connection_address)
                throw Status(StatusCode::InvalidArgument,
                    "dial address conflicts with the configured connect_address");
            const std::string& dial = !state->options.connection_address.empty()
                ? state->options.connection_address
                : configured_dial ? *configured_dial : endpoint.host();
            const auto& proxy = endpoint.socks5_proxy();
            state->register_client_transport(
                builder,
                {endpoint.host(), endpoint.port(), dial,
                 proxy ? &*proxy : nullptr, &credentials.socks5_credentials,
                 credentials.tls_provider, credentials.admission_key.bytes(),
                 config.limits().max_queued_bytes()});
        }
        state->graph = require(builder.build());
        if (role == EndpointRole::Server) {
            if (!state->options.connection_address.empty() ||
                state->options.socket_protector ||
                state->options.outer_carrier_trace)
                throw Status(StatusCode::InvalidArgument);
            auto cover = require(load_native_cover(config, base_directory));
            const auto& endpoint = std::get<config::v1::ServerEndpoint>(config.endpoint());
            std::shared_ptr<admission::ReplayCache> replay;
            if (served) {
                if (served->listeners.size() !=
                    endpoint.listen_addresses().size())
                    throw Status(
                        StatusCode::InvalidArgument,
                        "the share has a listener for each listen address");
                replay = served->replay;
            } else {
                const auto replay_sizing = native_admission_replay_sizing(
                    H2WebFrontDoorLimits{}.connection_timeout);
                replay = std::make_shared<admission::ReplayCache>(
                    replay_sizing.max_entries, replay_sizing.ttl_seconds);
            }
            state->listeners.reserve(endpoint.listen_addresses().size());
            for (std::size_t index = 0U;
                 index < endpoint.listen_addresses().size(); ++index) {
                boost::system::error_code error;
                auto numeric = boost::asio::ip::make_address(
                    endpoint.listen_addresses()[index], error);
                if (error) throw Status(StatusCode::InvalidArgument);
                H2WebFrontDoorConfig ingress;
                ingress.listen_endpoint = {numeric, endpoint.port()};
                ingress.limits.max_promoted_carriers = state->options.max_sessions;
                ingress.carrier_limits = h2_duplex_limits_for_budget(
                    config.limits().max_queued_bytes());
                state->listeners.push_back(require(
                    served ? H2WebFrontDoor::create_served(
                                 context, std::move(ingress),
                                 credentials.tls_provider, cover, replay,
                                 credentials.admission_key.bytes(),
                                 served->listeners[index])
                           : H2WebFrontDoor::create(
                                 context, std::move(ingress),
                                 credentials.tls_provider, cover, replay,
                                 credentials.admission_key.bytes())));
            }
            // Automatic accept state is allocated with the listeners, before
            // the endpoint is published.
            if (!state->listeners.empty()) {
                state->retry_timers.reserve(state->listeners.size());
                for (std::size_t index = 0U; index < state->listeners.size(); ++index)
                    state->retry_timers.push_back(std::make_unique<Timer>(context->executor()));
                state->accepts.emplace(*state, state->listeners.size());
            }
        }
        auto endpoint = std::shared_ptr<NativeEndpoint>(new NativeEndpoint(state));
        state->owns_route_provider = static_cast<bool>(state->options.route_provider);
        state->owns_resolver = static_cast<bool>(state->options.resolver);
        return Result<std::shared_ptr<NativeEndpoint>>(std::move(endpoint));
    } catch (const Status& status) {
        if (state) state->request_close();
        return Result<std::shared_ptr<NativeEndpoint>>(copy_status(status));
    } catch (const std::bad_alloc&) {
        if (state) state->request_close();
        return Result<std::shared_ptr<NativeEndpoint>>(Status(StatusCode::ResourceExhausted));
    } catch (...) {
        if (state) state->request_close();
        return Result<std::shared_ptr<NativeEndpoint>>(Status(StatusCode::Internal));
    }
}

Result<std::shared_ptr<NativeEndpoint>> NativeEndpoint::create_link(
    std::shared_ptr<AsioExecutionContext> context,
    const config::v1::Config& node_config, const NativeLinkCredentials& link,
    NativeEndpointOptions options) {
    if (!context || !valid_options(options) ||
        node_config.role() != config::v1::Role::Server ||
        !link.security_factory || !link.tls_provider ||
        !options.connection_address.empty() || options.outer_carrier_trace ||
        options.route_provider || options.egress_policy ||
        options.caller_runs_socks5_adapters ||
        options.caller_runs_forward_adapters ||
        options.caller_runs_module_adapters ||
        options.caller_runs_packet_adapters ||
        !options.builtin_services.empty() || options.served)
        return Result<std::shared_ptr<NativeEndpoint>>(
            Status(StatusCode::InvalidArgument));
    context->require_context();
    std::shared_ptr<State> state;
    try {
        auto limits = session_limits(node_config.limits());
        limits.rekey_ack_timeout = options.rekey_ack_timeout;
        limits.max_stream_credit =
            std::max(node_config.limits().max_queued_bytes() / kLinkStreamShare,
                     limits.max_frame_payload);
        limits.initial_stream_credit =
            std::min(limits.initial_stream_credit, limits.max_stream_credit);
        require(validate_session_limits(limits));
        state = std::make_shared<State>(context, EndpointRole::Client,
                                        std::move(options), limits);
        state->rotate_idle_epochs = node_config.limits().idle_epoch_rotation();
        // A link grants the peer nothing: it opens no stream toward this node.
        state->policy = std::make_shared<PolicyHolder>(
            std::make_shared<const NativeAuthorizationPolicy>(
                EndpointRole::Server,
                std::vector<NativeAuthorizationPolicy::Grant>{}));
        auto suite = require(TransportSuiteDescriptor::create(
            std::string(node_config.suite().id()), "YTP/1",
            composition_requirements(), {}));
        EngineBuilder builder(EndpointRole::Client, std::move(suite));
        require(builder.register_session_security_provider_factory(
            link.security_factory));
        std::optional<common::Socks5Credentials> no_proxy;
        state->register_client_transport(
            builder, {link.host, link.port, link.dial, nullptr, &no_proxy,
                      link.tls_provider, link.admission_key.bytes(),
                      node_config.limits().max_queued_bytes()});
        state->graph = require(builder.build());
        // Links share one resolver, so it stays the caller's to close.
        return Result<std::shared_ptr<NativeEndpoint>>(
            std::shared_ptr<NativeEndpoint>(new NativeEndpoint(state)));
    } catch (const Status& status) {
        if (state) state->request_close();
        return Result<std::shared_ptr<NativeEndpoint>>(copy_status(status));
    } catch (const std::bad_alloc&) {
        if (state) state->request_close();
        return Result<std::shared_ptr<NativeEndpoint>>(
            Status(StatusCode::ResourceExhausted));
    } catch (...) {
        if (state) state->request_close();
        return Result<std::shared_ptr<NativeEndpoint>>(
            Status(StatusCode::Internal));
    }
}

NativeEndpoint::NativeEndpoint(std::shared_ptr<State> state) noexcept : state_(std::move(state)) {}
NativeEndpoint::~NativeEndpoint() noexcept { close(); }
Status NativeEndpoint::async_start_session(Completion completion, std::size_t listener_index) {
    return state_->start(std::move(completion), listener_index);
}
Status NativeEndpoint::start_accepting(NativeAcceptOptions accept, AcceptFailure on_failure) {
    return state_->start_accepting(accept, std::move(on_failure));
}
std::size_t NativeEndpoint::listener_count() const noexcept { return state_->listeners.size(); }
bool NativeEndpoint::serve(std::size_t listener_index,
                           int descriptor) noexcept {
    const auto& state = *state_;
    if (!state.options.served ||
        state.closing.load(std::memory_order_acquire) ||
        listener_index >= state.listeners.size())
        return false;
    state.listeners[listener_index]->serve(descriptor);
    return true;
}
std::size_t NativeEndpoint::session_count() const noexcept {
    return state_->live_sessions.load();
}
std::size_t NativeEndpoint::load() const noexcept {
    std::size_t load = state_->live_sessions.load();
    if (state_->options.served)
        for (const auto& listener : state_->listeners)
            load += listener->waiting_connections();
    return load;
}
boost::asio::ip::tcp::endpoint NativeEndpoint::listener_endpoint(std::size_t index) const {
    state_->context->require_context();
    if (index >= state_->listeners.size()) throw std::out_of_range("native listener index");
    return state_->listeners[index]->local_endpoint();
}
void NativeEndpoint::close() noexcept { state_->request_close(); }
engine::Status NativeEndpoint::reload_credentials(
    const PrepareClusterReload& prepare) {
    state_->context->require_context();
    return state_->reload(prepare);
}
const NativeClusterCredentials* NativeEndpoint::cluster() const noexcept {
    return state_->cluster ? &*state_->cluster : nullptr;
}
const NativeCircuitCredentials* NativeEndpoint::circuits() const noexcept {
    return state_->circuits ? &*state_->circuits : nullptr;
}
std::vector<NativePeerSession> NativeEndpoint::authenticated_sessions() const {
    state_->context->require_context();
    std::vector<NativePeerSession> sessions;
    for (const auto& slot : state_->slots) {
        if (slot->session && !slot->evicted && !slot->peer_identity.empty() &&
            slot->session->state() == SessionState::Active)
            sessions.push_back({slot->peer_identity, slot->admitted_at});
    }
    return sessions;
}
void NativeEndpoint::end_unrecognized_sessions() noexcept {
    state_->request_sweep();
}

namespace {

constexpr std::size_t kMaxOpenFileLimit = 1U << 20U;
// What a process without a readable limit is assumed to have.
constexpr std::size_t kDefaultOpenFileLimit = 1024U;

}  // namespace

std::size_t open_file_limit() noexcept {
#if defined(_WIN32)
    return kDefaultOpenFileLimit;
#else
    rlimit limit{};
    if (getrlimit(RLIMIT_NOFILE, &limit) != 0) return kDefaultOpenFileLimit;
    if (limit.rlim_cur == RLIM_INFINITY || limit.rlim_cur > kMaxOpenFileLimit)
        return kMaxOpenFileLimit;
    return static_cast<std::size_t>(limit.rlim_cur);
#endif
}

std::size_t raise_open_file_limit() noexcept {
#if !defined(_WIN32)
    rlimit limit{};
    if (getrlimit(RLIMIT_NOFILE, &limit) == 0 && limit.rlim_cur != RLIM_INFINITY &&
        limit.rlim_cur < kMaxOpenFileLimit && limit.rlim_cur < limit.rlim_max) {
        rlimit raised = limit;
        raised.rlim_cur = limit.rlim_max == RLIM_INFINITY
                              ? static_cast<rlim_t>(kMaxOpenFileLimit)
                              : std::min<rlim_t>(limit.rlim_max, kMaxOpenFileLimit);
        // A refusal, such as a hard limit above the kernel's nr_open, keeps
        // the soft limit as it was.
        static_cast<void>(setrlimit(RLIMIT_NOFILE, &raised));
    }
#endif
    return open_file_limit();
}

}  // namespace yume::runtime
