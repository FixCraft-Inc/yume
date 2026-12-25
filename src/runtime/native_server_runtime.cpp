/*
 * YUME - Yume Universal Multiprotocol Engine
 * Copyright (C) 2026 FixCraft Inc.
 * Licensed under the GNU Affero General Public License v3.0 or later.
 */

#include "runtime/native_server_runtime.hpp"

#include <algorithm>
#include <atomic>
#include <future>
#include <limits>
#include <new>
#include <optional>
#include <string>
#include <thread>
#include <utility>
#include <variant>

#include <sched.h>

#include <boost/asio/basic_waitable_timer.hpp>
#include <boost/asio/executor_work_guard.hpp>
#include <boost/asio/post.hpp>

#include "common/service_name.hpp"
#include "engine/route_provider.hpp"
#include "providers/asio_direct_route_provider.hpp"
#include "providers/circuit_crypto.hpp"
#include "providers/control_task.hpp"
#include "providers/h2_web_front_door.hpp"
#include "runtime/circuit_host.hpp"
#include "runtime/circuit_node.hpp"
#include "runtime/native_egress_policy.hpp"
#include "runtime/native_endpoint.hpp"
#include "runtime/session_keeper.hpp"
#ifdef __linux__
#include "runtime/linux_tun_network.hpp"
#endif
#include "runtime/module_connector.hpp"
#include "runtime/native_packet_adapter.hpp"

namespace yume::runtime {
namespace {
using engine::Status;
using engine::StatusCode;
using Timer = boost::asio::basic_waitable_timer<
    std::chrono::steady_clock,
    boost::asio::wait_traits<std::chrono::steady_clock>,
    providers::AsioExecutionContext::Executor>;

// The expiry timer wakes at least this often, so a changed wall clock is
// noticed without waiting out the whole remaining time.
constexpr std::chrono::hours kExpiryRecheck{1};

// A client fetches the routes view once per build decision, so a session
// rarely needs more than one of these streams at a time.
constexpr std::uint32_t kRoutesStreams = 2U;

bool has_runtime_adapter(const config::v1::Config& config, const config::v1::Service& service) {
    return std::any_of(config.adapters().begin(), config.adapters().end(), [&](const auto& adapter) {
        if (const auto* tcp = std::get_if<config::v1::DirectTcpAdapter>(&adapter)) {
            return service.kind() == config::v1::ServiceKind::Stream && tcp->service() == service.name();
        }
        if (const auto* udp = std::get_if<config::v1::DirectUdpAdapter>(&adapter)) {
            return service.kind() == config::v1::ServiceKind::Packet && udp->service() == service.name();
        }
        if (const auto* packet = std::get_if<config::v1::PacketAdapter>(&adapter)) {
            return service.kind() == config::v1::ServiceKind::Packet && packet->service() == service.name();
        }
        if (const auto* module = std::get_if<config::v1::ModuleAdapter>(&adapter)) {
            return service.kind() == config::v1::ServiceKind::Stream && module->service() == service.name();
        }
        return false;
    });
}

#ifdef __linux__
Status validate_packet_routes(const config::v1::PacketAdapter& adapter,
                              const config::v1::ServerEndpoint& endpoint) {
    for (const auto& route : adapter.network().routes) {
        if (route.prefix_length == 0U)
            return Status(StatusCode::InvalidArgument,
                "server packet adapters cannot install a default route without a transport exclusion");
        const std::span<const std::uint8_t> bytes(route.address.data(),
            route.family == common::IpFamily::V4 ? 4U : 16U);
        if (std::none_of(adapter.network().peer_networks.begin(), adapter.network().peer_networks.end(),
                [&](const auto& peer) {
                    return peer.prefix_length <= route.prefix_length &&
                        common::ip_network_contains(peer, route.family, bytes);
                }))
            return Status(StatusCode::InvalidArgument,
                "server managed routes must be within packet peer_networks");
        for (const auto& listener : endpoint.listen_addresses()) {
            const auto address = common::parse_canonical_ip_interface(listener +
                (listener.find(':') == std::string::npos ? "/32" : "/128"));
            if (!address) return Status(StatusCode::InvalidArgument, "invalid numeric listener");
            if (common::ip_network_contains(route, address->family,
                    std::span<const std::uint8_t>(address->address).first(
                        address->family == common::IpFamily::V4 ? 4U : 16U)))
                return Status(StatusCode::InvalidArgument,
                    "server packet routes must not capture listener addresses");
        }
    }
    return Status::success();
}
#endif

// Runs `work` on `context` and waits for it, from another context's thread.
// The work's exceptions reach the caller.
template <typename Work>
auto run_on(const std::shared_ptr<providers::AsioExecutionContext>& context,
            Work work) -> std::invoke_result_t<Work> {
    using Value = std::invoke_result_t<Work>;
    auto task = std::make_shared<std::packaged_task<Value()>>(std::move(work));
    auto result = task->get_future();
    boost::asio::post(context->executor(), [task] { (*task)(); });
    return result.get();
}

// Keeps the first context running until every other one has drained, since
// their teardown may still post to it, as a remote resolver's
// cancellations do.
struct WorkerExits final {
    using Guard = boost::asio::executor_work_guard<
        providers::AsioExecutionContext::Executor>;
    explicit WorkerExits(
        const std::shared_ptr<providers::AsioExecutionContext>& main)
        : hold(boost::asio::make_work_guard(main->executor())) {}
    // From a worker's thread once its context has drained.
    void finished() noexcept {
        if (remaining.fetch_sub(1U) == 1U) hold.reset();
    }
    Guard hold;
    std::atomic<std::size_t> remaining{0U};
};

}  // namespace

std::size_t native_event_loops(const config::v1::Config& config) noexcept {
    const auto* server =
        std::get_if<config::v1::ServerEndpoint>(&config.endpoint());
    if (!server) return 1U;
    if (server->event_loops()) return *server->event_loops();
    const bool single =
        config.cluster() ||
        std::any_of(
            config.adapters().begin(), config.adapters().end(),
            [](const auto& adapter) {
                return std::holds_alternative<config::v1::PacketAdapter>(
                    adapter);
            });
    if (single) return 1U;
    cpu_set_t cpus;
    CPU_ZERO(&cpus);
    if (::sched_getaffinity(0, sizeof(cpus), &cpus) != 0) return 1U;
    const auto count = static_cast<std::size_t>(CPU_COUNT(&cpus));
    return std::clamp<std::size_t>(count, 1U, kNativeDefaultMaxEventLoops);
}

struct NativeServerRuntime::State final : std::enable_shared_from_this<State> {
    // One outbound cluster link and the keeper that holds its session up.
    struct Link final {
        std::string peer_name;
        std::string peer_identity;
        std::array<std::byte, 32> material{};
        std::shared_ptr<NativeEndpoint> endpoint;
        std::shared_ptr<SessionKeeper> keeper;
    };

    // One context of a server that serves on several, and its endpoint.
    // Every context but the first runs on its own thread.
    struct Loop final {
        std::shared_ptr<providers::AsioExecutionContext> context;
        std::shared_ptr<NativeEndpoint> endpoint;
        std::thread thread;
    };

    State(std::shared_ptr<providers::AsioExecutionContext> runner,
          const config::v1::Config& node)
        : context(std::move(runner)),
          config(node),
          expiry(context->executor()) {}

    ~State() noexcept {
        close();
        // Normally the threads have finished by now: the first context ran
        // until they drained. After a failed creation they drain here.
        for (auto& loop : loops) {
            if (!loop.thread.joinable()) continue;
            loop.context->finish();
            loop.thread.join();
        }
    }

    // Starts a context for loop `index` on its own thread.
    void add_worker(std::size_t index) {
        auto created = providers::AsioExecutionContext::create(
            engine::ExecutorAffinity(context->affinity().value() + index));
        if (!created.ok()) throw created.status();
        Loop loop;
        loop.context = std::move(created).take_value();
        if (!exits) exits = std::make_shared<WorkerExits>(context);
        exits->remaining.fetch_add(1U);
        try {
            loop.thread =
                std::thread([worker = loop.context, done = exits]() noexcept {
                    for (;;) {
                        try {
                            worker->run();
                            break;
                        } catch (...) {
                            // A delivery failure does not cancel its operation.
                            // Resume so the reserved failure tasks drain.
                        }
                    }
                    done->finished();
                });
        } catch (...) {
            exits->finished();
            throw;
        }
        loops.push_back(std::move(loop));
    }

    // Builds what a server without a cluster serves through: one listener
    // per listen address on this context, and one endpoint per loop with its
    // own route provider, all sharing one NativeServerShare, one route budget
    // and one resolver helper. Throws Status.
    void serve_on_loops(const config::v1::Config& node,
                        const std::filesystem::path& base_directory,
                        const NativeServerRuntimeOptions& runtime_options,
                        const NativeEndpointOptions& common,
                        const NativeServerSizing& sizing, bool has_direct,
                        std::size_t count) {
        const auto& server =
            std::get<config::v1::ServerEndpoint>(node.endpoint());
        providers::H2WebFrontDoorLimits limits;
        limits.max_promoted_carriers = sizing.max_sessions;
        std::vector<std::shared_ptr<providers::H2WebListenerShare>> shares;
        for (std::size_t index = 0U; index < server.listen_addresses().size();
             ++index) {
            boost::system::error_code error;
            const auto address = boost::asio::ip::make_address(
                server.listen_addresses()[index], error);
            if (error) throw Status(StatusCode::InvalidArgument);
            const std::weak_ptr<State> weak = weak_from_this();
            auto listener = providers::H2WebListener::create(
                context, {address, server.port()}, limits,
                [weak, index](int descriptor) {
                    const auto self = weak.lock();
                    return self && self->dispatch(index, descriptor);
                },
                [weak] {
                    if (const auto self = weak.lock())
                        self->stop(Status::diagnostic(
                            StatusCode::Closed,
                            "native listener stopped accepting"));
                });
            if (!listener.ok()) throw listener.status();
            shares.push_back(listener.value()->share());
            listeners.push_back(std::move(listener).take_value());
        }
        auto share = NativeServerShare::create(std::move(shares));
        if (!share.ok()) throw share.status();
        std::shared_ptr<providers::SystemResolver> resolver;
        if (has_direct && !runtime_options.resolver_program.empty()) {
            providers::SystemResolverOptions resolver_options;
            resolver_options.program = runtime_options.resolver_program;
            auto created = providers::SystemResolver::create(
                context, std::move(resolver_options));
            if (!created.ok()) throw created.status();
            resolver = std::move(created).take_value();
        }
        providers::AsioDirectRouteLimits route_limits;
        route_limits.max_active_connections = sizing.max_route_connections;
        route_limits.max_pending_opens = sizing.max_pending_route_opens;
        const auto budget = providers::make_direct_route_budget(route_limits);

        // No vector allocation may follow a worker's successful launch: an
        // unrecorded joinable thread would terminate during exception unwind.
        loops.reserve(count);
        loops.push_back(Loop{context, {}, {}});
        for (std::size_t index = 1U; index < count; ++index) add_worker(index);
        // Sessions split evenly, so the loops together hold the server's
        // bound, give or take one each.
        const std::size_t per_loop =
            std::max(sizing.max_pending_starts,
                     (sizing.max_sessions + count - 1U) / count);
        const auto make = [&](std::size_t index) {
            const auto& here = loops[index].context;
            NativeEndpointOptions options;
            options.max_sessions = per_loop;
            options.max_pending_starts = sizing.max_pending_starts;
            options.caller_runs_packet_adapters =
                common.caller_runs_packet_adapters;
            options.caller_runs_module_adapters =
                common.caller_runs_module_adapters;
            options.egress_policy = common.egress_policy;
            options.served = share.value();
            std::vector<NativeServiceBinding> bindings;
            for (const auto& [adapter, handler] : packets)
                bindings.push_back({adapter.service(), handler});
            for (std::size_t module = 0U; module < modules.size(); ++module) {
                auto handler =
                    count == 1U ? engine::Result<
                                      std::shared_ptr<engine::StreamHandler>>(
                                      modules[module]->handler())
                                : modules[module]->handler_for(here, count);
                if (!handler.ok()) throw handler.status();
                bindings.push_back(
                    {module_services[module], std::move(handler).take_value()});
            }
            if (has_direct) {
                if (resolver) {
                    auto local =
                        index == 0U
                            ? engine::Result<
                                  std::shared_ptr<providers::SystemResolver>>(
                                  resolver)
                            : providers::SystemResolver::create_remote(
                                  here, resolver);
                    if (!local.ok()) throw local.status();
                    options.resolver = std::move(local).take_value();
                }
                auto provider = providers::AsioDirectRouteProvider::create(
                    here,
                    [policy = options.egress_policy](
                        const engine::AuthorizedRouteRequest& request,
                        const engine::RouteDestination& resolved) {
                        return policy->authorize_resolved(request, resolved);
                    },
                    route_limits, {}, options.resolver, budget);
                if (!provider.ok()) throw provider.status();
                options.route_provider = std::move(provider).take_value();
            }
            auto created =
                NativeEndpoint::create(here, node, base_directory,
                                       std::move(bindings), std::move(options));
            if (!created.ok()) throw created.status();
            return std::move(created).take_value();
        };
        for (std::size_t index = 0U; index < loops.size(); ++index) {
            loops[index].endpoint =
                index == 0U ? make(index)
                            : run_on(loops[index].context,
                                     [&make, index] { return make(index); });
        }
        endpoint = loops.front().endpoint;
        // Listener completions run on this context, which is still inside
        // creation, so no connection arrives before the endpoints exist. A
        // served front door answers with cover until its loop accepts, as a
        // listening one does.
        dispatching = true;
    }

    // On the first context: the least busy loop takes the connection, with
    // ties going round the loops.
    bool dispatch(std::size_t listener, int descriptor) noexcept {
        if (!dispatching || closing || loops.empty()) return false;
        std::size_t chosen = 0U;
        std::size_t lowest = std::numeric_limits<std::size_t>::max();
        for (std::size_t step = 0U; step < loops.size(); ++step) {
            const std::size_t index = (next_loop + step) % loops.size();
            const std::size_t load = loops[index].endpoint->load();
            if (load < lowest) {
                lowest = load;
                chosen = index;
            }
        }
        next_loop = chosen + 1U;
        return loops[chosen].endpoint->serve(listener, descriptor);
    }

    std::shared_ptr<providers::AsioExecutionContext> context;
    config::v1::Config config;
    std::shared_ptr<NativeEndpoint> endpoint;
    std::vector<std::pair<config::v1::PacketAdapter, std::shared_ptr<NativePacketAdapter>>> packets;
    std::vector<std::shared_ptr<ModuleConnector>> modules;
    // Each module's service, in the order of modules.
    std::vector<std::string> module_services;
    // Shared through managed-network drain, without retaining this runtime.
    std::shared_ptr<Stopped> on_stopped;
    std::function<void(std::string_view)> report;
    NativeAcceptOptions accept;
    // Cluster links share one resolver, which the runtime closes.
    std::shared_ptr<providers::SystemResolver> link_resolver;
    std::vector<Link> links;
    // A cluster member's circuit service and the routes view it serves.
    std::shared_ptr<circuit::CircuitService> circuits;
    std::shared_ptr<const circuit::RoutesView> routes_view;
    Timer expiry;
    bool cluster_expired{false};
    bool started{false};
    bool closing{false};
    // A server without a cluster accepts on this context through these
    // listeners and serves through one endpoint per loop. loops[0] is this
    // context and its endpoint is `endpoint`.
    std::vector<std::shared_ptr<providers::H2WebListener>> listeners;
    std::vector<Loop> loops;
    std::shared_ptr<WorkerExits> exits;
    std::size_t next_loop{0U};
    bool dispatching{false};
    // The first failing loop owns the status. The mailbox lock publishes it
    // to the main context; the atomic only arbitrates between reporting loops.
    std::atomic<bool> accept_failure_claimed{false};
    Status accept_failure;
    providers::ControlTask accept_failure_task{[](void* value) noexcept {
        auto& self = *static_cast<State*>(value);
        self.stop(std::move(self.accept_failure));
    }};

    void report_accept_failure(Status status) noexcept {
        if (accept_failure_claimed.exchange(true, std::memory_order_relaxed))
            return;
        accept_failure = std::move(status);
        context->submit(accept_failure_task, shared_from_this());
    }

    void say(std::string_view text) noexcept {
        if (!report) return;
        try {
            report(text);
        } catch (...) {
        }
    }

    void stop(Status status) noexcept {
        auto completion = std::exchange(*on_stopped, {});
        if (!completion) return;
        try {
            completion(std::move(status));
        } catch (...) {
        }
    }

    // Whether an authenticated identity is a peer of the loaded, unexpired
    // list, as the circuit service asks.
    bool is_peer(std::string_view identity) const noexcept {
        const auto* cluster = endpoint ? endpoint->cluster() : nullptr;
        return cluster && !cluster_expired &&
               std::any_of(
                   cluster->inbound.begin(), cluster->inbound.end(),
                   [&](const auto& peer) { return peer.first == identity; });
    }

    // Opens a circuit stream on this node's link to the peer, for EXTEND.
    void open_next(std::string_view peer,
                   engine::CancellationToken cancellation,
                   circuit::StreamOpened done) {
        using Opened = engine::Result<std::shared_ptr<engine::StreamResponder>>;
        if (closing) return done(Opened(Status(StatusCode::Closed)));
        const auto* cluster = endpoint ? endpoint->cluster() : nullptr;
        if (!cluster || cluster_expired)
            return done(Opened(Status(StatusCode::FailedPrecondition)));
        const auto member =
            std::find_if(cluster->links.begin(), cluster->links.end(),
                         [&](const NativeLinkCredentials& candidate) {
                             return candidate.peer_identity == peer;
                         });
        if (member == cluster->links.end())
            return done(Opened(Status(StatusCode::NotFound)));
        const auto link = std::find_if(
            links.begin(), links.end(), [&](const Link& candidate) {
                return candidate.peer_identity == peer &&
                       candidate.material == member->material;
            });
        if (link == links.end())
            return done(Opened(Status(StatusCode::NotFound)));
        const auto session = link->keeper->active_session();
        if (!session)
            return done(Opened(Status(StatusCode::FailedPrecondition)));
        session->async_open(common::kCircuitServiceName,
                            engine::ServiceKind::PacketChannel, std::nullopt,
                            std::move(cancellation), std::move(done));
    }

    // Serves the view the endpoint loaded last.
    void publish_routes() {
        const auto* cluster = endpoint ? endpoint->cluster() : nullptr;
        routes_view = cluster
                          ? std::make_shared<const circuit::RoutesView>(
                                circuit::RoutesView{cluster->routes,
                                                    cluster->routes_signature})
                          : nullptr;
    }

    // Builds one link endpoint and its keeper, without starting it.
    Link make_link(const NativeLinkCredentials& credentials) {
        SessionKeeperOptions keeper_options;
        keeper_options.report = [weak = weak_from_this(),
                                 prefix = "cluster link to " +
                                          credentials.peer_name +
                                          ": "](std::string_view text) {
            if (const auto self = weak.lock())
                self->say(prefix + std::string(text));
        };
        auto keeper = std::make_shared<SessionKeeper>(
            context, std::move(keeper_options),
            [weak = weak_from_this()](Status status) {
                if (const auto self = weak.lock())
                    self->stop(std::move(status));
            });
        NativeEndpointOptions options;
        options.max_sessions = 1U;
        options.max_pending_starts = 1U;
        options.resolver = link_resolver;
        options.session_ended = keeper->session_ended();
        auto endpoint = NativeEndpoint::create_link(
            context, config, credentials, std::move(options));
        if (!endpoint.ok()) {
            throw Status(endpoint.status().code(),
                         "cluster link to " + credentials.peer_name + ": " +
                             endpoint.status().message());
        }
        keeper->attach(endpoint.value());
        return {credentials.peer_name, credentials.peer_identity,
                credentials.material, std::move(endpoint).take_value(),
                std::move(keeper)};
    }

    // Builds a link for every peer of the membership, without starting them.
    std::vector<Link> make_links(const NativeClusterCredentials& cluster) {
        std::vector<Link> made;
        made.reserve(cluster.links.size());
        try {
            for (const auto& credentials : cluster.links)
                made.push_back(make_link(credentials));
        } catch (...) {
            close_links(made);
            throw;
        }
        return made;
    }

    static void close_links(std::vector<Link>& closing_links) noexcept {
        for (const auto& link : closing_links) {
            link.keeper->close();
            link.endpoint->close();
        }
    }

    // Waits for the list's not_after. When it has passed, every link closes
    // and the endpoint ends the peers' sessions, which it no longer
    // recognizes, until a reload loads a newer list.
    void arm_expiry() noexcept {
        const auto* cluster = endpoint ? endpoint->cluster() : nullptr;
        if (closing || !cluster) return;
        const auto left = cluster->not_after - std::chrono::system_clock::now();
        if (left <= std::chrono::system_clock::duration::zero()) {
            expire();
            return;
        }
        try {
            expiry.expires_after(std::min<std::chrono::steady_clock::duration>(
                std::chrono::duration_cast<std::chrono::steady_clock::duration>(
                    left),
                kExpiryRecheck));
            expiry.async_wait([weak = weak_from_this()](
                                  const boost::system::error_code& error) {
                const auto self = weak.lock();
                if (!self || self->closing || error) return;
                self->arm_expiry();
            });
        } catch (const std::bad_alloc&) {
            stop(Status(StatusCode::ResourceExhausted));
        } catch (...) {
            stop(Status(StatusCode::Internal));
        }
    }

    void expire() noexcept {
        if (cluster_expired) return;
        cluster_expired = true;
        close_links(links);
        endpoint->end_unrecognized_sessions();
        say("the cluster list has expired, links stay closed until a newer "
            "list is loaded");
    }

    void close() noexcept {
        if (closing) return;
        closing = true;
        providers::cancel_timer(expiry);
        if (circuits) circuits->close();
        close_links(links);
        if (link_resolver) link_resolver->close();
        for (const auto& listener : listeners) listener->close();
        if (endpoint) endpoint->close();
        for (const auto& loop : loops) {
            if (loop.endpoint) loop.endpoint->close();
        }
        for (const auto& packet : packets) packet.second->close();
        for (const auto& module : modules) module->close();
        // Each other context drains its endpoint's close and ends its thread,
        // while the first keeps running until they have (WorkerExits).
        for (const auto& loop : loops) {
            if (loop.thread.joinable()) loop.context->finish();
        }
    }
};

Status check_server_runtime_config(const config::v1::Config& config) {
    if (config.role() != config::v1::Role::Server)
        return Status(StatusCode::InvalidArgument,
                      "a server configuration is required");
    for (const auto& service : config.services()) {
        if (!has_runtime_adapter(config, service)) {
            return Status(StatusCode::FailedPrecondition,
                          "service '" + service.name() +
                              "' needs a direct, module or packet adapter, or "
                              "an application embedding it through the C ABI");
        }
    }
#ifdef __linux__
    const auto& endpoint =
        std::get<config::v1::ServerEndpoint>(config.endpoint());
    for (const auto& adapter : config.adapters()) {
        const auto* packet = std::get_if<config::v1::PacketAdapter>(&adapter);
        if (!packet) continue;
        if (auto routes = validate_packet_routes(*packet, endpoint);
            !routes.ok())
            return routes;
    }
#endif
    return Status::success();
}

engine::Result<std::shared_ptr<NativeServerRuntime>> NativeServerRuntime::create(
    std::shared_ptr<providers::AsioExecutionContext> context,
    const config::v1::Config& config,
    const std::filesystem::path& config_base_directory,
    Stopped on_stopped,
    NativeServerRuntimeOptions runtime_options) {
    using Created = engine::Result<std::shared_ptr<NativeServerRuntime>>;
    if (!context || !on_stopped || config.role() != config::v1::Role::Server) {
        return Created(Status(StatusCode::InvalidArgument, "a server configuration is required"));
    }
    context->require_context();
    try {
        if (auto checked = check_server_runtime_config(config); !checked.ok())
            return Created(std::move(checked));
        auto state = std::make_shared<State>(context, config);
        state->on_stopped = std::make_shared<Stopped>(std::move(on_stopped));
        state->report = runtime_options.report;

        const auto& endpoint = std::get<config::v1::ServerEndpoint>(config.endpoint());
        std::vector<NativeServiceBinding> bindings;
        bool has_direct = false;
        for (const auto& adapter : config.adapters()) {
            if (const auto* packet = std::get_if<config::v1::PacketAdapter>(&adapter)) {
#ifndef __linux__
                (void)packet;
                return Created(Status(StatusCode::FailedPrecondition,
                    "managed packet adapters require Linux"));
#else
                auto created = NativePacketAdapter::create(context, *packet);
                if (!created.ok()) return Created(created.status());
                auto handler = std::move(created).take_value();
                bindings.push_back({packet->service(), handler});
                state->packets.emplace_back(*packet, std::move(handler));
#endif
            } else if (const auto* module = std::get_if<config::v1::ModuleAdapter>(&adapter)) {
                auto created = ModuleConnector::create(context, *module);
                if (!created.ok()) {
                    return Created(Status::diagnostic(created.status().code(),
                        "module '" + module->service() + "': " + created.status().message()));
                }
                auto connector = std::move(created).take_value();
                bindings.push_back({module->service(), connector->handler()});
                state->module_services.push_back(module->service());
                state->modules.push_back(std::move(connector));
            } else if (std::holds_alternative<config::v1::DirectTcpAdapter>(adapter) ||
                       std::holds_alternative<config::v1::DirectUdpAdapter>(adapter)) {
                has_direct = true;
            }
        }
        const auto sizing = native_server_sizing(
            endpoint.listen_addresses().size(), open_file_limit());
        state->accept = sizing.accept;

        NativeEndpointOptions options;
        options.max_sessions = sizing.max_sessions;
        options.max_pending_starts = sizing.max_pending_starts;
        options.caller_runs_packet_adapters = !state->packets.empty();
        options.caller_runs_module_adapters = !state->modules.empty();
        if (has_direct) {
            auto egress = NativeEgressPolicy::create(config.adapters(), config_base_directory);
            if (!egress.ok()) return Created(egress.status());
            options.egress_policy = std::move(egress).take_value();
        }
        if (!config.cluster()) {
            state->serve_on_loops(config, config_base_directory,
                                  runtime_options, options, sizing, has_direct,
                                  native_event_loops(config));
            return Created(std::shared_ptr<NativeServerRuntime>(
                new NativeServerRuntime(std::move(state))));
        }
        if (has_direct) {
            if (!runtime_options.resolver_program.empty()) {
                providers::SystemResolverOptions resolver_options;
                resolver_options.program = runtime_options.resolver_program;
                auto resolver = providers::SystemResolver::create(context, std::move(resolver_options));
                if (!resolver.ok()) return Created(resolver.status());
                options.resolver = std::move(resolver).take_value();
            }
            providers::AsioDirectRouteLimits route_limits;
            route_limits.max_active_connections = sizing.max_route_connections;
            route_limits.max_pending_opens = sizing.max_pending_route_opens;
            auto provider = providers::AsioDirectRouteProvider::create(
                context,
                [policy = options.egress_policy](
                    const engine::AuthorizedRouteRequest& request,
                    const engine::RouteDestination& resolved) {
                    return policy->authorize_resolved(request, resolved);
                },
                route_limits, {}, options.resolver);
            if (!provider.ok()) return Created(provider.status());
            options.route_provider = std::move(provider).take_value();
        }
        if (const auto& cluster = config.cluster()) {
            auto crypto =
                std::make_shared<const providers::circuit::CircuitCrypto>();
            auto signing = load_signing_identity(config, config_base_directory,
                                                 crypto->key_context());
            if (!signing.ok()) return Created(signing.status());
            const std::weak_ptr<State> weak = state;
            circuit::NodeEnvironment environment;
            environment.context = context;
            environment.crypto = crypto;
            environment.identity =
                std::make_shared<const providers::keys::CompositePrivate>(
                    std::move(signing).take_value());
            environment.is_peer = [weak](std::string_view identity) {
                const auto self = weak.lock();
                return self && self->is_peer(identity);
            };
            environment.open_next = [weak](
                                        std::string_view peer,
                                        engine::CancellationToken cancellation,
                                        circuit::StreamOpened done) {
                if (const auto self = weak.lock())
                    return self->open_next(peer, std::move(cancellation),
                                           std::move(done));
                done(engine::Result<std::shared_ptr<engine::StreamResponder>>(
                    Status(StatusCode::Closed)));
            };
            // Configuration requires the exit to name a direct_tcp service, so
            // the egress policy and the route provider exist here.
            if (cluster->exit_service)
                environment.open_exit = circuit::exit_connector(
                    *cluster->exit_service, options.egress_policy,
                    options.route_provider);
            auto service =
                circuit::CircuitService::create(std::move(environment));
            if (!service.ok()) return Created(service.status());
            state->circuits = std::move(service).take_value();
            auto routes = circuit::RoutesService::create([weak] {
                const auto self = weak.lock();
                return self ? self->routes_view : nullptr;
            });
            if (!routes.ok()) return Created(routes.status());
            // A circuit stream's window stops at its share of the byte budget,
            // as each link's streams do, so a stalled circuit cannot hold a
            // peer's whole connection window.
            options.builtin_services.push_back(
                {std::string(common::kCircuitServiceName), state->circuits,
                 config.limits().max_streams(),
                 config.limits().max_queued_bytes() / kLinkStreamShare});
            options.builtin_services.push_back(
                {std::string(common::kRoutesServiceName),
                 std::move(routes).take_value(), kRoutesStreams});
        }
        auto created = NativeEndpoint::create(context, config, config_base_directory, std::move(bindings),
                                              std::move(options));
        if (!created.ok()) {
            if (state->circuits) state->circuits->close();
            return Created(created.status());
        }
        state->endpoint = std::move(created).take_value();
        state->publish_routes();
        if (const auto* cluster = state->endpoint->cluster()) {
            if (!runtime_options.resolver_program.empty()) {
                providers::SystemResolverOptions resolver_options;
                resolver_options.program = runtime_options.resolver_program;
                auto resolver = providers::SystemResolver::create(
                    context, std::move(resolver_options));
                if (!resolver.ok()) {
                    state->close();
                    return Created(resolver.status());
                }
                state->link_resolver = std::move(resolver).take_value();
            }
            try {
                state->links = state->make_links(*cluster);
            } catch (...) {
                state->close();
                throw;
            }
        }
        return Created(std::shared_ptr<NativeServerRuntime>(new NativeServerRuntime(std::move(state))));
    } catch (const Status& status) {
        return Created(Status::diagnostic(status.code(), status.message()));
    } catch (const std::bad_alloc&) {
        return Created(Status(StatusCode::ResourceExhausted));
    }
}

NativeServerRuntime::NativeServerRuntime(std::shared_ptr<State> state) noexcept
    : state_(std::move(state)) {}

NativeServerRuntime::~NativeServerRuntime() noexcept { close(); }

engine::Status NativeServerRuntime::start() {
    const auto state = state_;
    state->context->require_context();
    if (state->started || state->closing) return Status(StatusCode::FailedPrecondition);
    state->started = true;
    try {
#ifdef __linux__
        for (const auto& [config, adapter] : state->packets) {
            auto created = LinuxTunNetwork::create(state->context, config);
            if (!created.ok()) {
                state->close();
                return created.status();
            }
            const auto network = std::move(created).take_value();
            Status status;
            try {
                status = adapter->start(std::shared_ptr<engine::PacketChannel>(network, &network->channel()),
                    [network, stopped = state->on_stopped]() noexcept {
                        auto cleanup = network->close();
                        if (!cleanup.ok()) {
                            auto completion = std::exchange(*stopped, {});
                            if (completion) {
                                try { completion(std::move(cleanup)); } catch (...) {}
                            }
                        }
                    });
            } catch (...) {
                const auto cleanup = network->close();
                if (!cleanup.ok()) {
                    state->close();
                    return cleanup;
                }
                throw;
            }
            if (!status.ok()) {
                const auto cleanup = network->close();
                state->close();
                return cleanup.ok() ? status : cleanup;
            }
        }
#endif
    } catch (const std::bad_alloc&) {
        state->close();
        return Status(StatusCode::ResourceExhausted);
    } catch (...) {
        state->close();
        return Status(StatusCode::Internal);
    }
    if (!state->loops.empty()) {
        // Every loop accepts from its served front doors. A loop whose
        // accepting fails stops the server on the first context.
        for (const auto& loop : state->loops) {
            const auto stopped = [weak = std::weak_ptr<State>(state)](
                                     Status status) noexcept {
                if (const auto self = weak.lock())
                    self->report_accept_failure(std::move(status));
            };
            const auto begin = [&] {
                return loop.endpoint->start_accepting(state->accept, stopped);
            };
            Status status;
            try {
                status = loop.context == state->context
                             ? begin()
                             : run_on(loop.context, begin);
            } catch (...) {
                status = Status(StatusCode::Internal);
            }
            if (!status.ok()) {
                state->close();
                return status;
            }
        }
        return Status::success();
    }
    auto status = state->endpoint->start_accepting(
        state->accept, [weak = std::weak_ptr<State>(state)](Status status) {
            if (const auto self = weak.lock()) {
                auto completion = std::exchange(*self->on_stopped, {});
                if (completion) completion(std::move(status));
            }
        });
    if (!status.ok()) {
        state->close();
        return status;
    }
    for (const auto& link : state->links) link.keeper->start();
    state->arm_expiry();
    return status;
}

std::vector<boost::asio::ip::tcp::endpoint> NativeServerRuntime::listener_endpoints() const {
    std::vector<boost::asio::ip::tcp::endpoint> endpoints;
    if (!state_->listeners.empty()) {
        for (const auto& listener : state_->listeners)
            endpoints.push_back(listener->local_endpoint());
        return endpoints;
    }
    for (std::size_t index = 0U; index < state_->endpoint->listener_count(); ++index) {
        endpoints.push_back(state_->endpoint->listener_endpoint(index));
    }
    return endpoints;
}

engine::Status NativeServerRuntime::reload() {
    const auto state = state_;
    state->context->require_context();
    if (state->closing || !state->endpoint) return Status(StatusCode::Closed);
    // Only fresh links belong to this transaction. Copies of unchanged links
    // keep the live sessions running, even when later preparation fails.
    struct Prepared final {
        std::vector<State::Link> links;
        std::vector<bool> fresh;
        std::shared_ptr<const circuit::RoutesView> routes;
        bool committed{false};

        ~Prepared() noexcept {
            if (committed) return;
            for (std::size_t index = 0U; index < links.size(); ++index) {
                if (!fresh[index]) continue;
                links[index].keeper->close();
                links[index].endpoint->close();
            }
        }
    } prepared;
    Status status;
    try {
        status = state->endpoint->reload_credentials(
            [&](const NativeClusterCredentials* cluster) {
                if (!cluster) return Status::success();
                prepared.routes = std::make_shared<const circuit::RoutesView>(
                    circuit::RoutesView{cluster->routes,
                                        cluster->routes_signature});
                prepared.links.reserve(cluster->links.size());
                prepared.fresh.reserve(cluster->links.size());
                for (const auto& credentials : cluster->links) {
                    const auto kept =
                        state->cluster_expired
                            ? state->links.end()
                            : std::find_if(
                                  state->links.begin(), state->links.end(),
                                  [&](const State::Link& link) {
                                      return link.peer_identity ==
                                                 credentials.peer_identity &&
                                             link.material ==
                                                 credentials.material;
                                  });
                    const bool fresh = kept == state->links.end();
                    prepared.links.push_back(
                        fresh ? state->make_link(credentials) : *kept);
                    prepared.fresh.push_back(fresh);
                }
                return Status::success();
            });
    } catch (const std::bad_alloc&) {
        // Constructing the preparation callback can allocate before the
        // endpoint's exception boundary is entered.
        return Status(StatusCode::ResourceExhausted);
    } catch (...) {
        return Status(StatusCode::Internal);
    }
    if (!status.ok()) return status;
    // The first endpoint published the new credentials through the share.
    // Each other loop ends its own revoked sessions.
    for (const auto& loop : state->loops) {
        if (loop.context == state->context) continue;
        loop.endpoint->end_unrecognized_sessions();
    }
    if (!state->endpoint->cluster()) return status;

    // Credential publication succeeded. The remaining publication uses only
    // nonthrowing swaps; close replaced links after the new view is visible.
    state->links.swap(prepared.links);
    state->routes_view.swap(prepared.routes);
    prepared.committed = true;
    state->cluster_expired = false;
    for (const auto& previous : prepared.links) {
        const bool kept = std::any_of(state->links.begin(), state->links.end(),
                                      [&](const State::Link& link) {
                                          return link.keeper == previous.keeper;
                                      });
        if (kept) continue;
        previous.keeper->close();
        previous.endpoint->close();
    }
    if (state->started) {
        for (std::size_t index = 0U; index < state->links.size(); ++index) {
            if (prepared.fresh[index]) state->links[index].keeper->start();
        }
        providers::cancel_timer(state->expiry);
        state->arm_expiry();
    }
    return status;
}

NativeServerStatus NativeServerRuntime::status() const {
    const auto& state = *state_;
    state.context->require_context();
    NativeServerStatus result;
    if (!state.endpoint) return result;
    result.listeners = listener_endpoints();
    if (!state.loops.empty()) {
        // No cluster runs here, so every session is a client's.
        for (const auto& loop : state.loops) {
            result.loop_sessions.push_back(loop.endpoint->session_count());
            result.client_sessions += result.loop_sessions.back();
        }
        return result;
    }
    const auto sessions = state.endpoint->authenticated_sessions();
    const auto* cluster = state.endpoint->cluster();
    const auto is_peer = [&](const std::string& identity) {
        return cluster &&
               std::any_of(
                   cluster->inbound.begin(), cluster->inbound.end(),
                   [&](const auto& peer) { return peer.first == identity; });
    };
    result.client_sessions = static_cast<std::size_t>(std::count_if(
        sessions.begin(), sessions.end(),
        [&](const auto& session) { return !is_peer(session.identity); }));
    result.loop_sessions.push_back(sessions.size());
    if (!cluster) return result;
    auto& view = result.cluster.emplace();
    view.cluster = cluster->cluster;
    view.serial = cluster->serial;
    view.not_after = cluster->not_after;
    view.self_name = cluster->self_name;
    view.expired = state.cluster_expired;
    circuit::NodeStatus node;
    if (state.circuits) {
        node = state.circuits->status();
        auto& circuits = view.circuits;
        circuits.exit = cluster->exit;
        circuits.circuits = node.circuits;
        circuits.entry_circuits = node.entry_circuits;
        circuits.relayed_circuits = node.relayed_circuits;
        circuits.exit_streams = node.exit_streams;
        circuits.refused = node.refused;
        circuits.refused_client_circuits = node.refused_client_circuits;
        circuits.refused_circuit_rate = node.refused_circuit_rate;
        circuits.refused_handshakes = node.refused_handshakes;
        circuits.refused_streams = node.refused_streams;
        circuits.failed = node.failed;
    }
    for (const auto& [identity, name] : cluster->inbound) {
        NativeLinkStatus link;
        link.peer_name = name;
        link.peer_identity = identity;
        for (const auto& counted : node.links) {
            if (counted.peer_identity != identity) continue;
            link.circuits_in = counted.inbound;
            link.circuits_out = counted.outbound;
        }
        for (const auto& outbound : state.links) {
            if (outbound.peer_identity == identity)
                link.outbound = outbound.keeper->status();
        }
        for (const auto& session : sessions) {
            if (session.identity != identity) continue;
            if (link.inbound_sessions++ == 0U ||
                session.admitted_at < link.inbound_since)
                link.inbound_since = session.admitted_at;
        }
        view.links.push_back(std::move(link));
    }
    return result;
}

void NativeServerRuntime::close() noexcept {
    state_->close();
}

}  // namespace yume::runtime
