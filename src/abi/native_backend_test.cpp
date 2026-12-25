/*
 * YUME - Yume Universal Multiprotocol Engine
 * Copyright (C) 2026 FixCraft Inc.
 * Licensed under the GNU Affero General Public License v3.0 or later.
 */

// Exercise the private blocking adapter with a deliberately paused executor.
// Including its implementation keeps test-only controls out of the embed API;
// this executable does not link the separately compiled backend archive.
#include "abi/native_backend.cpp"
#define YUME_TEST_ALIGNED_ALLOCATIONS 1
#include "test_support/allocation_failure.hpp"

#ifndef YUME_TEST_RESOLVER_PROGRAM
#error "YUME_TEST_RESOLVER_PROGRAM names the resolver helper"
#endif

#include <array>
#include <cerrno>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <future>
#include <iostream>
#include <iterator>
#include <stdexcept>
#include <thread>

#include <boost/asio/post.hpp>
#if defined(YUME_HAS_DEVICE_BRIDGE)
#include <fcntl.h>
#include <boost/asio/error.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/address.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/local/connect_pair.hpp>
#include <boost/asio/local/datagram_protocol.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/system/error_code.hpp>
#endif

#if defined(YUME_TEST_WRAP_POSIX_MEMALIGN)
namespace {
thread_local bool intercept_device_activation_allocations = false;
}  // namespace

extern "C" int __real_posix_memalign(void**, std::size_t, std::size_t);
extern "C" int __wrap_posix_memalign(void** storage, std::size_t alignment,
                                     std::size_t size) {
    // Boost.Align uses this route with libc++. Keep the fault on the runner
    // thread during bridge activation and preserve the POSIX error channel.
    try {
        if (intercept_device_activation_allocations)
            yume::test::check_allocation(size);
    } catch (...) {
        return ENOMEM;
    }
    return __real_posix_memalign(storage, alignment, size);
}
#endif

namespace yume::embed {
namespace {

#define CHECK(condition) do { if (!(condition)) { \
    std::cerr << "check failed at " << __LINE__ << ": " #condition "\n"; \
    std::abort(); \
} } while (false)

class TestResponder final : public engine::StreamResponder {
public:
    explicit TestResponder(engine::ServiceKind kind = engine::ServiceKind::ByteStream,
                           std::size_t max_write = 3U)
        : kind_(kind), max_write_(max_write) {}
    engine::ExecutorAffinity executor_affinity() const noexcept override {
        return engine::ExecutorAffinity(77U);
    }
    engine::ServiceKind service_kind() const noexcept override {
        return kind_;
    }
    std::size_t max_write_size() const noexcept override { return max_write_; }
    bool terminated() const noexcept override { return terminated_; }
    void async_read(engine::CancellationToken, ReadCompletion completion) override {
        CHECK(!read_);
        read_ = std::move(completion);
    }
    void async_write(engine::Buffer data, engine::CancellationToken,
                     WriteCompletion completion) override {
        CHECK(!write_);
        ++write_count;
        write_size_ = data.size();
        writes.emplace_back(reinterpret_cast<const char*>(data.bytes().data()), data.size());
        write_ = std::move(completion);
    }
    Status shutdown_write() noexcept override {
        ++shutdown_count;
        return Status::success();
    }
    void close(Status reason) noexcept override {
        terminated_ = true;
        auto read = std::exchange(read_, {});
        auto write = std::exchange(write_, {});
        if (read) read(engine::Result<engine::ReceivedRecord>(reason));
        if (write) write(reason, 0U);
    }
    void data(std::size_t& credit_releases, std::string_view text = "abcdef") {
        const auto bytes = std::as_bytes(std::span(text.data(), text.size()));
        auto payload = engine::Buffer::copy_from(bytes, bytes.size());
        CHECK(payload.ok());
        auto read = std::exchange(read_, {});
        CHECK(read);
        read(engine::Result<engine::ReceivedRecord>(engine::ReceivedRecord(
            std::move(payload).take_value(), engine::CarrierCredit(
                bytes.size(), [&credit_releases, expected = bytes.size()](std::size_t size) {
                    CHECK(size == expected);
                    ++credit_releases;
                }))));
    }
    void fin() {
        auto read = std::exchange(read_, {});
        CHECK(read);
        read(engine::Result<engine::ReceivedRecord>(Status(StatusCode::EndOfStream)));
    }
    void sent() {
        auto write = std::exchange(write_, {});
        CHECK(write);
        write(Status::success(), write_size_);
    }
    bool has_pending_io() const noexcept { return bool(read_) || bool(write_); }
    std::size_t write_count{0U};
    std::size_t shutdown_count{0U};
    std::vector<std::string> writes;

private:
    const engine::ServiceKind kind_;
    const std::size_t max_write_;
    ReadCompletion read_;
    WriteCompletion write_;
    std::size_t write_size_{0U};
    std::atomic<bool> terminated_{false};
};

struct Fixture final {
    explicit Fixture(const v1::Config& config,
                     engine::ServiceKind kind = engine::ServiceKind::ByteStream,
                     std::size_t max_write = 3U)
        : responder(std::make_shared<TestResponder>(kind, max_write)) {
        auto context = providers::AsioExecutionContext::create(engine::ExecutorAffinity(77U));
        CHECK(context.ok());
        run = std::make_shared<NativeRun>(
            std::move(context).take_value(), config, std::filesystem::path{},
            std::filesystem::path{},
            std::vector<BackendService>{{"tcp", BackendServiceKind::ByteStream},
                                        {"tcp", BackendServiceKind::Packet}},
            providers::AsioTcpSocketProtector{},
            std::make_shared<BackendRecord>(), std::nullopt);
    }
    ~Fixture() {
        for (const auto& stream : streams) stream->close();
        drain();
        CHECK(!responder->has_pending_io());
    }
    template <typename Function>
    void on_runner(Function function) {
        boost::asio::post(run->context->executor(), std::move(function));
        run->context->poll();
    }
    std::shared_ptr<NativeStream> stream() {
        auto value = std::make_shared<NativeStream>(run, responder, BackendPeerIdentity{});
        streams.push_back(value);
        on_runner([value] { value->start_reading(); });
        return value;
    }
    void drain() {
        if (run->drained()) return;
        run->begin_stop();
        // NativeRun normally closes its NativeEndpoint here, which stops the
        // session and settles every responder callback. This fixture has no
        // endpoint: model that engine completion on the owning executor even
        // when stopping has already refused new stream control submissions.
        on_runner([this] { responder->close(Status(StatusCode::Closed)); });
        run->context->finish();
        run->run_until_drained();
    }
    std::shared_ptr<NativeRun> run;
    std::shared_ptr<TestResponder> responder;
    std::vector<std::shared_ptr<NativeStream>> streams;
};

void test_shutdown_deadlines(const v1::Config& config) {
    for (const std::uint32_t timeout : {0U, 20U}) {
        Fixture fixture(config);
        const auto stream = fixture.stream();
        std::string error;
        const auto before = Clock::now();
        CHECK(stream->shutdown_write(timeout, error) ==
              (timeout == 0U ? BackendIo::WouldBlock : BackendIo::Timeout));
        CHECK(Clock::now() - before < std::chrono::seconds(1));
        CHECK(fixture.responder->shutdown_count == 0U);
        CHECK(stream->write("x", 1U, 0U, error) == BackendIo::Closed);
        CHECK(stream->write(nullptr, 0U, 0U, error) == BackendIo::Closed);
        fixture.run->context->poll();
        CHECK(stream->shutdown_write(0U, error) == BackendIo::Ok);
        CHECK(stream->shutdown_write(0U, error) == BackendIo::Ok);
        CHECK(fixture.responder->shutdown_count == 1U);
    }
}

void test_empty_writes_observe_terminal_state(const v1::Config& config) {
    for (const unsigned terminal : {0U, 1U, 2U}) {
        Fixture fixture(config);
        const auto stream = fixture.stream();
        std::string error = "stale diagnostic";
        CHECK(stream->write(nullptr, 0U, 0U, error) == BackendIo::Ok);
        CHECK(error.empty() && fixture.responder->write_count == 0U);
        CHECK(stream->write("x", 1U, 0U, error) == BackendIo::Ok);
        // Empty writes do not wait behind an already admitted write.
        CHECK(stream->write(nullptr, 0U, 0U, error) == BackendIo::Ok);
        if (terminal == 0U) {
            stream->close();
        } else if (terminal == 1U) {
            fixture.run->begin_stop();
        } else {
            fixture.on_runner(
                [&] { fixture.responder->close(Status(StatusCode::Closed)); });
        }
        CHECK(stream->write(nullptr, 0U, 0U, error) == BackendIo::Closed);
        CHECK(!error.empty());
    }
}

void test_write_admission_is_all_or_none(const v1::Config& config) {
    Fixture fixture(config);
    const auto stream = fixture.stream();
    std::string error;
    CHECK(stream->write("abcdef", 6U, 0U, error) == BackendIo::Ok);
    fixture.run->context->poll();
    CHECK(fixture.responder->write_count == 1U);
    CHECK(stream->write("later", 5U, 0U, error) == BackendIo::WouldBlock);
    CHECK(stream->write("later", 5U, 20U, error) == BackendIo::Timeout);
    CHECK(stream->shutdown_write(0U, error) == BackendIo::WouldBlock);
    CHECK(fixture.responder->shutdown_count == 0U);
    fixture.on_runner([&] { fixture.responder->sent(); fixture.responder->sent(); });
    CHECK(fixture.responder->write_count == 2U);
    CHECK(stream->write("x", 1U, 0U, error) == BackendIo::Ok);
    fixture.run->context->poll();
    CHECK(fixture.responder->write_count == 3U);
}

void test_partial_read_credit_and_terminal_precedence(const v1::Config& config) {
    for (const bool abort : {false, true}) {
        std::size_t releases = 0U; // Outlives the fixture's final record drain.
        Fixture fixture(config);
        const auto stream = fixture.stream();
        fixture.on_runner([&] { fixture.responder->data(releases); fixture.responder->fin(); });
        std::array<char, 6U> bytes{};
        std::size_t received = 0U;
        std::string error;
        CHECK(stream->read(bytes.data(), 2U, 0U, received, error) == BackendIo::Ok);
        CHECK(received == 2U && releases == 0U);
        fixture.run->context->poll();
        CHECK(releases == 0U);
        CHECK(stream->read(bytes.data() + 2U, 4U, 0U, received, error) == BackendIo::Ok);
        CHECK(received == 4U && std::string_view(bytes.data(), bytes.size()) == "abcdef");
        CHECK(releases == 0U);
        fixture.run->context->poll();
        CHECK(releases == 1U);
        CHECK(stream->read(bytes.data(), bytes.size(), 0U, received, error) == BackendIo::Eof);
        if (abort) fixture.on_runner([&] { fixture.responder->close(Status(StatusCode::Cancelled)); });
        else fixture.drain();
        CHECK(stream->read(bytes.data(), bytes.size(), 0U, received, error) == BackendIo::Closed);
        CHECK(received == 0U);
    }
}

void test_runner_failure_stops_and_drains(const v1::Config& config) {
    Fixture fixture(config);
    bool tail_ran = false;
    boost::asio::post(fixture.run->context->executor(), [] { throw std::runtime_error("delivery failed"); });
    boost::asio::post(fixture.run->context->executor(), [&] { tail_ran = true; });
    fixture.run->run_until_drained();
    CHECK(tail_ran && fixture.run->drained() && !fixture.run->running());
}

void test_termination_discards_unread_suffix(const v1::Config& config) {
    for (const bool abort : {false, true}) {
        std::size_t releases = 0U;
        Fixture fixture(config);
        const auto stream = fixture.stream();
        fixture.on_runner([&] { fixture.responder->data(releases); fixture.responder->fin(); });
        std::array<char, 2U> bytes{};
        std::size_t received = 0U;
        std::string error;
        CHECK(stream->read(bytes.data(), bytes.size(), 0U, received, error) == BackendIo::Ok);
        CHECK(received == 2U && releases == 0U);
        if (abort) fixture.on_runner([&] { fixture.responder->close(Status(StatusCode::Cancelled)); });
        else fixture.run->begin_stop();
        bytes.fill('!');
        CHECK(stream->read(bytes.data(), bytes.size(), 0U, received, error) == BackendIo::Closed);
        CHECK(received == 0U && bytes[0] == '!' && bytes[1] == '!');
    }
}

void test_accept_does_not_wait_for_runner(const v1::Config& config) {
    for (const bool rollback : {false, true}) {
        Fixture fixture(config);
        std::size_t completions = 0U;
        StatusCode outcome = StatusCode::Internal;
        fixture.on_runner([&] {
            auto peer = engine::PeerEvidence::create(engine::EndpointRole::Client,
                "device", "test", std::vector<std::byte>(32U, std::byte{1}));
            auto id = engine::StreamId::application(1U, engine::EndpointRole::Client);
            CHECK(peer.ok() && id.ok());
            auto open = engine::StreamOpenContext::create(id.value(), "tcp",
                engine::ServiceKind::ByteStream, std::move(peer).take_value());
            CHECK(open.ok());
            fixture.run->offer(0U, std::move(open).take_value(), fixture.responder,
                [&](Status status) { ++completions; outcome = status.code(); });
        });
        std::shared_ptr<NativeStream> accepted;
        std::string error;
        const auto before = Clock::now();
        CHECK(fixture.run->accept(0U, 0U, accepted, error) == BackendIo::Ok);
        CHECK(Clock::now() - before < std::chrono::seconds(1));
        CHECK(accepted && completions == 0U);
        fixture.streams.push_back(accepted);
        if (rollback) accepted->close();
        fixture.run->context->poll();
        CHECK(completions == 1U);
        CHECK(outcome == (rollback ? StatusCode::Cancelled : StatusCode::Ok));
    }
}

void test_abandoned_opens_release_waiting_capacity(const v1::Config& config) {
    std::size_t refusals = 0U;  // Outlives the fixture's final OPEN refusals.
    Fixture fixture(config);
    fixture.on_runner([&] {
        for (std::size_t index = 0U; index <= kMaxWaitingOpens; ++index) {
            const auto responder = std::make_shared<TestResponder>();
            auto peer = engine::PeerEvidence::create(engine::EndpointRole::Client,
                "device", "test", std::vector<std::byte>(32U, std::byte{1}));
            auto id = engine::StreamId::application(1U, engine::EndpointRole::Client);
            CHECK(peer.ok() && id.ok());
            auto open = engine::StreamOpenContext::create(id.value(), "tcp",
                engine::ServiceKind::ByteStream, std::move(peer).take_value());
            CHECK(open.ok());
            fixture.run->offer(0U, std::move(open).take_value(), responder,
                [&](Status status) { if (!status.ok()) ++refusals; });
            responder->close(Status(StatusCode::Cancelled));
        }
    });
    CHECK(refusals == 0U);
}

void test_packet_boundaries_and_credit(const v1::Config& config) {
    std::size_t releases = 0U;
    Fixture fixture(config, engine::ServiceKind::PacketChannel, 32U);
    const auto stream = fixture.stream();
    fixture.on_runner([&] {
        fixture.responder->data(releases, "first");
        fixture.responder->data(releases, "second");
        fixture.responder->data(releases, "x");
        fixture.responder->fin();
    });
    std::array<char, 16U> bytes{};
    std::array<BackendPacketSlot, 3U> slots{{{99U, 99U}, {99U, 99U}, {99U, 99U}}};
    std::size_t received = 99U;
    std::size_t required = 99U;
    std::string error;
    CHECK(stream->read_packets(nullptr, 0U, slots, 0U, received, required, error) ==
          BackendIo::BufferTooSmall);
    CHECK(received == 0U && required == 5U && slots[0].offset == 99U);
    CHECK(stream->read_packets(bytes.data(), 4U, slots, 0U, received, required, error) ==
          BackendIo::BufferTooSmall);
    fixture.run->context->poll();
    CHECK(releases == 0U && received == 0U && required == 5U);
    // The third packet fits after the first, but the second must not be skipped.
    CHECK(stream->read_packets(bytes.data(), 6U, slots, 0U, received, required, error) ==
          BackendIo::Ok);
    CHECK(received == 1U && required == 0U && slots[0].offset == 0U && slots[0].size == 5U);
    CHECK(slots[1].offset == 99U && std::string_view(bytes.data(), 5U) == "first");
    CHECK(releases == 0U);
    fixture.run->context->poll();
    CHECK(releases == 1U);
    CHECK(stream->read_packets(bytes.data(), bytes.size(), slots, 0U,
                               received, required, error) == BackendIo::Ok);
    CHECK(received == 2U && required == 0U && slots[0].offset == 0U && slots[0].size == 6U);
    CHECK(slots[1].offset == 6U && slots[1].size == 1U && slots[2].offset == 99U);
    CHECK(std::string_view(bytes.data(), 7U) == "secondx" && releases == 1U);
    fixture.run->context->poll();
    CHECK(releases == 3U);
    CHECK(stream->read_packets(bytes.data(), bytes.size(), slots, 0U,
                               received, required, error) == BackendIo::Eof);
    CHECK(received == 0U && required == 0U);
}

void test_packet_admission_and_copy(const v1::Config& config) {
    Fixture fixture(config, engine::ServiceKind::PacketChannel, 6U);
    const auto stream = fixture.stream();
    std::string error;
    const std::array<BackendPacketView, 2U> bad{{{"ok", 2U}, {"toolong", 7U}}};
    CHECK(stream->write_packets(bad, 0U, error) == BackendIo::Invalid);
    CHECK(stream->write_packets({}, 0U, error) == BackendIo::Invalid);
    const std::array<BackendPacketView, 1U> empty{{{"", 0U}}};
    CHECK(stream->write_packets(empty, 0U, error) == BackendIo::Invalid);
    fixture.run->context->poll();
    CHECK(fixture.responder->write_count == 0U);
    std::array<char, 3U> input{'a', 'b', 'c'};
    const std::array<BackendPacketView, 2U> batch{{{input.data(), input.size()}, {"de", 2U}}};
    CHECK(stream->write_packets(batch, 0U, error) == BackendIo::Ok);
    input.fill('!');
    fixture.run->context->poll();
    CHECK(fixture.responder->write_count == 1U && fixture.responder->writes[0] == "abc");
    CHECK(stream->write_packets(batch, 0U, error) == BackendIo::WouldBlock);
    CHECK(stream->write_packets(batch, 20U, error) == BackendIo::Timeout);
    fixture.on_runner([&] { fixture.responder->sent(); fixture.responder->sent(); });
    CHECK(fixture.responder->write_count == 2U && fixture.responder->writes[1] == "de");
    CHECK(stream->write_packets(batch, 0U, error) == BackendIo::Ok);
}

void test_packet_close_and_stop_wake_waiters(const v1::Config& config) {
    for (const bool stop : {false, true}) {
        Fixture fixture(config, engine::ServiceKind::PacketChannel, 6U);
        const auto stream = fixture.stream();
        const std::array<BackendPacketView, 1U> batch{{{"queued", 6U}}};
        std::string error;
        CHECK(stream->write_packets(batch, 0U, error) == BackendIo::Ok);
        fixture.run->context->poll();
        auto reader = std::async(std::launch::async, [stream] {
            char storage{};
            std::array<BackendPacketSlot, 1U> slots{};
            std::size_t received = 99U;
            std::size_t required = 99U;
            std::string message;
            const auto result = stream->read_packets(&storage, 1U, slots, 3000U,
                                                     received, required, message);
            CHECK(received == 0U && required == 0U);
            return result;
        });
        auto writer = std::async(std::launch::async, [stream, batch] {
            std::string message;
            return stream->write_packets(batch, 3000U, message);
        });
        CHECK(reader.wait_for(std::chrono::milliseconds(20)) == std::future_status::timeout);
        CHECK(writer.wait_for(std::chrono::milliseconds(20)) == std::future_status::timeout);
        if (stop) fixture.run->begin_stop();
        else stream->close();
        CHECK(reader.wait_for(std::chrono::seconds(1)) == std::future_status::ready);
        CHECK(writer.wait_for(std::chrono::seconds(1)) == std::future_status::ready);
        CHECK(reader.get() == BackendIo::Closed && writer.get() == BackendIo::Closed);
    }
}

void test_packet_accept_kind_separation(const v1::Config& config) {
    Fixture fixture(config, engine::ServiceKind::PacketChannel, 6U);
    const auto stream_index = fixture.run->waiting_index("tcp", BackendServiceKind::ByteStream);
    const auto packet_index = fixture.run->waiting_index("tcp", BackendServiceKind::Packet);
    CHECK(stream_index && packet_index && stream_index != packet_index);
    std::size_t accepted_count = 0U;
    fixture.on_runner([&] {
        auto peer = engine::PeerEvidence::create(engine::EndpointRole::Client,
            "device", "test", std::vector<std::byte>(32U, std::byte{1}));
        auto id = engine::StreamId::application(1U, engine::EndpointRole::Client);
        CHECK(peer.ok() && id.ok());
        auto open = engine::StreamOpenContext::create(id.value(), "tcp",
            engine::ServiceKind::PacketChannel, std::move(peer).take_value());
        CHECK(open.ok());
        fixture.run->offer(*packet_index, std::move(open).take_value(), fixture.responder,
            [&](Status status) { CHECK(status.ok()); ++accepted_count; });
    });
    std::shared_ptr<NativeStream> accepted;
    std::string error;
    CHECK(fixture.run->accept(*stream_index, 0U, accepted, error) == BackendIo::WouldBlock);
    CHECK(!accepted && accepted_count == 0U);
    CHECK(fixture.run->accept(*packet_index, 0U, accepted, error) == BackendIo::Ok);
    CHECK(accepted && accepted_count == 0U);
    fixture.streams.push_back(accepted);
    fixture.run->context->poll();
    CHECK(accepted_count == 1U);
}

void test_packet_stopped_fixture_releases_ownership(const v1::Config& config) {
    std::weak_ptr<NativeRun> weak_run;
    std::weak_ptr<NativeStream> weak_stream;
    {
        Fixture fixture(config, engine::ServiceKind::PacketChannel, 6U);
        const auto stream = fixture.stream();
        weak_run = fixture.run;
        weak_stream = stream;
        const std::array<BackendPacketView, 1U> batch{{{"queued", 6U}}};
        std::string error;
        CHECK(stream->write_packets(batch, 0U, error) == BackendIo::Ok);
        fixture.run->context->poll();
        CHECK(fixture.responder->has_pending_io());
        fixture.run->begin_stop();
    }
    CHECK(weak_stream.expired() && weak_run.expired());
}

void test_packet_allocation_rollback(const v1::Config& config) {
    std::size_t failures = 0U;
    bool completed = false;
    for (std::size_t nth = 1U; nth <= 64U; ++nth) {
        Fixture fixture(config, engine::ServiceKind::PacketChannel, 6U);
        const auto stream = fixture.stream();
        const std::array<BackendPacketView, 2U> batch{{{"first", 5U}, {"second", 6U}}};
        std::string error;
        BackendIo outcome = BackendIo::ResourceExhausted;
        yume::test::arm_allocation_failure(nth);
        try {
            outcome = stream->write_packets(batch, 0U, error);
        } catch (const std::bad_alloc&) {
            // The public ABI contains exceptions from the internal seam.
        }
        const bool fired = yume::test::disarm_allocation_failure();
        if (!fired) {
            CHECK(outcome == BackendIo::Ok);
            completed = true;
            break;
        }
        ++failures;
        CHECK(outcome == BackendIo::ResourceExhausted);
        fixture.run->context->poll();
        CHECK(fixture.responder->write_count == 0U);
        CHECK(stream->write_packets(batch, 0U, error) == BackendIo::Ok);
        fixture.run->context->poll();
        fixture.on_runner([&] { fixture.responder->sent(); fixture.responder->sent(); });
        CHECK((fixture.responder->writes == std::vector<std::string>{"first", "second"}));
    }
    CHECK(failures > 0U && completed);
}

void test_packet_close_discards_unread_on_runner(const v1::Config& config) {
    std::size_t releases = 0U;
    Fixture fixture(config, engine::ServiceKind::PacketChannel, 6U);
    const auto stream = fixture.stream();
    fixture.on_runner([&] {
        fixture.responder->data(releases, "first");
        fixture.responder->data(releases, "second");
    });
    stream->close();
    CHECK(releases == 0U);
    std::array<char, 6U> storage{};
    std::array<BackendPacketSlot, 1U> slots{{{99U, 99U}}};
    std::size_t count = 99U;
    std::size_t required = 99U;
    std::string error;
    CHECK(stream->read_packets(storage.data(), storage.size(), slots, 0U,
                               count, required, error) == BackendIo::Closed);
    CHECK(count == 0U && required == 0U && slots[0].offset == 99U);
    fixture.run->context->poll();
    CHECK(releases == 2U);
}

void test_packet_configured_batch_bound(const v1::Config& config) {
    std::size_t releases = 0U;
    Fixture fixture(config, engine::ServiceKind::PacketChannel, 6U);
    const auto stream = fixture.stream();
    const std::size_t limit = config.limits().max_packet_batch();
    CHECK(limit < kMaxPacketBatch);
    const std::vector<BackendPacketView> oversized(limit + 1U, {"x", 1U});
    std::string error;
    CHECK(stream->write_packets(oversized, 0U, error) == BackendIo::ResourceExhausted);
    fixture.run->context->poll();
    CHECK(fixture.responder->write_count == 0U);
    fixture.on_runner([&] {
        for (std::size_t i = 0U; i <= limit; ++i) fixture.responder->data(releases, "x");
    });
    std::array<char, kMaxPacketBatch> storage{};
    std::array<BackendPacketSlot, kMaxPacketBatch> slots{};
    std::size_t count = 0U;
    std::size_t required = 0U;
    CHECK(stream->read_packets(storage.data(), storage.size(), slots, 0U,
                               count, required, error) == BackendIo::Ok);
    CHECK(count == limit && required == 0U && releases == 0U);
    fixture.run->context->poll();
    CHECK(releases == limit);
    CHECK(stream->read_packets(storage.data(), storage.size(), slots, 0U,
                               count, required, error) == BackendIo::Ok);
    CHECK(count == 1U && required == 0U);
}

v1::Config read_kit_config(const std::filesystem::path& path) {
    std::ifstream input(path);
    CHECK(input);
    const std::string text{std::istreambuf_iterator<char>(input),
                           std::istreambuf_iterator<char>()};
    return v1::ParseJson(text);
}

#if defined(YUME_HAS_DEVICE_BRIDGE)
void test_device_start_stop_settles(const std::filesystem::path& kit,
                                    bool cancel) {
    const auto base = kit / "client";
    const auto config = read_kit_config(base / "yume.json");
    boost::asio::io_context sockets;
    // Accept TCP but never answer TLS, so only cancellation can finish start.
    boost::asio::ip::tcp::acceptor listener(
        sockets, {boost::asio::ip::make_address("127.0.0.1"),
                  std::get<v1::ClientEndpoint>(config.endpoint()).port()});
    listener.non_blocking(true);
    boost::asio::local::datagram_protocol::socket device(sockets),
        peer(sockets);
    boost::asio::local::connect_pair(device, peer);
    boost::asio::local::datagram_protocol::socket observer(sockets);
    const int duplicate = ::fcntl(device.native_handle(), F_DUPFD_CLOEXEC, 0);
    CHECK(duplicate >= 0);
    observer.assign(boost::asio::local::datagram_protocol{}, duplicate);
    observer.non_blocking(true);
    DeviceOptions options;
    options.descriptor = device.native_handle();
    options.stream_service = "echo";
    options.ipv4 =
        runtime::DeviceAddressPair{{127U, 0U, 0U, 1U}, {127U, 0U, 0U, 2U}};
    auto context =
        providers::AsioExecutionContext::create(engine::ExecutorAffinity(79U));
    CHECK(context.ok());
    auto run = std::make_shared<NativeRun>(
        std::move(context).take_value(), config, base,
        std::filesystem::path(YUME_TEST_RESOLVER_PROGRAM),
        std::vector<BackendService>{}, providers::AsioTcpSocketProtector{},
        std::make_shared<BackendRecord>(), options);
    auto startup =
        std::make_shared<StartOperation>(run, std::chrono::seconds(30));
    const std::weak_ptr<NativeRun> weak_run = run;
    const std::weak_ptr<StartOperation> weak_startup = startup;
    CHECK(run->submit(startup->task, startup));
    std::jthread runner([run] { run->run_until_drained(); });
    boost::asio::ip::tcp::socket stalled(sockets);
    const auto accept_limit = Clock::now() + std::chrono::seconds(5);
    for (;;) {
        boost::system::error_code error;
        listener.accept(stalled, error);
        if (!error) break;
        CHECK(error == boost::asio::error::would_block ||
              error == boost::asio::error::try_again);
        CHECK(Clock::now() < accept_limit);
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    Status result;
    CHECK(!startup->wait(Clock::now(), result));
    constexpr std::array<char, 7U> pending{'p', 'e', 'n', 'd', 'i', 'n', 'g'};
    CHECK(peer.send(boost::asio::buffer(pending)) == pending.size());
    // Let a ready device handler run before cancelling/failing authentication.
    // The old bridge consumes this invalid packet. A prepared bridge leaves it.
    std::promise<void> elapsed;
    auto barrier = elapsed.get_future();
    boost::asio::post(run->context->executor(), [&] {
        auto timer = std::make_shared<boost::asio::steady_timer>(
            run->context->executor());
        timer->expires_after(std::chrono::milliseconds(50));
        timer->async_wait(
            [timer, &elapsed](const boost::system::error_code& error) {
                CHECK(!error);
                elapsed.set_value();
            });
    });
    CHECK(barrier.wait_for(std::chrono::seconds(2)) ==
          std::future_status::ready);
    if (!cancel) {
        stalled.close();
        CHECK(startup->wait(Clock::now() + std::chrono::seconds(3), result));
        CHECK(!result.ok() && result.code() != StatusCode::Cancelled);
    }
    const auto stopped_at = Clock::now();
    run->begin_stop();
    // Closing and draining I/O alone must also wake the blocking start.
    run->context->finish();
    runner.join();
    CHECK(run->drained());
    CHECK(startup->wait(Clock::now() + std::chrono::seconds(1), result));
    CHECK(Clock::now() - stopped_at < std::chrono::seconds(2));
    CHECK(!result.ok());
    if (cancel) CHECK(result.code() == StatusCode::Cancelled);
    std::array<char, pending.size()> preserved{};
    boost::system::error_code read_error;
    CHECK(observer.receive(boost::asio::buffer(preserved), 0, read_error) ==
          pending.size());
    CHECK(!read_error && preserved == pending);
    run->begin_stop();
    Status repeated;
    CHECK(startup->wait(Clock::now(), repeated));
    CHECK(repeated.code() == result.code());
    startup.reset();
    run.reset();
    CHECK(weak_startup.expired() && weak_run.expired());
}

void test_device_reads_after_authenticated_start(
    const std::filesystem::path& kit) {
    const auto server_base = kit / "server";
    const auto client_base = kit / "client";
    NativeBackend server(read_kit_config(server_base / "yumed.json"),
                         server_base, {}, {}, {}, std::nullopt);
    std::string error;
    CHECK(server.start(0U, nullptr, error) == BackendIo::Ok);
    boost::asio::io_context sockets;
    boost::asio::local::datagram_protocol::socket device(sockets),
        peer(sockets);
    boost::asio::local::connect_pair(device, peer);
    DeviceOptions options;
    options.descriptor = device.native_handle();
    options.stream_service = "echo";
    options.ipv4 =
        runtime::DeviceAddressPair{{127U, 0U, 0U, 1U}, {127U, 0U, 0U, 2U}};
    NativeBackend client(read_kit_config(client_base / "yume.json"),
                         client_base, YUME_TEST_RESOLVER_PROGRAM, {}, {},
                         options);
    constexpr std::array<char, 3U> payload{'i', 'p', '?'};
    CHECK(peer.send(boost::asio::buffer(payload)) == payload.size());
    CHECK(client.start(5000U, nullptr, error) == BackendIo::Ok);
    const auto deadline = Clock::now() + std::chrono::seconds(2);
    while (device.available() != 0U) {
        CHECK(Clock::now() < deadline);
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    client.stop();
    CHECK(peer.send(boost::asio::buffer(payload)) == payload.size());
    std::array<char, payload.size()> preserved{};
    CHECK(device.receive(boost::asio::buffer(preserved)) == payload.size());
    CHECK(preserved == payload);
}

void test_device_activation_failure_drains_authenticated_run(
    const std::filesystem::path& kit) {
    const auto server_base = kit / "server";
    const auto client_base = kit / "client";
    NativeBackend server(read_kit_config(server_base / "yumed.json"),
                         server_base, {}, {}, {}, std::nullopt);
    std::string error;
    CHECK(server.start(0U, nullptr, error) == BackendIo::Ok);
    boost::asio::io_context sockets;
    boost::asio::local::datagram_protocol::socket device(sockets),
        peer(sockets);
    boost::asio::local::connect_pair(device, peer);
    DeviceOptions options;
    options.descriptor = device.native_handle();
    options.stream_service = "echo";
    options.ipv4 =
        runtime::DeviceAddressPair{{127U, 0U, 0U, 1U}, {127U, 0U, 0U, 2U}};
    auto context = providers::AsioExecutionContext::create(
        engine::ExecutorAffinity(0x44455646U));
    CHECK(context.ok());
    auto run = std::make_shared<NativeRun>(
        std::move(context).take_value(),
        read_kit_config(client_base / "yume.json"), client_base,
        YUME_TEST_RESOLVER_PROGRAM, std::vector<BackendService>{},
        providers::AsioTcpSocketProtector{}, std::make_shared<BackendRecord>(),
        options);
    const std::weak_ptr<NativeRun> weak_run = run;
    std::weak_ptr<engine::SessionEngine> weak_session;
    unsigned stopped = 0U;
    std::promise<void> prepared;
    auto ready = prepared.get_future();
    boost::asio::post(run->context->executor(), [&, run] {
        CHECK(run->create_endpoint(std::chrono::seconds(5)).ok());
        auto bridge = runtime::DeviceBridge::create(
            run->context, options,
            [weak_run] {
                const auto owner = weak_run.lock();
                return owner ? owner->active_session() : nullptr;
            },
            [&](Status) { ++stopped; });
        CHECK(bridge.ok());
        run->bridge = std::move(bridge).take_value();
        // Authenticate before activating the bridge so arming failure leaves
        // a live session for the shutdown path to tear down.
        run->keeper->start();
        prepared.set_value();
    });
    std::jthread runner([run] { run->run_until_drained(); });
    CHECK(ready.wait_for(std::chrono::seconds(2)) == std::future_status::ready);
    const auto deadline = Clock::now() + std::chrono::seconds(5);
    while (run->keeper->status().state !=
           runtime::NativeClientState::Connected) {
        CHECK(Clock::now() < deadline);
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    std::promise<Status> activated;
    auto activation = activated.get_future();
    boost::asio::post(run->context->executor(), [&, run] {
        weak_session = run->active_session();
        CHECK(!weak_session.expired());
        // Asio can recover from a single allocation failure while arming.
        // Keep failing on this thread until activation returns.
        thread_local bool injected = false;
        injected = false;
        yume::test::before_allocate = [](std::size_t) {
            injected = true;
            throw std::bad_alloc();
        };
#if defined(YUME_TEST_WRAP_POSIX_MEMALIGN)
        intercept_device_activation_allocations = true;
#endif
        auto status = run->bridge->start();
#if defined(YUME_TEST_WRAP_POSIX_MEMALIGN)
        intercept_device_activation_allocations = false;
#endif
        yume::test::before_allocate = nullptr;
        CHECK(injected);
        if (status.code() != StatusCode::ResourceExhausted) {
            std::cerr << "bridge activation failure status="
                      << static_cast<unsigned>(status.code()) << '\n';
        }
        CHECK(run->bridge->start().code() == StatusCode::Closed);
        activated.set_value(std::move(status));
    });
    CHECK(activation.wait_for(std::chrono::seconds(2)) ==
          std::future_status::ready);
    const Status result = activation.get();
    CHECK(result.code() == StatusCode::ResourceExhausted);
    // NativeBackend::start_run takes this same shutdown path for any failed
    // success decision: close the bridge, keeper and endpoint, then drain.
    run->begin_stop();
    run->context->finish();
    runner.join();
    CHECK(run->drained() && stopped == 0U);
    CHECK(run->keeper->status().state == runtime::NativeClientState::Closed);
    CHECK(run->endpoint()->session_count() == 0U && weak_session.expired());
    run.reset();
    CHECK(weak_run.expired());
}
#endif

struct PausedClient final {
    PausedClient(const v1::Config& config, const std::filesystem::path& base) {
        auto context = providers::AsioExecutionContext::create(
            engine::ExecutorAffinity(78U));
        CHECK(context.ok());
        run = std::make_shared<NativeRun>(
            std::move(context).take_value(), config, base,
            std::filesystem::path(YUME_TEST_RESOLVER_PROGRAM),
            std::vector<BackendService>{}, providers::AsioTcpSocketProtector{},
            std::make_shared<BackendRecord>(), std::nullopt);
        auto startup =
            std::make_shared<StartOperation>(run, std::chrono::seconds(10));
        startup_owner = startup;
        CHECK(run->submit(startup->task, startup));
        // Stopping this temporary runner pauses delivery without ending the
        // NativeRun. run_until_drained() would instead mark it terminal.
        std::jthread runner([run = run] {
            try {
                run->context->run();
            } catch (...) {
                CHECK(false);
            }
        });
        Status status;
        bool settled = false;
        try {
            settled =
                startup->wait(Clock::now() + std::chrono::seconds(12), status);
        } catch (...) {
            run->context->stop();
            throw;
        }
        run->context->stop();
        runner.join();
        CHECK(settled && status.ok());
        CHECK(run->running() && run->session);
        run->context->poll();
        CHECK(run->session->state() == engine::SessionState::Active);
    }

    ~PausedClient() {
        run->begin_stop();
        run->context->finish();
        run->run_until_drained();
    }

    std::shared_ptr<NativeRun> run;
    std::weak_ptr<StartOperation> startup_owner;
};

std::vector<std::string> reactor_descriptors() {
    std::vector<std::string> targets;
#if defined(__linux__)
    for (const auto& entry :
         std::filesystem::directory_iterator("/proc/self/fd")) {
        std::error_code error;
        const auto target = std::filesystem::read_symlink(entry.path(), error);
        if (!error && (target == "anon_inode:[eventfd]" ||
                       target == "anon_inode:[eventpoll]")) {
            targets.push_back(target.string());
        }
    }
    std::sort(targets.begin(), targets.end());
#endif
    return targets;
}

void test_authenticated_runs_release_owners(const std::filesystem::path& kit) {
    const auto server_base = kit / "server";
    const auto client_base = kit / "client";
    NativeBackend server(read_kit_config(server_base / "yumed.json"),
                         server_base, {}, {}, {}, std::nullopt);
    std::string error;
    CHECK(server.start(0U, nullptr, error) == BackendIo::Ok);
    const auto config = read_kit_config(client_base / "yume.json");
    std::vector<std::string> warmed_reactors;
    // One warm-up client, then sixteen clients with two runs apiece. Check
    // actual owner release, not eventual process-exit cleanup or a GC hint.
    for (std::size_t client = 0U; client < 17U; ++client) {
        for (std::size_t attempt = 0U; attempt < 2U; ++attempt) {
            std::weak_ptr<NativeRun> weak_run;
            std::weak_ptr<providers::AsioExecutionContext> weak_context;
            std::weak_ptr<engine::SessionEngine> weak_session;
            std::weak_ptr<StartOperation> weak_startup;
            {
                PausedClient started(config, client_base);
                weak_run = started.run;
                weak_context = started.run->context;
                weak_session = started.run->session;
                weak_startup = started.startup_owner;
            }
            std::cout << "released client=" << client << " run=" << attempt
                      << " owners=" << weak_run.expired() << ','
                      << weak_context.expired() << ',' << weak_session.expired()
                      << ',' << weak_startup.expired() << std::endl;
            CHECK(weak_startup.expired());
            CHECK(weak_run.expired());
            CHECK(weak_session.expired());
            CHECK(weak_context.expired());
        }
        const auto reactors = reactor_descriptors();
        std::cout << "closed client=" << client
                  << " reactor_fds=" << reactors.size() << std::endl;
        if (client == 0U)
            warmed_reactors = reactors;
        else
            CHECK(reactors == warmed_reactors);
    }
}

void test_session_end_status_publication(const std::filesystem::path& kit,
                                         engine::ServiceKind kind,
                                         bool stopping) {
    const bool packet = kind == engine::ServiceKind::PacketChannel;
    const auto server_base = kit / "server";
    const auto client_base = kit / "client";
    NativeBackend server(
        read_kit_config(server_base /
                        (packet ? "packet-services.json" : "yumed.json")),
        server_base, {},
        std::vector<BackendService>{
            {"echo", packet ? BackendServiceKind::Packet
                            : BackendServiceKind::ByteStream}},
        {}, std::nullopt);
    std::string error;
    CHECK(server.start(0U, nullptr, error) == BackendIo::Ok);
    PausedClient client(
        read_kit_config(client_base /
                        (packet ? "routes-udp.json" : "yume.json")),
        client_base);
    const auto& run = client.run;
    BackendStatus active;
    run->fill_status(active);
    CHECK(active.session == BackendSession::Active);
    CHECK(active.failure == BackendIo::Ok);
    CHECK(active.sessions == 1U && active.failed_attempts == 0U);
    const auto after = run->record->messages.after(0U);
    const auto last_seq = after.entries.empty() ? 0U : after.entries.back().seq;

    if (stopping) run->begin_stop();
    // The engine closes before its executor delivers the endpoint's end
    // notification. Status must not pair Ended with the previous failure.
    run->session->stop(Status(StatusCode::PermissionDenied,
                              "test session permission revoked"));
    CHECK(run->session->state() != engine::SessionState::Active);
    CHECK(run->record->messages.after(last_seq).entries.empty());
    BackendStatus pending;
    run->fill_status(pending);
    CHECK(pending.session ==
          (stopping ? BackendSession::None : BackendSession::Active));
    CHECK(pending.failure == BackendIo::Ok);
    CHECK(pending.failure_message.empty());
    CHECK(pending.sessions == 1U && pending.failed_attempts == 0U);

    run->context->poll();
    BackendStatus ended;
    run->fill_status(ended);
    CHECK(ended.sessions == 1U && ended.failed_attempts == 0U);
    const auto messages = run->record->messages.after(last_seq);
    CHECK(messages.missed == 0U);
    if (stopping) {
        CHECK(ended.session == BackendSession::None);
        CHECK(ended.failure == BackendIo::Ok);
        CHECK(ended.failure_message.empty());
        CHECK(messages.entries.empty());
    } else {
        CHECK(ended.session == BackendSession::Ended);
        CHECK(ended.failure == BackendIo::PermissionDenied);
        CHECK(ended.failure_message == "test session permission revoked");
        CHECK(ended.connected_ms == 0U && ended.epoch_bytes == 0U);
        CHECK(ended.peer_fingerprint_sha256.empty());
        CHECK(messages.entries.size() == 1U);
        CHECK(messages.entries[0].text ==
              "session ended: test session permission revoked");
        run->session->stop(Status(StatusCode::Internal, "duplicate end"));
        run->context->poll();
        BackendStatus repeated;
        run->fill_status(repeated);
        CHECK(repeated.session == ended.session);
        CHECK(repeated.failure == ended.failure);
        CHECK(repeated.failure_message == ended.failure_message);
        CHECK(repeated.sessions == 1U && repeated.failed_attempts == 0U);
        CHECK(run->record->messages.after(last_seq).entries.size() == 1U);
    }
}

void test_session_count_retirement(const std::filesystem::path& kit) {
    const auto server_base = kit / "server";
    const auto client_base = kit / "client";
    NativeBackend server(read_kit_config(server_base / "yumed.json"),
                         server_base, {}, {}, {}, std::nullopt);
    NativeBackend client(read_kit_config(client_base / "yume.json"),
                         client_base,
                         std::filesystem::path(YUME_TEST_RESOLVER_PROGRAM), {},
                         {}, std::nullopt);
    std::string error;
    CHECK(client.status().sessions == 0U);
    CHECK(server.start(0U, nullptr, error) == BackendIo::Ok);
    CHECK(server.status().sessions == 0U);
    CHECK(client.start(10'000U, nullptr, error) == BackendIo::Ok);
    CHECK(client.status().sessions == 1U);
    CHECK(client.start(10'000U, nullptr, error) == BackendIo::AlreadyRunning);
    CHECK(client.status().sessions == 1U);
    client.stop();
    const auto stopped = client.status();
    CHECK(stopped.session == BackendSession::None);
    CHECK(stopped.sessions == 1U && stopped.failed_attempts == 0U);
    CHECK(stopped.connected_ms == 0U && stopped.epoch_bytes == 0U);
    CHECK(stopped.peer_fingerprint_sha256.empty());
    client.stop();
    CHECK(client.status().sessions == 1U);
    // This start is accepted by the backend but rejected before dialing.
    CHECK(client.start(300'001U, nullptr, error) == BackendIo::Invalid);
    CHECK(client.status().sessions == 0U);
    CHECK(client.start(10'000U, nullptr, error) == BackendIo::Ok);
    CHECK(client.status().sessions == 1U);
    client.stop();
    CHECK(client.status().sessions == 1U);
    // docs/ABI.md states what a client start reports when nothing listens.
    server.stop();
    CHECK(client.start(10'000U, nullptr, error) == BackendIo::NotFound);
    client.stop();
}

void test_open_deadline_admission(const std::filesystem::path& kit,
                                  engine::ServiceKind kind) {
    const bool packet = kind == engine::ServiceKind::PacketChannel;
    const auto server_base = kit / "server";
    const auto client_base = kit / "client";
    NativeBackend server(
        read_kit_config(server_base /
                        (packet ? "packet-services.json" : "yumed.json")),
        server_base, {},
        std::vector<BackendService>{
            {"echo", packet ? BackendServiceKind::Packet
                            : BackendServiceKind::ByteStream}},
        {}, std::nullopt);
    std::string error;
    CHECK(server.start(0U, nullptr, error) == BackendIo::Ok);
    PausedClient client(
        read_kit_config(client_base /
                        (packet ? "routes-udp.json" : "yume.json")),
        client_base);
    const auto& run = client.run;
    const auto queue_open = [&](Clock::time_point deadline,
                                std::string service = "echo") {
        auto operation = std::make_shared<OpenOperation>(
            run, std::move(service), std::nullopt, deadline, kind);
        CHECK(run->submit(operation->open_task, operation));
        return operation;
    };
    std::shared_ptr<NativeStream> opened;
    // This counter advances when a record enters the send queue, even if its
    // I/O completion has not run. An OPEN followed by an abort is not
    // invisible.
    const auto sent_before = run->session->traffic().record_bytes_sent;

    // The caller abandons an OPEN while its runner task is still queued.
    auto abandoned = queue_open(Clock::now() + std::chrono::milliseconds(1));
    CHECK(abandoned->wait(opened, error) == BackendIo::Timeout);
    CHECK(!opened);
    run->context->poll();
    CHECK(run->session->traffic().record_bytes_sent == sent_before);

    // The runner also enforces expiry when the caller has not started waiting.
    auto expired = queue_open(Clock::now() - std::chrono::milliseconds(1));
    run->context->poll();
    CHECK(expired->wait(opened, error) == BackendIo::Timeout);
    CHECK(!opened && run->session->traffic().record_bytes_sent == sent_before);

    // An unadvertised service completes inline inside async_open. Holding the
    // operation mutex across that call would deadlock this refusal.
    auto refused =
        queue_open(Clock::now() + std::chrono::seconds(1), "not-advertised");
    run->context->poll();
    CHECK(refused->wait(opened, error) == BackendIo::NotFound);
    CHECK(!opened && run->session->traffic().record_bytes_sent == sent_before);

    // Once admitted, timeout still queues an abort. The server deliberately
    // leaves this OPEN waiting for its application's accept call.
    auto admitted = queue_open(Clock::now() + std::chrono::seconds(1));
    run->context->poll();
    const auto sent_open = run->session->traffic().record_bytes_sent;
    CHECK(sent_open > sent_before);
    CHECK(admitted->wait(opened, error) == BackendIo::Timeout);
    CHECK(!opened);
    run->context->poll();
    CHECK(run->session->traffic().record_bytes_sent > sent_open);
    CHECK(run->running() &&
          run->session->state() == engine::SessionState::Active);
}

void test_open_uses_session_identity(const std::filesystem::path& kit,
                                     engine::ServiceKind kind) {
    const bool packet = kind == engine::ServiceKind::PacketChannel;
    const auto server_base = kit / "server";
    const auto client_base = kit / "client";
    NativeBackend server(
        read_kit_config(server_base /
                        (packet ? "packet-services.json" : "yumed.json")),
        server_base, {},
        std::vector<BackendService>{
            {"echo", packet ? BackendServiceKind::Packet
                            : BackendServiceKind::ByteStream}},
        {}, std::nullopt);
    std::string error;
    CHECK(server.start(0U, nullptr, error) == BackendIo::Ok);
    PausedClient client(
        read_kit_config(client_base /
                        (packet ? "routes-udp.json" : "yume.json")),
        client_base);
    const auto& run = client.run;
    const auto queue_open = [&](Clock::time_point deadline,
                                std::string service = "echo") {
        auto operation = std::make_shared<OpenOperation>(
            run, std::move(service), std::nullopt, deadline, kind);
        CHECK(run->submit(operation->open_task, operation));
        return operation;
    };
    std::shared_ptr<NativeStream> opened;
    // Connection metadata is not the authority for OPEN identity. Even
    // absent metadata must leave the channel tied to its actual session.
    run->server_peer = {};
    const auto sent_before = run->session->traffic().record_bytes_sent;
    auto exhausted = std::make_shared<OpenOperation>(
        run, "echo", std::nullopt, Clock::now() + std::chrono::seconds(3),
        kind);
    bool fired = false;
    boost::asio::post(run->context->executor(), [&] {
        providers::ControlTaskQueue mailbox;
        mailbox.push(exhausted->open_task, exhausted);
        yume::test::arm_allocation_failure(1U);
        CHECK(mailbox.run_one());
        fired = yume::test::disarm_allocation_failure();
    });
    run->context->poll();
    CHECK(fired &&
          exhausted->wait(opened, error) == BackendIo::ResourceExhausted);
    CHECK(!opened && run->session->traffic().record_bytes_sent == sent_before);
    std::unique_ptr<BackendStream> accepted_stream;
    std::unique_ptr<BackendPacket> accepted_packet;
    auto accepting = std::async(
        std::launch::async,
        [&server, packet, &accepted_stream, &accepted_packet] {
            std::string message;
            if (packet) {
                CHECK(server.accept_packet("echo", 3000U, accepted_packet,
                                           message) == BackendIo::Ok);
                return;
            }
            CHECK(server.accept_stream("echo", 3000U, accepted_stream,
                                       message) == BackendIo::Ok);
        });
    auto authenticated = queue_open(Clock::now() + std::chrono::seconds(3));
    std::jthread runner([run] { run->context->run(); });
    const auto outcome = authenticated->wait(opened, error);
    run->context->stop();
    runner.join();
    accepting.get();
    CHECK(outcome == BackendIo::Ok && opened);
    const auto peer = run->session->authenticated_peer();
    CHECK(peer.ok() && opened->identity().authenticated &&
          opened->identity().peer_is_server &&
          opened->identity().peer_label == peer.value().identity() &&
          opened->identity().service == "echo");
    opened->close();
}

}  // namespace
}  // namespace yume::embed

int main(int argc, char** argv) {
    if (argc != 2) return 2;
    if (std::filesystem::is_directory(argv[1])) {
        yume::embed::test_authenticated_runs_release_owners(argv[1]);
#if defined(YUME_HAS_DEVICE_BRIDGE)
        yume::embed::test_device_start_stop_settles(argv[1], true);
        yume::embed::test_device_start_stop_settles(argv[1], false);
        yume::embed::test_device_reads_after_authenticated_start(argv[1]);
        yume::embed::test_device_activation_failure_drains_authenticated_run(
            argv[1]);
#endif
        for (const auto kind : {yume::engine::ServiceKind::ByteStream,
                                yume::engine::ServiceKind::PacketChannel}) {
            yume::embed::test_session_end_status_publication(argv[1], kind,
                                                             false);
            yume::embed::test_session_end_status_publication(argv[1], kind,
                                                             true);
        }
        yume::embed::test_open_deadline_admission(
            argv[1], yume::engine::ServiceKind::ByteStream);
        yume::embed::test_open_deadline_admission(
            argv[1], yume::engine::ServiceKind::PacketChannel);
        yume::embed::test_open_uses_session_identity(
            argv[1], yume::engine::ServiceKind::ByteStream);
        yume::embed::test_open_uses_session_identity(
            argv[1], yume::engine::ServiceKind::PacketChannel);
        yume::embed::test_session_count_retirement(argv[1]);
        std::cout
            << "YTP embedding session status and OPEN deadline checks passed\n";
        return 0;
    }
    std::ifstream input(argv[1]);
    if (!input) return 2;
    const std::string text{std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()};
    const auto config = yume::config::v1::ParseJson(text);
    yume::embed::test_shutdown_deadlines(config);
    yume::embed::test_empty_writes_observe_terminal_state(config);
    yume::embed::test_write_admission_is_all_or_none(config);
    yume::embed::test_partial_read_credit_and_terminal_precedence(config);
    yume::embed::test_runner_failure_stops_and_drains(config);
    yume::embed::test_termination_discards_unread_suffix(config);
    yume::embed::test_accept_does_not_wait_for_runner(config);
    yume::embed::test_abandoned_opens_release_waiting_capacity(config);
    yume::embed::test_packet_boundaries_and_credit(config);
    yume::embed::test_packet_admission_and_copy(config);
    yume::embed::test_packet_close_and_stop_wake_waiters(config);
    yume::embed::test_packet_accept_kind_separation(config);
    yume::embed::test_packet_stopped_fixture_releases_ownership(config);
    yume::embed::test_packet_allocation_rollback(config);
    yume::embed::test_packet_close_discards_unread_on_runner(config);
    yume::embed::test_packet_configured_batch_bound(config);
    std::cout << "YTP embedding ownership and deadline checks passed\n";
}
