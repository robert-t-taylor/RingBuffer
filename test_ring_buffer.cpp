#include <gtest/gtest.h>

#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <span>
#include <string_view>
#include <thread>
#include <vector>

#include "forensic_ring_buffer.hpp"

namespace {

uint32_t compute_crc(std::span<const std::byte> data) {
    Crc32 hasher;
    hasher.update(data);
    return hasher.finalize();
}

}  // namespace

// 1. Standard IEEE 802.3 Test Vector Verification
TEST(Crc32Test, MatchesStandardTestVector) {
    constexpr std::string_view input = "123456789";
    const auto bytes = std::as_bytes(std::span{input.data(), input.size()});
    EXPECT_EQ(compute_crc(bytes), 0xCBF43926U);
}

// 2. Empty and Non-Wrapped Contiguous Span Behavior
TEST(ForensicRingBufferTest, EmptyAndPartialFill) {
    ForensicRingBuffer<TelemetryFrame, 8> buf;

    const auto [s1_empty, s2_empty] = buf.contiguous_spans();
    EXPECT_TRUE(s1_empty.empty());
    EXPECT_TRUE(s2_empty.empty());

    buf.push(TelemetryFrame{.timestamp_us = 100, .signal_id = 0x10, .value = 1.5f});
    buf.push(TelemetryFrame{.timestamp_us = 200, .signal_id = 0x10, .value = 2.5f});

    const auto [s1, s2] = buf.contiguous_spans();
    ASSERT_EQ(s1.size(), 2U);
    EXPECT_TRUE(s2.empty());
    EXPECT_EQ(s1[0].timestamp_us, 100U);
    EXPECT_EQ(s1[1].timestamp_us, 200U);
}

// 3. Wrap-Around Overwriting (Capacity - 1 active items)
TEST(ForensicRingBufferTest, OverwritesOldestOnWrapAround) {
    ForensicRingBuffer<TelemetryFrame, 4> buf;  // Holds max 3 active items

    for (uint64_t i = 1; i <= 5; ++i) {
        EXPECT_TRUE(buf.push(TelemetryFrame{
            .timestamp_us = i * 10,
            .signal_id = 1,
            .value = static_cast<float>(i)
        }));
    }

    const auto [first, second] = buf.contiguous_spans();
    ASSERT_EQ(first.size() + second.size(), 3U);

    std::vector<uint64_t> timestamps;
    for (const auto& f : first) {
        timestamps.push_back(f.timestamp_us);
    }
    for (const auto& f : second) {
        timestamps.push_back(f.timestamp_us);
    }

    EXPECT_EQ(timestamps, (std::vector<uint64_t>{30, 40, 50}));
}

// 4. Forensic Freeze Gate & Reset Lifecycle
TEST(ForensicRingBufferTest, RejectsWritesWhenFrozenAndResetsCleanly) {
    ForensicRingBuffer<TelemetryFrame, 8> buf;
    const std::filesystem::path tmp_file = std::filesystem::temp_directory_path() / "test_unfrozen.bin";

    buf.push(TelemetryFrame{.timestamp_us = 10, .signal_id = 1, .value = 12.0f});

    // Must refuse to dump before freeze() is called
    EXPECT_FALSE(buf.dump_to_flash(tmp_file.c_str()));

    buf.freeze(0x00000562U);
    EXPECT_FALSE(buf.push(TelemetryFrame{.timestamp_us = 20, .signal_id = 1, .value = 99.0f}));

    buf.unfreeze_and_clear();
    EXPECT_TRUE(buf.push(TelemetryFrame{.timestamp_us = 30, .signal_id = 1, .value = 14.0f}));

    const auto [first, second] = buf.contiguous_spans();
    ASSERT_EQ(first.size() + second.size(), 1U);
    EXPECT_EQ(first[0].timestamp_us, 30U);
}

// 5. Binary Header, Payload, and Trailing CRC32 Verification
TEST(ForensicRingBufferTest, DumpToFlashWritesValidHeaderAndCrc) {
    ForensicRingBuffer<TelemetryFrame, 8> buf;
    const std::filesystem::path dump_path = std::filesystem::temp_directory_path() / "test_dtc_dump.bin";
    std::filesystem::remove(dump_path);

    // Push 10 items into 8-slot buffer -> 7 items survive (timestamps 3000..9000)
    for (uint64_t i = 0; i < 10; ++i) {
        buf.push(TelemetryFrame{
            .timestamp_us = i * 1000,
            .signal_id = 0x101,
            .value = 380.0f + static_cast<float>(i)
        });
    }
    buf.freeze(0x00000562U);
    ASSERT_TRUE(buf.dump_to_flash(dump_path.c_str()));

    // Read raw file back into std::vector<std::byte>
    const auto file_size = std::filesystem::file_size(dump_path);
    std::vector<std::byte> raw(file_size);

    std::ifstream in(dump_path, std::ios::binary);
    ASSERT_TRUE(in.is_open());
    in.read(reinterpret_cast<char*>(raw.data()), static_cast<std::streamsize>(raw.size()));
    ASSERT_EQ(in.gcount(), static_cast<std::streamsize>(raw.size()));

    // Expected size: 16B header + (7 * 16B frames) + 4B CRC = 132 bytes
    ASSERT_EQ(raw.size(), sizeof(DumpHeader) + 7 * sizeof(TelemetryFrame) + sizeof(uint32_t));

    // Verify trailing CRC32 matches header + payload
    const auto body = std::span{raw}.first(raw.size() - sizeof(uint32_t));
    uint32_t stored_crc = 0;
    std::memcpy(&stored_crc, raw.data() + body.size(), sizeof(uint32_t));
    EXPECT_EQ(stored_crc, compute_crc(body));

    // Verify header fields
    DumpHeader header{};
    std::memcpy(&header, raw.data(), sizeof(DumpHeader));
    EXPECT_EQ(std::string_view(header.magic, 4), "DTCF");
    EXPECT_EQ(header.schema_version, 1U);
    EXPECT_EQ(header.record_size, sizeof(TelemetryFrame));
    EXPECT_EQ(header.dtc_code, 0x00000562U);
    EXPECT_EQ(header.frame_count, 7U);

    std::filesystem::remove(dump_path);
}

// 6. SPSC Concurrency Test (Run with -fsanitize=thread)
TEST(ForensicRingBufferTest, SingleProducerSingleConsumerThreadSafety) {
    ForensicRingBuffer<TelemetryFrame, 64> buf;
    std::atomic<bool> stop_producer{false};

    std::thread producer([&]() {
        uint64_t ts = 0;
        while (!stop_producer.load(std::memory_order_relaxed)) {
            buf.push(TelemetryFrame{.timestamp_us = ts++, .signal_id = 0x200, .value = 1.0f});
        }
    });

    // Let producer wrap around many times, then trigger forensic freeze
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
    buf.freeze(0xDEADU);
    stop_producer.store(true, std::memory_order_relaxed);
    producer.join();

    const auto [first, second] = buf.contiguous_spans();
    EXPECT_EQ(first.size() + second.size(), 63U);
}
