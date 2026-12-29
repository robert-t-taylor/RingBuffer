#pragma once

#include <array>
#include <atomic>
#include <bit>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <fstream>
#include <span>
#include <type_traits>
#include <utility>

template <typename T>
concept FlashSerializable = std::is_trivially_copyable_v<T> && std::is_standard_layout_v<T>;

struct TelemetryFrame {
    uint64_t timestamp_us;
    uint32_t signal_id;
    float    value;
};

// Fixed 16-byte forensic dump header (naturally aligned, zero padding)
struct DumpHeader {
    char     magic[4]{'D', 'T', 'C', 'F'};
    uint16_t schema_version{1U};
    uint16_t record_size{sizeof(TelemetryFrame)};
    uint32_t dtc_code{0U};
    uint32_t frame_count{0U};
};
static_assert(sizeof(DumpHeader) == 16U);

// Standard IEEE 802.3 CRC32 (matches Python's zlib.crc32)
class Crc32 {
public:
    void update(std::span<const std::byte> data) noexcept {
        for (const std::byte b : data) {
            crc_ ^= static_cast<uint32_t>(b);
            for (int i = 0; i < 8; ++i) {
                const uint32_t mask = -(crc_ & 1U);
                crc_ = (crc_ >> 1U) ^ (0xEDB88320U & mask);
            }
        }
    }

    [[nodiscard]] uint32_t finalize() const noexcept {
        return crc_ ^ 0xFFFFFFFFU;
    }

private:
    uint32_t crc_{0xFFFFFFFFU};
};

template <FlashSerializable T, std::size_t Capacity>
    requires (Capacity >= 2) && (std::has_single_bit(Capacity))
class ForensicRingBuffer {
public:
    ForensicRingBuffer() noexcept = default;
    ForensicRingBuffer(const ForensicRingBuffer&) = delete;
    ForensicRingBuffer& operator=(const ForensicRingBuffer&) = delete;

    bool push(const T& item) noexcept {
        if (frozen_.load(std::memory_order_acquire)) {
            return false;
        }

        const std::size_t current_head = head_.load(std::memory_order_relaxed);
        const std::size_t next_head = (current_head + 1U) & kMask;

        if (next_head == tail_.load(std::memory_order_acquire)) {
            const std::size_t next_tail = (tail_.load(std::memory_order_relaxed) + 1U) & kMask;
            tail_.store(next_tail, std::memory_order_release);
        }

        buffer_[current_head] = item;
        head_.store(next_head, std::memory_order_release);
        return true;
    }

    void freeze(uint32_t dtc_code) noexcept {
        active_dtc_.store(dtc_code, std::memory_order_relaxed);
        frozen_.store(true, std::memory_order_release);
    }

    void unfreeze_and_clear() noexcept {
        tail_.store(0U, std::memory_order_relaxed);
        head_.store(0U, std::memory_order_relaxed);
        active_dtc_.store(0U, std::memory_order_relaxed);
        frozen_.store(false, std::memory_order_release);
    }

    [[nodiscard]] std::pair<std::span<const T>, std::span<const T>> contiguous_spans() const noexcept {
        const std::size_t tail = tail_.load(std::memory_order_acquire);
        const std::size_t head = head_.load(std::memory_order_acquire);

        if (tail == head) {
            return {{}, {}};
        }
        if (tail < head) {
            return {std::span<const T>{buffer_.data() + tail, head - tail}, {}};
        }
        return {
            std::span<const T>{buffer_.data() + tail, Capacity - tail},
            std::span<const T>{buffer_.data(), head}
        };
    }

    // Writes [Header] + [Span 1] + [Span 2] + [CRC32]
    bool dump_to_flash(const char* filepath) const {
        if (!frozen_.load(std::memory_order_acquire)) {
            return false;
        }

        std::ofstream flash_file(filepath, std::ios::binary | std::ios::trunc);
        if (!flash_file.is_open()) {
            return false;
        }

        const auto [first_chunk, second_chunk] = contiguous_spans();
        const DumpHeader header{
            .dtc_code    = active_dtc_.load(std::memory_order_acquire),
            .frame_count = static_cast<uint32_t>(first_chunk.size() + second_chunk.size())
        };

        Crc32 hasher;

        auto write_and_hash = [&](std::span<const std::byte> bytes) {
            if (!bytes.empty()) {
                hasher.update(bytes);
                flash_file.write(reinterpret_cast<const char*>(bytes.data()),
                                 static_cast<std::streamsize>(bytes.size()));
            }
        };

        // 1. Write & hash header
        write_and_hash(std::as_bytes(std::span{&header, 1U}));

        // 2. Write & hash zero-copy payload spans
        write_and_hash(std::as_bytes(first_chunk));
        write_and_hash(std::as_bytes(second_chunk));

        // 3. Write trailing CRC32 checksum
        const uint32_t checksum = hasher.finalize();
        const auto crc_bytes = std::as_bytes(std::span{&checksum, 1U});
        flash_file.write(reinterpret_cast<const char*>(crc_bytes.data()),
                         static_cast<std::streamsize>(crc_bytes.size()));

        return flash_file.good();
    }

private:
    static constexpr std::size_t kMask = Capacity - 1U;

    std::array<T, Capacity> buffer_{};
    std::atomic<std::size_t> head_{0U};
    std::atomic<std::size_t> tail_{0U};
    std::atomic<uint32_t> active_dtc_{0U};
    std::atomic<bool> frozen_{false};
};
