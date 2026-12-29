#include <array>
#include <atomic>
#include <bit>
#include <concepts>
#include <cstdint>
#include <fstream>
#include <iostream>
#include <span>
#include <type_traits>
#include <utility>

// C++20 Concept enforcing flash-safe, deterministic telemetry types
template <typename T>
concept FlashSerializable = std::is_trivially_copyable_v<T> && std::is_standard_layout_v<T>;

struct TelemetryFrame {
    uint64_t timestamp_us;
    uint32_t signal_id;
    float    value;
};

template <FlashSerializable T, std::size_t Capacity>
    requires (Capacity >= 2) && (std::has_single_bit(Capacity))
class ForensicRingBuffer {
public:
    ForensicRingBuffer() noexcept = default;

    // Non-copyable and non-movable because atomics and hardware DMA buffers stay pinned in memory
    ForensicRingBuffer(const ForensicRingBuffer&) = delete;
    ForensicRingBuffer& operator=(const ForensicRingBuffer&) = delete;

    // Called by high-frequency sensor/CAN producer
    bool push(const T& item) noexcept {
        if (frozen_.load(std::memory_order_acquire)) {
            return false;
        }

        const std::size_t current_head = head_.load(std::memory_order_relaxed);
        const std::size_t next_head = (current_head + 1U) & kMask;

        // If buffer is full, advance tail to overwrite the oldest sample
        if (next_head == tail_.load(std::memory_order_acquire)) {
            const std::size_t next_tail = (tail_.load(std::memory_order_relaxed) + 1U) & kMask;
            tail_.store(next_tail, std::memory_order_release);
        }

        buffer_[current_head] = item;
        head_.store(next_head, std::memory_order_release);
        return true;
    }

    // Triggered by a Diagnostic Trouble Code (DTC) or crash interrupt
    void freeze() noexcept {
        frozen_.store(true, std::memory_order_release);
    }

    // Reset after flash dump completes
    void unfreeze_and_clear() noexcept {
        tail_.store(0U, std::memory_order_relaxed);
        head_.store(0U, std::memory_order_relaxed);
        frozen_.store(false, std::memory_order_release);
    }

    // Returns up to two contiguous zero-copy std::span views (Oldest -> Newest)
    // Mirrors how a hardware DMA controller reads a wrapped ring buffer
    [[nodiscard]] std::pair<std::span<const T>, std::span<const T>> contiguous_spans() const noexcept {
        const std::size_t tail = tail_.load(std::memory_order_acquire);
        const std::size_t head = head_.load(std::memory_order_acquire);

        if (tail == head) {
            return {{}, {}}; // Empty
        }

        if (tail < head) {
            // Contiguous single slice: [tail, head)
            return {std::span<const T>{buffer_.data() + tail, head - tail}, {}};
        }

        // Wrapped around end of array: [tail, Capacity) followed by [0, head)
        return {
            std::span<const T>{buffer_.data() + tail, Capacity - tail},
            std::span<const T>{buffer_.data(), head}
        };
    }

    // Flushes the frozen buffer to flash using zero-copy byte spans
    bool dump_to_flash(const char* filepath) const {
        if (!frozen_.load(std::memory_order_acquire)) {
            return false;
        }

        std::ofstream flash_file(filepath, std::ios::binary | std::ios::trunc);
        if (!flash_file.is_open()) {
            return false;
        }

        const auto [first_chunk, second_chunk] = contiguous_spans();

        auto write_span = [&flash_file](std::span<const T> chunk) {
            if (!chunk.empty()) {
                const auto bytes = std::as_bytes(chunk);
                flash_file.write(reinterpret_cast<const char*>(bytes.data()),
                                 static_cast<std::streamsize>(bytes.size()));
            }
        };

        write_span(first_chunk);
        write_span(second_chunk);

        return flash_file.good();
    }

    // Inspects contents in chronological order using C++20 range-based for loops over spans
    void debug_print() const {
        const auto [first_chunk, second_chunk] = contiguous_spans();

        std::cout << "--- C++20 Ring Buffer Snapshot (Oldest -> Newest) ---\n";
        std::size_t sequence = 0;

        for (const auto& chunk : {first_chunk, second_chunk}) {
            for (const auto& frame : chunk) {
                std::cout << "Item [" << sequence++ << "] | Time: " << frame.timestamp_us
                          << " us | ID: 0x" << std::hex << frame.signal_id << std::dec
                          << " | Val: " << frame.value << "\n";
            }
        }
    }

private:
    static constexpr std::size_t kMask = Capacity - 1U;

    std::array<T, Capacity> buffer_{};
    std::atomic<std::size_t> head_{0U};
    std::atomic<std::size_t> tail_{0U};
    std::atomic<bool> frozen_{false};
};

int main() {
    ForensicRingBuffer<TelemetryFrame, 8> ecu_buffer;

    // 1. Stream 10 normal frames (frames 0, 1, 2 will be overwritten)
    for (uint64_t i = 0; i < 10; ++i) {
        ecu_buffer.push(TelemetryFrame{
            .timestamp_us = i * 1000ULL,
            .signal_id    = 0x101U,
            .value        = 380.0f + static_cast<float>(i)
        });
    }

    // 2. Simulate an over-voltage fault spike and trigger a forensic freeze
    ecu_buffer.push(TelemetryFrame{
        .timestamp_us = 10000ULL,
        .signal_id    = 0x101U,
        .value        = 455.2f
    });
    ecu_buffer.freeze();

    // 3. Subsequent frames are rejected while frozen
    const bool accepted = ecu_buffer.push(TelemetryFrame{
        .timestamp_us = 11000ULL,
        .signal_id    = 0x101U,
        .value        = 0.0f
    });
    std::cout << "Write accepted after freeze? " << (accepted ? "Yes" : "No") << "\n\n";

    // 4. Inspect and dump using zero-copy std::span slices
    ecu_buffer.debug_print();

    if (ecu_buffer.dump_to_flash("dtc_freeze_frame_cpp20.bin")) {
        std::cout << "\nSuccessfully dumped forensic snapshot to dtc_freeze_frame_cpp20.bin\n";
    }

    return 0;
}
