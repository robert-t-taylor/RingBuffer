#include <cstdint>
#include <iostream>

#include "forensic_ring_buffer.hpp"

int main() {
    ForensicRingBuffer<TelemetryFrame, 8> ecu_buffer;

    for (uint64_t i = 0; i < 10; ++i) {
        ecu_buffer.push(TelemetryFrame{
            .timestamp_us = i * 1000ULL,
            .signal_id    = 0x101U,
            .value        = 380.0f + static_cast<float>(i)
        });
    }

    // Trigger fault with OBD-II/UDS DTC 0x0562 (System Voltage Low/High)
    ecu_buffer.push(TelemetryFrame{
        .timestamp_us = 10000ULL,
        .signal_id    = 0x101U,
        .value        = 455.2f
    });
    ecu_buffer.freeze(0x00000562U);

    if (ecu_buffer.dump_to_flash("dtc_freeze_frame_v1.bin")) {
        std::cout << "Dumped verified forensic snapshot to dtc_freeze_frame_v1.bin\n";
    }

    return 0;
}
