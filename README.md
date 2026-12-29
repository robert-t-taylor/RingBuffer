## Running Tests

This is a toy implementation of a Circular Ring Buffer that an autonomous vehicle might use to store: High-frequency CAN bus and Ethernet signals (battery voltage, motor RPM, wheel speed). These signals are written to fixed-size circular buffers in volatile memory. If a crash or fault occurs, the buffer freezes and dumps to flash storage; otherwise, old data is continuously overwritten without touching disk. Kind of like a "black box" used in aviation.

To run tests:

```bash
clang++ -std=c++20 -O1 -g -Wall -Wextra -Wpedantic \
  -fsanitize=address,undefined \
  -I(brew --prefix)/include -L(brew --prefix)/lib \
  -lgtest -lgtest_main -pthread \
  test_ring_buffer.cpp -o test_ring_buffer

./test_ring_buffer
