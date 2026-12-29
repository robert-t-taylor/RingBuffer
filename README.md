## Running Tests

To run tests:

```bash
clang++ -std=c++20 -O1 -g -Wall -Wextra -Wpedantic \
  -fsanitize=address,undefined \
  -I(brew --prefix)/include -L(brew --prefix)/lib \
  -lgtest -lgtest_main -pthread \
  test_ring_buffer.cpp -o test_ring_buffer

./test_ring_buffer
