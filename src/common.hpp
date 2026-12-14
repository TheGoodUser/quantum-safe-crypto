// Small helpers shared by every part of kembench.
#pragma once

#include <chrono>
#include <cstdint>
#include <string>
#include <vector>

using Bytes = std::vector<uint8_t>;
using Clock = std::chrono::steady_clock;

// Print a message to stderr and exit with status 1. Used for errors that
// mean the library or the build is broken, not for bad user input.
[[noreturn]] void fatal(const std::string& msg);

double micros_since(Clock::time_point start);

// Lower-case hex. If max_bytes is smaller than the input, the output is cut
// and ends in "...", which is what the terminal demo wants.
std::string to_hex(const uint8_t* data, size_t len, size_t max_bytes = SIZE_MAX);
std::string to_hex(const Bytes& data, size_t max_bytes = SIZE_MAX);

// Returns false on odd length or a non-hex character.
bool from_hex(const std::string& hex, Bytes& out);

Bytes random_bytes(size_t n);
