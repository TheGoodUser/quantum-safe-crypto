#include "common.hpp"

#include <openssl/rand.h>

#include <cstdio>
#include <cstdlib>

void fatal(const std::string& msg) {
    std::fprintf(stderr, "kembench: %s\n", msg.c_str());
    std::exit(1);
}

double micros_since(Clock::time_point start) {
    return std::chrono::duration<double, std::micro>(Clock::now() - start).count();
}

std::string to_hex(const uint8_t* data, size_t len, size_t max_bytes) {
    static const char digits[] = "0123456789abcdef";
    size_t shown = len < max_bytes ? len : max_bytes;
    std::string s;
    s.reserve(shown * 2 + 3);
    for (size_t i = 0; i < shown; i++) {
        s += digits[data[i] >> 4];
        s += digits[data[i] & 0x0f];
    }
    if (shown < len) s += "...";
    return s;
}

std::string to_hex(const Bytes& data, size_t max_bytes) {
    return to_hex(data.data(), data.size(), max_bytes);
}

static int hex_value(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

bool from_hex(const std::string& hex, Bytes& out) {
    if (hex.size() % 2 != 0) return false;
    out.resize(hex.size() / 2);
    for (size_t i = 0; i < out.size(); i++) {
        int hi = hex_value(hex[2 * i]), lo = hex_value(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) return false;
        out[i] = static_cast<uint8_t>(hi << 4 | lo);
    }
    return true;
}

Bytes random_bytes(size_t n) {
    Bytes b(n);
    if (RAND_bytes(b.data(), static_cast<int>(n)) != 1) fatal("RAND_bytes failed");
    return b;
}
