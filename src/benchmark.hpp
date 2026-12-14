#pragma once

#include <string>

#include "kem.hpp"

struct BenchOptions {
    double scale = 1.0;        // multiplies the per-run iteration counts
    std::string samples_path;  // if set, every timed call is written here
};

// id is a scheme id (see kem.hpp) or "baseline". Returns the exit status.
int run_benchmark(const std::string& id, const BenchOptions& opt);
