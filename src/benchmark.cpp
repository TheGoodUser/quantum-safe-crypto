// Timing of key generation, encapsulation and decapsulation.
//
// Output is one comma-separated record per line, read by qsbench:
//   S,<scheme>,<pk bytes>,<sk bytes>,<ct bytes>,<ss bytes>
//   T,<scheme>,<op>,<n>,<mean>,<median>,<p95>,<stddev>,<min>,<max>   (microseconds)
//   M,<id>,<peak RSS in KB>
// One process measures one scheme. Run it several times (qsbench does this)
// to get between-run statistics.
#include "benchmark.hpp"

#include <sys/resource.h>

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <functional>
#include <numeric>

namespace {

struct Counts {
    int keygen, encaps, decaps;
};

// Per-run iteration counts. RSA key generation is about 10^4 times slower
// than anything else, so it gets far fewer calls per run; repeating the run
// is how we collect more RSA key-generation samples.
Counts default_counts(const std::string& scheme) {
    if (scheme == "ML-KEM-512") return {20000, 20000, 20000};
    if (scheme == "RSA-2048") return {20, 5000, 500};
    return {5000, 5000, 5000};  // X25519
}

int scaled(int n, double scale, int floor_value) {
    return std::max(floor_value, static_cast<int>(std::lround(n * scale)));
}

void report(const std::string& scheme, const std::string& op, std::vector<double>& us,
            FILE* samples) {
    const size_t n = us.size();
    if (samples) {
        for (size_t i = 0; i < n; i++)
            std::fprintf(samples, "%s,%s,%zu,%.4f\n", scheme.c_str(), op.c_str(), i, us[i]);
    }
    std::vector<double> sorted = us;
    std::sort(sorted.begin(), sorted.end());
    double mean = std::accumulate(sorted.begin(), sorted.end(), 0.0) / n;
    double median = n % 2 ? sorted[n / 2] : 0.5 * (sorted[n / 2 - 1] + sorted[n / 2]);
    // Nearest-rank percentile: smallest value with at least 95% of samples at or below it.
    size_t rank = static_cast<size_t>(std::ceil(0.95 * n));
    double p95 = sorted[rank > 0 ? rank - 1 : 0];
    double ss = 0;
    for (double x : sorted) ss += (x - mean) * (x - mean);
    double sd = n > 1 ? std::sqrt(ss / (n - 1)) : 0.0;
    std::printf("T,%s,%s,%zu,%.3f,%.3f,%.3f,%.3f,%.3f,%.3f\n", scheme.c_str(), op.c_str(), n, mean,
                median, p95, sd, sorted.front(), sorted.back());
}

// A tenth of the calls are made first and thrown away, so that caches, branch
// predictors and lazily initialised library state are warm. Then every call
// is timed on its own with a monotonic clock.
void measure(const std::string& scheme, const std::string& op, int n,
             const std::function<void()>& call, FILE* samples) {
    for (int i = 0; i < std::max(1, n / 10); i++) call();
    std::vector<double> us(static_cast<size_t>(n));
    for (int i = 0; i < n; i++) {
        auto t0 = Clock::now();
        call();
        us[static_cast<size_t>(i)] = micros_since(t0);
    }
    report(scheme, op, us, samples);
}

// Peak resident set size in KB. VmHWM is used rather than getrusage(), because
// on Linux ru_maxrss survives execve(): a process started from a large parent
// (such as the Python driver) would report the parent's peak instead of its own.
long peak_rss_kb() {
    std::ifstream status("/proc/self/status");
    std::string line;
    while (std::getline(status, line)) {
        if (line.rfind("VmHWM:", 0) == 0) return std::atol(line.c_str() + 6);
    }
    struct rusage ru {};
    getrusage(RUSAGE_SELF, &ru);
    return ru.ru_maxrss;
}

void print_peak_rss(const std::string& id) {
    std::printf("M,%s,%ld\n", id.c_str(), peak_rss_kb());
}

}  // namespace

int run_benchmark(const std::string& id, const BenchOptions& opt) {
    if (id == "baseline") {
        // Nothing but the process itself and the linked libraries.
        print_peak_rss("baseline");
        return 0;
    }
    auto kem = make_kem(id);
    if (!kem) {
        std::fprintf(stderr, "unknown scheme '%s'\n", id.c_str());
        return 2;
    }

    FILE* samples = nullptr;
    if (!opt.samples_path.empty()) {
        samples = std::fopen(opt.samples_path.c_str(), "w");
        if (!samples) fatal("cannot write " + opt.samples_path);
    }

    // A full round trip must work before anything is timed.
    Bytes ct, ss_sender, ss_receiver;
    kem->encaps(ct, ss_sender);
    if (!kem->decaps(ct, ss_receiver) || ss_sender != ss_receiver)
        fatal(kem->name() + ": shared secrets differ, refusing to benchmark");

    const std::string name = kem->name();
    KemSizes sz = kem->sizes();
    std::printf("S,%s,%zu,%zu,%zu,%zu\n", name.c_str(), sz.public_key, sz.secret_key,
                sz.ciphertext, sz.shared_secret);

    Counts c = default_counts(name);
    measure(name, "keygen", scaled(c.keygen, opt.scale, 5), [&] { kem->keygen(); }, samples);

    kem->keygen();
    measure(name, "encaps", scaled(c.encaps, opt.scale, 10), [&] { kem->encaps(ct, ss_sender); },
            samples);

    kem->encaps(ct, ss_sender);
    measure(name, "decaps", scaled(c.decaps, opt.scale, 10),
            [&] { kem->decaps(ct, ss_receiver); }, samples);

    if (ss_sender != ss_receiver) fatal(name + ": decapsulation gave a different secret");
    if (samples) std::fclose(samples);
    std::fflush(stdout);
    print_peak_rss(kem->id());
    return 0;
}
