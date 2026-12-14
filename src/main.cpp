// kembench: ML-KEM-512 vs RSA-2048 vs X25519.
//
// Usually started through ./qsbench, which repeats the benchmark, collects
// the results and draws the figures. The sub-commands are:
//
//   kembench bench <scheme|baseline> [--scale X] [--samples FILE]
//   kembench demo [--pause] [--no-color] [text...]
//   kembench selftest
//   kembench info
//   kembench encrypt-json | decrypt-json      (used by the web UI)
//
// Schemes: mlkem512, rsa2048, x25519 (the old names kyber and rsa also work).
#include <oqs/oqs.h>
#include <openssl/crypto.h>
#include <unistd.h>

#include <cstdio>
#include <cstdlib>
#include <iostream>
#include <string>

#include "benchmark.hpp"
#include "demo.hpp"
#include "selftest.hpp"
#include "webapi.hpp"

#ifndef KEMBENCH_CXXFLAGS
#define KEMBENCH_CXXFLAGS "unknown"
#endif

namespace {

const char* kUsage =
    "usage: kembench bench <mlkem512|rsa2048|x25519|baseline> [--scale X] [--samples FILE]\n"
    "       kembench demo [--pause] [--no-color] [text...]\n"
    "       kembench selftest\n"
    "       kembench info\n"
    "       kembench encrypt-json | decrypt-json\n";

int print_info() {
    std::printf("I,liboqs_version,%s\n", OQS_version());
    std::printf("I,openssl_version,%s\n", OpenSSL_version(OPENSSL_VERSION));
    std::printf("I,compiler,%s\n", __VERSION__);
    std::printf("I,cxxflags,%s\n", KEMBENCH_CXXFLAGS);
#if defined(OQS_DIST_BUILD)
    std::printf("I,liboqs_dist_build,yes\n");
#else
    std::printf("I,liboqs_dist_build,no\n");
#endif
#if defined(OQS_ENABLE_KEM_ml_kem_512_x86_64)
    std::printf("I,mlkem512_x86_64_backend,compiled\n");
#else
    std::printf("I,mlkem512_x86_64_backend,absent\n");
#endif
    std::printf("I,cpu_avx2,%s\n", OQS_CPU_has_extension(OQS_CPU_EXT_AVX2) ? "yes" : "no");
    std::printf("I,cpu_bmi2,%s\n", OQS_CPU_has_extension(OQS_CPU_EXT_BMI2) ? "yes" : "no");
    std::printf("I,cpu_aes,%s\n", OQS_CPU_has_extension(OQS_CPU_EXT_AES) ? "yes" : "no");
    return 0;
}

int bench_command(int argc, char** argv) {
    if (argc < 3) {
        std::fputs(kUsage, stderr);
        return 2;
    }
    BenchOptions opt;
    for (int i = 3; i < argc; i++) {
        std::string a = argv[i];
        if (a == "--scale" && i + 1 < argc) {
            opt.scale = std::atof(argv[++i]);
            if (opt.scale <= 0) {
                std::fputs("--scale must be positive\n", stderr);
                return 2;
            }
        } else if (a == "--samples" && i + 1 < argc) {
            opt.samples_path = argv[++i];
        } else {
            std::fprintf(stderr, "unknown option '%s'\n", a.c_str());
            return 2;
        }
    }
    return run_benchmark(argv[2], opt);
}

int demo_command(int argc, char** argv) {
    bool pause = false, no_color = false;
    std::string text;
    for (int i = 2; i < argc; i++) {
        std::string a = argv[i];
        if (a == "--pause")
            pause = true;
        else if (a == "--no-color")
            no_color = true;
        else
            text += (text.empty() ? "" : " ") + a;
    }
    bool color = !no_color && isatty(fileno(stdout)) && !std::getenv("NO_COLOR");
    if (text.empty() && isatty(fileno(stdin))) {
        std::printf("Text to encrypt (press Enter for \"I AM PLAIN TEXT\"): ");
        std::fflush(stdout);
        std::getline(std::cin, text);
    }
    if (text.empty()) text = "I AM PLAIN TEXT";
    return run_demo(text, pause, color);
}

}  // namespace

int main(int argc, char** argv) {
    OQS_init();
    std::string cmd = argc > 1 ? argv[1] : "";
    int rc;
    if (cmd == "bench")
        rc = bench_command(argc, argv);
    else if (cmd == "demo")
        rc = demo_command(argc, argv);
    else if (cmd == "selftest")
        rc = run_selftest();
    else if (cmd == "info")
        rc = print_info();
    else if (cmd == "encrypt-json")
        rc = web_encrypt();
    else if (cmd == "decrypt-json")
        rc = web_decrypt();
    else if (cmd == "kyber" || cmd == "rsa" || cmd == "x25519" || cmd == "baseline")
        rc = run_benchmark(cmd, BenchOptions{});  // the original interface: ./bench kyber
    else {
        std::fputs(kUsage, stderr);
        rc = cmd.empty() || cmd == "-h" || cmd == "--help" ? 0 : 2;
    }
    OQS_destroy();
    return rc;
}
