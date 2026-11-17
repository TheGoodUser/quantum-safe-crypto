// Benchmark: ML-KEM-512 (Kyber-512, via liboqs) vs RSA-2048 (OAEP) vs X25519
// Output is machine-readable lines: T = timing, S = sizes, M = memory
#include <oqs/oqs.h>
#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>
#include <sys/resource.h>
#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <functional>
#include <numeric>
#include <string>
#include <vector>

using Clock = std::chrono::steady_clock;

static void die(const char* m) { fprintf(stderr, "FATAL: %s\n", m); exit(1); }

static void timeit(const std::string& alg, const std::string& op, int iters,
                   const std::function<void()>& f) {
    for (int i = 0; i < std::max(1, iters / 10); i++) f();  // warm-up
    std::vector<double> us(iters);
    for (int i = 0; i < iters; i++) {
        auto t0 = Clock::now();
        f();
        auto t1 = Clock::now();
        us[i] = std::chrono::duration<double, std::micro>(t1 - t0).count();
    }
    std::sort(us.begin(), us.end());
    double mean = std::accumulate(us.begin(), us.end(), 0.0) / iters;
    double var = 0;
    for (double x : us) var += (x - mean) * (x - mean);
    var /= iters;
    printf("T,%s,%s,%d,%.3f,%.3f,%.3f,%.3f\n", alg.c_str(), op.c_str(), iters,
           mean, us[iters / 2], us[(size_t)(iters * 0.95)], std::sqrt(var));
}

// ---------------- ML-KEM-512 (Kyber-512) ----------------
static void bench_kyber() {
    OQS_KEM* kem = OQS_KEM_new(OQS_KEM_alg_ml_kem_512);
    if (!kem) die("ML-KEM-512 not available in this liboqs build");
    std::vector<uint8_t> pk(kem->length_public_key), sk(kem->length_secret_key),
        ct(kem->length_ciphertext), ss1(kem->length_shared_secret),
        ss2(kem->length_shared_secret);

    // correctness check first
    if (OQS_KEM_keypair(kem, pk.data(), sk.data()) != OQS_SUCCESS) die("keypair");
    if (OQS_KEM_encaps(kem, ct.data(), ss1.data(), pk.data()) != OQS_SUCCESS) die("encaps");
    if (OQS_KEM_decaps(kem, ss2.data(), ct.data(), sk.data()) != OQS_SUCCESS) die("decaps");
    if (ss1 != ss2) die("ML-KEM shared secrets differ");

    printf("S,ML-KEM-512,%zu,%zu,%zu,%zu\n", kem->length_public_key,
           kem->length_secret_key, kem->length_ciphertext, kem->length_shared_secret);

    const int N = 20000;
    timeit("ML-KEM-512", "keygen", N, [&] { OQS_KEM_keypair(kem, pk.data(), sk.data()); });
    OQS_KEM_keypair(kem, pk.data(), sk.data());
    timeit("ML-KEM-512", "encaps", N, [&] { OQS_KEM_encaps(kem, ct.data(), ss1.data(), pk.data()); });
    OQS_KEM_encaps(kem, ct.data(), ss1.data(), pk.data());
    timeit("ML-KEM-512", "decaps", N, [&] { OQS_KEM_decaps(kem, ss2.data(), ct.data(), sk.data()); });
    OQS_KEM_free(kem);
}

// ---------------- RSA-2048 (OAEP, SHA-256) ----------------
static size_t rsa_op(EVP_PKEY* k, bool enc, const uint8_t* in, size_t inl,
                     uint8_t* out, size_t cap) {
    EVP_PKEY_CTX* c = EVP_PKEY_CTX_new(k, nullptr);
    if (!c) die("ctx");
    int ok = enc ? EVP_PKEY_encrypt_init(c) : EVP_PKEY_decrypt_init(c);
    if (ok <= 0) die("init");
    if (EVP_PKEY_CTX_set_rsa_padding(c, RSA_PKCS1_OAEP_PADDING) <= 0) die("padding");
    if (EVP_PKEY_CTX_set_rsa_oaep_md(c, EVP_sha256()) <= 0) die("oaep md");
    size_t outl = cap;
    ok = enc ? EVP_PKEY_encrypt(c, out, &outl, in, inl)
             : EVP_PKEY_decrypt(c, out, &outl, in, inl);
    if (ok <= 0) die("rsa op failed");
    EVP_PKEY_CTX_free(c);
    return outl;
}

static void bench_rsa() {
    // RSA used like a KEM: encrypt a random 32-byte secret, decrypt it back
    uint8_t secret[32], ct[512], dec[512];
    for (int i = 0; i < 32; i++) secret[i] = (uint8_t)(i * 7 + 1);

    EVP_PKEY* k = EVP_PKEY_Q_keygen(nullptr, nullptr, "RSA", (size_t)2048);
    if (!k) die("rsa keygen");
    size_t ctl = rsa_op(k, true, secret, 32, ct, sizeof ct);
    size_t dl = rsa_op(k, false, ct, ctl, dec, sizeof dec);
    if (dl != 32 || std::equal(secret, secret + 32, dec) == false) die("RSA roundtrip failed");

    int pkl = i2d_PUBKEY(k, nullptr), skl = i2d_PrivateKey(k, nullptr);
    printf("S,RSA-2048,%d,%d,%zu,32\n", pkl, skl, ctl);

    timeit("RSA-2048", "keygen", 20, [&] {
        EVP_PKEY* t = EVP_PKEY_Q_keygen(nullptr, nullptr, "RSA", (size_t)2048);
        EVP_PKEY_free(t);
    });
    timeit("RSA-2048", "encaps", 5000, [&] { rsa_op(k, true, secret, 32, ct, sizeof ct); });
    ctl = rsa_op(k, true, secret, 32, ct, sizeof ct);
    timeit("RSA-2048", "decaps", 500, [&] { rsa_op(k, false, ct, ctl, dec, sizeof dec); });
    EVP_PKEY_free(k);
}

// ---------------- X25519 (ECDH used as an ECIES-style KEM) ----------------
static void x_derive(EVP_PKEY* priv, EVP_PKEY* peer, uint8_t* out) {
    EVP_PKEY_CTX* c = EVP_PKEY_CTX_new(priv, nullptr);
    size_t l = 32;
    if (!c || EVP_PKEY_derive_init(c) <= 0 || EVP_PKEY_derive_set_peer(c, peer) <= 0 ||
        EVP_PKEY_derive(c, out, &l) <= 0)
        die("x25519 derive");
    EVP_PKEY_CTX_free(c);
}

static void x_encaps(EVP_PKEY* srv_pub, uint8_t* ct, uint8_t* ss) {
    EVP_PKEY* eph = EVP_PKEY_Q_keygen(nullptr, nullptr, "X25519");
    if (!eph) die("x25519 keygen");
    size_t l = 32;
    EVP_PKEY_get_raw_public_key(eph, ct, &l);  // "ciphertext" = ephemeral public key
    x_derive(eph, srv_pub, ss);
    EVP_PKEY_free(eph);
}

static void x_decaps(EVP_PKEY* srv_priv, const uint8_t* ct, uint8_t* ss) {
    EVP_PKEY* peer = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, nullptr, ct, 32);
    if (!peer) die("x25519 peer");
    x_derive(srv_priv, peer, ss);
    EVP_PKEY_free(peer);
}

static void bench_x25519() {
    EVP_PKEY* k = EVP_PKEY_Q_keygen(nullptr, nullptr, "X25519");
    if (!k) die("x25519 keygen");
    uint8_t ct[32], ss1[32], ss2[32];
    x_encaps(k, ct, ss1);
    x_decaps(k, ct, ss2);
    if (!std::equal(ss1, ss1 + 32, ss2)) die("X25519 shared secrets differ");
    printf("S,X25519,32,32,32,32\n");

    const int N = 5000;
    timeit("X25519", "keygen", N, [&] {
        EVP_PKEY* t = EVP_PKEY_Q_keygen(nullptr, nullptr, "X25519");
        EVP_PKEY_free(t);
    });
    timeit("X25519", "encaps", N, [&] { x_encaps(k, ct, ss1); });
    x_encaps(k, ct, ss1);
    timeit("X25519", "decaps", N, [&] { x_decaps(k, ct, ss2); });
    EVP_PKEY_free(k);
}

int main(int argc, char** argv) {
    std::string a = argc > 1 ? argv[1] : "";
    if (a == "kyber") bench_kyber();
    else if (a == "rsa") bench_rsa();
    else if (a == "x25519") bench_x25519();
    else if (a != "baseline") { fprintf(stderr, "usage: bench kyber|rsa|x25519|baseline\n"); return 1; }
    struct rusage ru;
    getrusage(RUSAGE_SELF, &ru);
    printf("M,%s,%ld\n", a.c_str(), ru.ru_maxrss);  // peak resident memory, KB
    return 0;
}
