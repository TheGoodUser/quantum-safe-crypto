// Benchmark: ML-KEM-512 (Kyber-512, via liboqs) vs RSA-2048 (OAEP) vs X25519
// Output is machine-readable lines: T = timing, S = sizes, M = memory
//
// Modes:
//   ./bench kyber|rsa|x25519|baseline   -> benchmark output (used by run.sh)
//   ./bench demo [--pause] [--no-color] [text...]
//                                        -> visual encrypt/decrypt walkthrough
//   ./bench encrypt-json   (text on stdin) -> JSON, used by the web UI (app.py)
//   ./bench decrypt-json   (lines on stdin) -> JSON, used by the web UI (app.py)
#include <oqs/oqs.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>
#include <sys/resource.h>
#include <unistd.h>
#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <iostream>
#include <iterator>
#include <memory>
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

// =====================================================================
//  DEMO MODE: end-to-end encryption / decryption of a text message
//
//  A KEM only agrees on a 32-byte shared secret, it does not encrypt
//  arbitrary text. So, exactly like real protocols, the demo uses a
//  hybrid ("KEM + DEM") design for all three algorithms:
//     1. receiver generates a key pair
//     2. sender runs the KEM  -> (KEM ciphertext, 32-byte shared secret)
//     3. both sides derive an AES-256 key: SHA-256(label || secret)
//     4. sender encrypts the text with AES-256-GCM (random 12-byte nonce)
//     5. receiver runs the KEM decapsulation, re-derives the key,
//        verifies the GCM tag and decrypts.
//  The times printed here are single runs (for illustration only);
//  use ./run.sh for the real benchmark statistics.
// =====================================================================
static const char* DEFAULT_TEXT = "I AM PLAIN TEXT";
static bool g_color = false;

#define C_RST (g_color ? "\033[0m" : "")
#define C_BOLD (g_color ? "\033[1m" : "")
#define C_DIM (g_color ? "\033[2m" : "")
#define C_RED (g_color ? "\033[31m" : "")
#define C_GRN (g_color ? "\033[32m" : "")
#define C_YEL (g_color ? "\033[33m" : "")
#define C_BLU (g_color ? "\033[34m" : "")
#define C_MAG (g_color ? "\033[35m" : "")
#define C_CYN (g_color ? "\033[36m" : "")

static std::string hex(const uint8_t* d, size_t n, size_t maxb = 20) {
    static const char* H = "0123456789abcdef";
    std::string s;
    size_t m = std::min(n, maxb);
    for (size_t i = 0; i < m; i++) {
        s += H[d[i] >> 4];
        s += H[d[i] & 15];
    }
    if (n > m) s += "...";
    return s;
}
static std::string hex(const std::vector<uint8_t>& v, size_t maxb = 20) {
    return hex(v.data(), v.size(), maxb);
}

static std::vector<uint8_t> derive_key(const std::vector<uint8_t>& secret) {
    static const char label[] = "PQC-DEMO-AES256-KEY";
    std::vector<uint8_t> in(label, label + sizeof(label) - 1);
    in.insert(in.end(), secret.begin(), secret.end());
    std::vector<uint8_t> key(32);
    unsigned int l = 0;
    if (EVP_Digest(in.data(), in.size(), key.data(), &l, EVP_sha256(), nullptr) != 1)
        die("sha256");
    return key;
}

struct Sealed {
    std::vector<uint8_t> nonce, ct, tag;
};

static Sealed aes_seal(const std::vector<uint8_t>& key, const std::vector<uint8_t>& pt) {
    Sealed s;
    s.nonce.resize(12);
    s.tag.resize(16);
    s.ct.resize(pt.size());
    if (RAND_bytes(s.nonce.data(), 12) != 1) die("rand");
    EVP_CIPHER_CTX* c = EVP_CIPHER_CTX_new();
    if (!c || EVP_EncryptInit_ex(c, EVP_aes_256_gcm(), nullptr, key.data(), s.nonce.data()) != 1)
        die("aes init");
    int l = 0, l2 = 0;
    if (EVP_EncryptUpdate(c, s.ct.data(), &l, pt.data(), (int)pt.size()) != 1) die("aes update");
    if (EVP_EncryptFinal_ex(c, s.ct.data() + l, &l2) != 1) die("aes final");
    if (EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_GET_TAG, 16, s.tag.data()) != 1) die("aes tag");
    EVP_CIPHER_CTX_free(c);
    return s;
}

// returns false if the authentication tag does not verify
static bool aes_open(const std::vector<uint8_t>& key, const Sealed& s, std::vector<uint8_t>& pt) {
    pt.assign(s.ct.size(), 0);
    std::vector<uint8_t> tag = s.tag;
    EVP_CIPHER_CTX* c = EVP_CIPHER_CTX_new();
    if (!c || EVP_DecryptInit_ex(c, EVP_aes_256_gcm(), nullptr, key.data(), s.nonce.data()) != 1)
        die("aes init");
    int l = 0, l2 = 0;
    if (EVP_DecryptUpdate(c, pt.data(), &l, s.ct.data(), (int)s.ct.size()) != 1) die("aes update");
    if (EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_TAG, 16, tag.data()) != 1) die("aes set tag");
    bool ok = EVP_DecryptFinal_ex(c, pt.data() + l, &l2) > 0;
    EVP_CIPHER_CTX_free(c);
    return ok;
}

// One algorithm, seen through the KEM interface
struct Demo {
    std::string name, tag, enc_label, dec_label;
    std::vector<uint8_t> pk;  // public key bytes (for display)
    std::vector<uint8_t> sk;  // secret key bytes (only exported by encrypt-json)
    size_t sk_len = 0;
    double keygen_us = 0;
    std::function<void(std::vector<uint8_t>& ct, std::vector<uint8_t>& ss)> encaps;
    std::function<bool(const std::vector<uint8_t>& ct, std::vector<uint8_t>& ss)> decaps;
};

static double us_since(Clock::time_point t0) {
    return std::chrono::duration<double, std::micro>(Clock::now() - t0).count();
}

static Demo make_kyber() {
    OQS_KEM* raw = OQS_KEM_new(OQS_KEM_alg_ml_kem_512);
    if (!raw) die("ML-KEM-512 not available in this liboqs build");
    std::shared_ptr<OQS_KEM> kem(raw, OQS_KEM_free);
    std::vector<uint8_t> pk(kem->length_public_key), sk(kem->length_secret_key);

    Demo d;
    d.name = "ML-KEM-512 (Kyber-512)";
    d.tag = "post-quantum, lattice-based";
    d.enc_label = "Encapsulate(pk)";
    d.dec_label = "Decapsulate(sk, ct)";
    auto t0 = Clock::now();
    if (OQS_KEM_keypair(kem.get(), pk.data(), sk.data()) != OQS_SUCCESS) die("keypair");
    d.keygen_us = us_since(t0);
    d.pk = pk;
    d.sk = sk;
    d.sk_len = sk.size();
    d.encaps = [kem, pk](std::vector<uint8_t>& ct, std::vector<uint8_t>& ss) {
        ct.resize(kem->length_ciphertext);
        ss.resize(kem->length_shared_secret);
        if (OQS_KEM_encaps(kem.get(), ct.data(), ss.data(), pk.data()) != OQS_SUCCESS)
            die("encaps");
    };
    d.decaps = [kem, sk](const std::vector<uint8_t>& ct, std::vector<uint8_t>& ss) {
        ss.resize(kem->length_shared_secret);
        return OQS_KEM_decaps(kem.get(), ss.data(), ct.data(), sk.data()) == OQS_SUCCESS;
    };
    return d;
}

static Demo make_rsa() {
    auto t0 = Clock::now();
    EVP_PKEY* raw = EVP_PKEY_Q_keygen(nullptr, nullptr, "RSA", (size_t)2048);
    if (!raw) die("rsa keygen");
    Demo d;
    d.keygen_us = us_since(t0);
    std::shared_ptr<EVP_PKEY> k(raw, EVP_PKEY_free);

    int n = i2d_PUBKEY(k.get(), nullptr);
    d.pk.resize(n);
    uint8_t* p = d.pk.data();
    i2d_PUBKEY(k.get(), &p);
    int skn = i2d_PrivateKey(k.get(), nullptr);
    d.sk.resize(skn);
    uint8_t* q = d.sk.data();
    i2d_PrivateKey(k.get(), &q);
    d.sk_len = d.sk.size();

    d.name = "RSA-2048 (OAEP, SHA-256)";
    d.tag = "classical, factoring-based";
    d.enc_label = "RSA-OAEP-Encrypt(pk, random secret)";
    d.dec_label = "RSA-OAEP-Decrypt(sk, ct)";
    d.encaps = [k](std::vector<uint8_t>& ct, std::vector<uint8_t>& ss) {
        ss.resize(32);
        if (RAND_bytes(ss.data(), 32) != 1) die("rand");
        ct.resize(512);
        size_t l = rsa_op(k.get(), true, ss.data(), 32, ct.data(), ct.size());
        ct.resize(l);
    };
    d.decaps = [k](const std::vector<uint8_t>& ct, std::vector<uint8_t>& ss) {
        std::vector<uint8_t> out(512);
        size_t l = rsa_op(k.get(), false, ct.data(), ct.size(), out.data(), out.size());
        if (l != 32) return false;
        ss.assign(out.begin(), out.begin() + 32);
        return true;
    };
    return d;
}

static Demo make_x25519() {
    auto t0 = Clock::now();
    EVP_PKEY* raw = EVP_PKEY_Q_keygen(nullptr, nullptr, "X25519");
    if (!raw) die("x25519 keygen");
    Demo d;
    d.keygen_us = us_since(t0);
    std::shared_ptr<EVP_PKEY> k(raw, EVP_PKEY_free);

    d.pk.resize(32);
    size_t l = 32;
    EVP_PKEY_get_raw_public_key(k.get(), d.pk.data(), &l);
    d.sk.resize(32);
    size_t sl = 32;
    EVP_PKEY_get_raw_private_key(k.get(), d.sk.data(), &sl);
    d.sk_len = 32;

    d.name = "X25519 (ECC, Curve25519)";
    d.tag = "classical, elliptic-curve";
    d.enc_label = "ECDH(ephemeral key, pk)";
    d.dec_label = "ECDH(sk, ephemeral pk)";
    d.encaps = [k](std::vector<uint8_t>& ct, std::vector<uint8_t>& ss) {
        ct.resize(32);
        ss.resize(32);
        x_encaps(k.get(), ct.data(), ss.data());
    };
    d.decaps = [k](const std::vector<uint8_t>& ct, std::vector<uint8_t>& ss) {
        ss.resize(32);
        x_decaps(k.get(), ct.data(), ss.data());
        return true;
    };
    return d;
}

struct DemoSummary {
    std::string name;
    size_t kem_ct = 0, wire = 0;
    double keygen_us = 0, enc_us = 0, dec_us = 0;
    bool ok = false;
};

static void wait_enter() {
    printf("\n%s  [press Enter to continue]%s", C_DIM, C_RST);
    fflush(stdout);
    std::string tmp;
    std::getline(std::cin, tmp);
    printf("\n");
}

static DemoSummary run_one(Demo& d, int idx, int total, const std::string& text) {
    DemoSummary r;
    r.name = d.name;
    r.keygen_us = d.keygen_us;
    std::vector<uint8_t> pt(text.begin(), text.end());
    std::string shown = text.size() > 60 ? text.substr(0, 57) + "..." : text;

    printf("\n%s%s==============================================================%s\n", C_BOLD, C_CYN, C_RST);
    printf("%s%s [%d/%d] %s%s  %s(%s)%s\n", C_BOLD, C_CYN, idx, total, d.name.c_str(), C_RST, C_DIM,
           d.tag.c_str(), C_RST);
    printf("%s%s==============================================================%s\n", C_BOLD, C_CYN, C_RST);

    // 1. key generation (receiver)
    printf("\n%s(1) KEY GENERATION%s  %s[receiver]%s\n", C_BOLD, C_RST, C_DIM, C_RST);
    printf("    public key : %s%s%s  (%zu bytes) -> shared with the sender\n", C_YEL, hex(d.pk).c_str(), C_RST, d.pk.size());
    printf("    secret key : %zu bytes, stays with the receiver (not displayed)\n", d.sk_len);
    printf("    time       : %.1f us\n", d.keygen_us);

    // 2. encryption (sender)
    printf("\n%s(2) ENCRYPTION%s  %s[sender]%s\n", C_BOLD, C_RST, C_DIM, C_RST);
    printf("    plaintext  : %s\"%s\"%s  (%zu bytes)\n", C_GRN, shown.c_str(), C_RST, pt.size());
    std::vector<uint8_t> kct, ss_s;
    auto t0 = Clock::now();
    d.encaps(kct, ss_s);
    double t_kem_enc = us_since(t0);
    printf("    KEM step   : %s\n", d.enc_label.c_str());
    printf("      shared secret  : %s%s%s  (%zu bytes, never sent)\n", C_MAG, hex(ss_s).c_str(), C_RST, ss_s.size());
    printf("      KEM ciphertext : %s%s%s  (%zu bytes)\n", C_RED, hex(kct).c_str(), C_RST, kct.size());
    t0 = Clock::now();
    std::vector<uint8_t> key = derive_key(ss_s);
    Sealed sealed = aes_seal(key, pt);
    double t_aes_enc = us_since(t0);
    printf("    key derive : AES-256 key = SHA-256(label || secret) = %s%s%s\n", C_MAG, hex(key).c_str(), C_RST);
    printf("    AES-256-GCM:\n");
    printf("      nonce      : %s  (12 bytes)\n", hex(sealed.nonce).c_str());
    printf("      ciphertext : %s%s%s  (%zu bytes)\n", C_RED, hex(sealed.ct).c_str(), C_RST, sealed.ct.size());
    printf("      auth tag   : %s  (16 bytes)\n", hex(sealed.tag).c_str());
    r.enc_us = t_kem_enc + t_aes_enc;
    printf("    time       : %.1f us  (KEM %.1f + AES/KDF %.1f)\n", r.enc_us, t_kem_enc, t_aes_enc);

    // 3. transmission
    r.kem_ct = kct.size();
    r.wire = kct.size() + sealed.nonce.size() + sealed.ct.size() + sealed.tag.size();
    printf("\n%s(3) TRANSMISSION%s\n", C_BOLD, C_RST);
    printf("    Sender %s--[ KEM ct %zu B | nonce 12 B | data %zu B | tag 16 B ]-->%s Receiver\n", C_YEL, kct.size(),
           sealed.ct.size(), C_RST);
    printf("    total on the wire (excluding public key): %zu bytes\n", r.wire);

    // 4. decryption (receiver)
    printf("\n%s(4) DECRYPTION%s  %s[receiver]%s\n", C_BOLD, C_RST, C_DIM, C_RST);
    std::vector<uint8_t> ss_r;
    t0 = Clock::now();
    bool kem_ok = d.decaps(kct, ss_r);
    double t_kem_dec = us_since(t0);
    bool secret_match = kem_ok && ss_r == ss_s;
    printf("    KEM step   : %s\n", d.dec_label.c_str());
    printf("      recovered secret : %s%s%s  %s\n", C_MAG, hex(ss_r).c_str(), C_RST,
           secret_match ? (std::string(C_GRN) + "[matches sender's secret]" + C_RST).c_str()
                        : (std::string(C_RED) + "[MISMATCH]" + C_RST).c_str());
    t0 = Clock::now();
    std::vector<uint8_t> key2 = derive_key(ss_r), out;
    bool tag_ok = aes_open(key2, sealed, out);
    double t_aes_dec = us_since(t0);
    std::string rec(out.begin(), out.end());
    bool text_ok = tag_ok && rec == text;
    printf("    AES-256-GCM: tag verification %s\n",
           tag_ok ? (std::string(C_GRN) + "OK" + C_RST).c_str() : (std::string(C_RED) + "FAILED" + C_RST).c_str());
    std::string rshown = rec.size() > 60 ? rec.substr(0, 57) + "..." : rec;
    printf("    plaintext  : %s\"%s\"%s\n", C_GRN, rshown.c_str(), C_RST);
    r.dec_us = t_kem_dec + t_aes_dec;
    printf("    time       : %.1f us  (KEM %.1f + AES/KDF %.1f)\n", r.dec_us, t_kem_dec, t_aes_dec);

    r.ok = secret_match && text_ok;
    printf("\n    RESULT     : %s%s%s\n", r.ok ? C_GRN : C_RED,
           r.ok ? "SUCCESS - decrypted text is identical to the original" : "FAILURE", C_RST);
    return r;
}

static void run_demo(const std::string& text, bool pause) {
    printf("\n%s%s  Quantum-safe key establishment: full encrypt / decrypt demo%s\n", C_BOLD, C_CYN, C_RST);
    printf("  Message to protect: %s\"%s\"%s\n", C_GRN, text.c_str(), C_RST);
    printf("  Each algorithm: key pair -> KEM -> AES-256-GCM encrypt -> send -> KEM -> decrypt\n");

    std::vector<DemoSummary> res;
    {
        Demo d = make_kyber();
        res.push_back(run_one(d, 1, 3, text));
    }
    if (pause) wait_enter();
    {
        Demo d = make_rsa();
        res.push_back(run_one(d, 2, 3, text));
    }
    if (pause) wait_enter();
    {
        Demo d = make_x25519();
        res.push_back(run_one(d, 3, 3, text));
    }

    printf("\n%s%s==================== SUMMARY (single run) ====================%s\n", C_BOLD, C_CYN, C_RST);
    printf("%-26s %9s %10s %10s %10s  %s\n", "Algorithm", "KEM ct(B)", "keygen us", "encrypt us", "decrypt us", "ok");
    bool all = true;
    for (auto& r : res) {
        printf("%-26s %9zu %10.1f %10.1f %10.1f  %s%s%s\n", r.name.c_str(), r.kem_ct, r.keygen_us, r.enc_us,
               r.dec_us, r.ok ? C_GRN : C_RED, r.ok ? "yes" : "NO", C_RST);
        all = all && r.ok;
    }
    printf("\nNote: one-off timings include cold-start effects (e.g. RSA key generation is\n"
           "highly variable). Use ./run.sh for the averaged benchmark.\n");
    printf("%s\n", all ? "All three round trips succeeded." : "At least one round trip FAILED.");
    if (!all) exit(2);
}

// =====================================================================
//  WEB UI SUPPORT (used by app.py): machine-readable encrypt / decrypt
//  All binary values are written as hex strings inside one JSON line.
// =====================================================================
static std::string fullhex(const std::vector<uint8_t>& v) { return hex(v.data(), v.size(), v.size()); }

static std::vector<uint8_t> from_hex(const std::string& h) {
    if (h.size() % 2) die("odd-length hex");
    std::vector<uint8_t> out(h.size() / 2);
    for (size_t i = 0; i < out.size(); i++) {
        unsigned v = 0;
        if (sscanf(h.c_str() + 2 * i, "%2x", &v) != 1) die("bad hex");
        out[i] = (uint8_t)v;
    }
    return out;
}

// KEM decapsulation from a serialized secret key
static bool decaps_from_sk(const std::string& id, const std::vector<uint8_t>& sk,
                           const std::vector<uint8_t>& ct, std::vector<uint8_t>& ss) {
    if (id == "kyber") {
        OQS_KEM* kem = OQS_KEM_new(OQS_KEM_alg_ml_kem_512);
        if (!kem) die("ML-KEM-512 not available in this liboqs build");
        ss.resize(kem->length_shared_secret);
        bool ok = ct.size() == kem->length_ciphertext && sk.size() == kem->length_secret_key &&
                  OQS_KEM_decaps(kem, ss.data(), ct.data(), sk.data()) == OQS_SUCCESS;
        OQS_KEM_free(kem);
        return ok;
    }
    if (id == "rsa") {
        const uint8_t* p = sk.data();
        EVP_PKEY* k = d2i_PrivateKey(EVP_PKEY_RSA, nullptr, &p, (long)sk.size());
        if (!k) return false;
        std::vector<uint8_t> out(512);
        size_t l = rsa_op(k, false, ct.data(), ct.size(), out.data(), out.size());
        EVP_PKEY_free(k);
        if (l != 32) return false;
        ss.assign(out.begin(), out.begin() + 32);
        return true;
    }
    if (id == "x25519") {
        if (ct.size() != 32 || sk.size() != 32) return false;
        EVP_PKEY* k = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, nullptr, sk.data(), sk.size());
        if (!k) return false;
        ss.resize(32);
        x_decaps(k, ct.data(), ss.data());
        EVP_PKEY_free(k);
        return true;
    }
    return false;
}

// stdin: plaintext.  stdout: one JSON object.
static int cmd_encrypt_json() {
    std::string text((std::istreambuf_iterator<char>(std::cin)), std::istreambuf_iterator<char>());
    if (text.empty()) text = DEFAULT_TEXT;
    std::vector<uint8_t> pt(text.begin(), text.end());

    std::vector<std::pair<std::string, Demo>> items;
    items.emplace_back("kyber", make_kyber());
    items.emplace_back("rsa", make_rsa());
    items.emplace_back("x25519", make_x25519());

    printf("{\"plaintext_hex\":\"%s\",\"schemes\":[", fullhex(pt).c_str());
    bool first = true;
    for (auto& it : items) {
        Demo& d = it.second;
        std::vector<uint8_t> kct, ss;
        auto t0 = Clock::now();
        d.encaps(kct, ss);
        double kem_us = us_since(t0);
        t0 = Clock::now();
        std::vector<uint8_t> key = derive_key(ss);
        Sealed sealed = aes_seal(key, pt);
        double aes_us = us_since(t0);
        printf("%s{\"id\":\"%s\",\"name\":\"%s\",\"desc\":\"%s\",\"pk\":\"%s\",\"sk\":\"%s\",\"sk_len\":%zu,"
               "\"secret\":\"%s\",\"key\":\"%s\",\"kem_ct\":\"%s\",\"nonce\":\"%s\",\"ct\":\"%s\","
               "\"auth_tag\":\"%s\",\"keygen_us\":%.1f,\"kem_us\":%.1f,\"aes_us\":%.1f}",
               first ? "" : ",", it.first.c_str(), d.name.c_str(), d.tag.c_str(), fullhex(d.pk).c_str(),
               fullhex(d.sk).c_str(), d.sk_len, fullhex(ss).c_str(), fullhex(key).c_str(),
               fullhex(kct).c_str(), fullhex(sealed.nonce).c_str(), fullhex(sealed.ct).c_str(),
               fullhex(sealed.tag).c_str(), d.keygen_us, kem_us, aes_us);
        first = false;
    }
    printf("]}\n");
    return 0;
}

// stdin: one line per scheme:  id sk_hex kem_ct_hex nonce_hex ct_hex tag_hex
static int cmd_decrypt_json() {
    std::string id, skh, kch, nh, cth, th;
    printf("{\"results\":[");
    bool first = true;
    while (std::cin >> id >> skh >> kch >> nh >> cth >> th) {
        std::vector<uint8_t> sk = from_hex(skh), kct = from_hex(kch);
        Sealed s;
        s.nonce = from_hex(nh);
        s.ct = from_hex(cth);
        s.tag = from_hex(th);
        std::vector<uint8_t> ss, out;
        auto t0 = Clock::now();
        bool kem_ok = decaps_from_sk(id, sk, kct, ss);
        double kem_us = us_since(t0);
        t0 = Clock::now();
        bool tag_ok = false;
        if (kem_ok && s.nonce.size() == 12 && s.tag.size() == 16)
            tag_ok = aes_open(derive_key(ss), s, out);
        double aes_us = us_since(t0);
        printf("%s{\"id\":\"%s\",\"kem_ok\":%s,\"tag_ok\":%s,\"secret\":\"%s\",\"plaintext_hex\":\"%s\","
               "\"kem_us\":%.1f,\"aes_us\":%.1f}",
               first ? "" : ",", id.c_str(), kem_ok ? "true" : "false", tag_ok ? "true" : "false",
               fullhex(ss).c_str(), tag_ok ? fullhex(out).c_str() : "", kem_us, aes_us);
        first = false;
    }
    printf("]}\n");
    return 0;
}

int main(int argc, char** argv) {
    std::string a = argc > 1 ? argv[1] : "";
    if (a == "demo") {
        bool pause = false, nocolor = false;
        std::string text;
        for (int i = 2; i < argc; i++) {
            std::string s = argv[i];
            if (s == "--pause") pause = true;
            else if (s == "--no-color") nocolor = true;
            else text += (text.empty() ? "" : " ") + s;
        }
        g_color = !nocolor && isatty(fileno(stdout)) && !getenv("NO_COLOR");
        if (text.empty() && isatty(fileno(stdin))) {
            printf("Enter text to encrypt (press Enter for default \"%s\"): ", DEFAULT_TEXT);
            fflush(stdout);
            std::getline(std::cin, text);
        }
        if (text.empty()) text = DEFAULT_TEXT;
        run_demo(text, pause);
        return 0;
    }
    if (a == "encrypt-json") return cmd_encrypt_json();
    if (a == "decrypt-json") return cmd_decrypt_json();
    if (a == "kyber") bench_kyber();
    else if (a == "rsa") bench_rsa();
    else if (a == "x25519") bench_x25519();
    else if (a != "baseline") {
        fprintf(stderr, "usage: bench kyber|rsa|x25519|baseline\n"
                        "       bench demo [--pause] [--no-color] [text...]\n"
                        "       bench encrypt-json | decrypt-json   (used by the web UI)\n");
        return 1;
    }
    struct rusage ru;
    getrusage(RUSAGE_SELF, &ru);
    printf("M,%s,%ld\n", a.c_str(), ru.ru_maxrss);  // peak resident memory, KB
    return 0;
}
