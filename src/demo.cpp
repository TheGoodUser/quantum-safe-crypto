// Terminal walkthrough: encrypt and decrypt one text message with each
// scheme, printing every intermediate value except the secret keys.
// Timings here are single cold calls and are only for illustration.
#include "demo.hpp"

#include <cstdio>
#include <cstdlib>
#include <iostream>

#include "aead.hpp"
#include "kem.hpp"

namespace {

bool g_color = false;

const char* paint(const char* code) { return g_color ? code : ""; }
const char* RESET() { return paint("\033[0m"); }
const char* BOLD() { return paint("\033[1m"); }
const char* DIM() { return paint("\033[2m"); }
const char* RED() { return paint("\033[31m"); }
const char* GREEN() { return paint("\033[32m"); }
const char* YELLOW() { return paint("\033[33m"); }
const char* MAGENTA() { return paint("\033[35m"); }
const char* CYAN() { return paint("\033[36m"); }

constexpr size_t kPreview = 20;  // bytes of each value shown on screen

std::string shorten(const std::string& s) { return s.size() > 60 ? s.substr(0, 57) + "..." : s; }

struct Outcome {
    std::string name;
    size_t kem_ct = 0, wire = 0;
    double keygen_us = 0, enc_us = 0, dec_us = 0;
    bool ok = false;
};

void rule() {
    std::printf("%s%s==============================================================%s\n", BOLD(),
                CYAN(), RESET());
}

Outcome walk_through(const std::string& id, int index, int total, const std::string& text) {
    Outcome r;
    auto t0 = Clock::now();
    auto kem = make_kem(id);
    r.keygen_us = micros_since(t0);
    r.name = kem->long_name();
    Bytes plaintext(text.begin(), text.end());
    Bytes pk = kem->public_key();

    std::printf("\n");
    rule();
    std::printf("%s%s [%d/%d] %s%s  %s(%s)%s\n", BOLD(), CYAN(), index, total, r.name.c_str(),
                RESET(), DIM(), kem->family().c_str(), RESET());
    rule();

    std::printf("\n%s(1) KEY GENERATION%s  %s[receiver]%s\n", BOLD(), RESET(), DIM(), RESET());
    std::printf("    public key : %s%s%s  (%zu bytes) -> sent to the sender\n", YELLOW(),
                to_hex(pk, kPreview).c_str(), RESET(), pk.size());
    std::printf("    secret key : %zu bytes, kept by the receiver (not shown)\n",
                kem->sizes().secret_key);
    std::printf("    time       : %.1f us\n", r.keygen_us);

    std::printf("\n%s(2) ENCRYPTION%s  %s[sender]%s\n", BOLD(), RESET(), DIM(), RESET());
    std::printf("    plaintext  : %s\"%s\"%s  (%zu bytes)\n", GREEN(), shorten(text).c_str(), RESET(),
                plaintext.size());
    Bytes kem_ct, secret;
    t0 = Clock::now();
    kem->encaps(kem_ct, secret);
    double kem_enc = micros_since(t0);
    std::printf("    KEM step   : %s\n", kem->encaps_label().c_str());
    std::printf("      shared secret  : %s%s%s  (%zu bytes, never sent)\n", MAGENTA(),
                to_hex(secret, kPreview).c_str(), RESET(), secret.size());
    std::printf("      KEM ciphertext : %s%s%s  (%zu bytes)\n", RED(), to_hex(kem_ct, kPreview).c_str(),
                RESET(), kem_ct.size());
    t0 = Clock::now();
    Bytes key = derive_aes_key(secret);
    Sealed sealed = aes_gcm_seal(key, plaintext);
    double aes_enc = micros_since(t0);
    std::printf("    key derive : AES-256 key = SHA-256(label || secret) = %s%s%s\n", MAGENTA(),
                to_hex(key, kPreview).c_str(), RESET());
    std::printf("    AES-256-GCM:\n");
    std::printf("      nonce      : %s  (12 bytes)\n", to_hex(sealed.nonce).c_str());
    std::printf("      ciphertext : %s%s%s  (%zu bytes)\n", RED(),
                to_hex(sealed.ciphertext, kPreview).c_str(), RESET(), sealed.ciphertext.size());
    std::printf("      auth tag   : %s  (16 bytes)\n", to_hex(sealed.tag).c_str());
    r.enc_us = kem_enc + aes_enc;
    std::printf("    time       : %.1f us  (KEM %.1f + AES/KDF %.1f)\n", r.enc_us, kem_enc, aes_enc);

    r.kem_ct = kem_ct.size();
    r.wire = kem_ct.size() + sealed.nonce.size() + sealed.ciphertext.size() + sealed.tag.size();
    std::printf("\n%s(3) TRANSMISSION%s\n", BOLD(), RESET());
    std::printf("    Sender %s--[ KEM ct %zu B | nonce 12 B | data %zu B | tag 16 B ]-->%s Receiver\n",
                YELLOW(), kem_ct.size(), sealed.ciphertext.size(), RESET());
    std::printf("    bytes on the wire (public key not counted): %zu\n", r.wire);

    std::printf("\n%s(4) DECRYPTION%s  %s[receiver]%s\n", BOLD(), RESET(), DIM(), RESET());
    Bytes recovered_secret;
    t0 = Clock::now();
    bool kem_ok = kem->decaps(kem_ct, recovered_secret);
    double kem_dec = micros_since(t0);
    bool secret_ok = kem_ok && recovered_secret == secret;
    std::printf("    KEM step   : %s\n", kem->decaps_label().c_str());
    std::printf("      recovered secret : %s%s%s  %s%s%s\n", MAGENTA(),
                to_hex(recovered_secret, kPreview).c_str(), RESET(), secret_ok ? GREEN() : RED(),
                secret_ok ? "[matches the sender's secret]" : "[MISMATCH]", RESET());

    t0 = Clock::now();
    Bytes out;
    bool tag_ok = aes_gcm_open(derive_aes_key(recovered_secret), sealed, out);
    double aes_dec = micros_since(t0);
    std::string recovered(out.begin(), out.end());
    std::printf("    AES-256-GCM: tag check %s%s%s\n", tag_ok ? GREEN() : RED(),
                tag_ok ? "OK" : "FAILED", RESET());
    std::printf("    plaintext  : %s\"%s\"%s\n", GREEN(), shorten(recovered).c_str(), RESET());
    r.dec_us = kem_dec + aes_dec;
    std::printf("    time       : %.1f us  (KEM %.1f + AES/KDF %.1f)\n", r.dec_us, kem_dec, aes_dec);

    r.ok = secret_ok && tag_ok && recovered == text;
    std::printf("\n    RESULT     : %s%s%s\n", r.ok ? GREEN() : RED(),
                r.ok ? "SUCCESS - the decrypted text is identical to the original" : "FAILURE",
                RESET());
    return r;
}

void wait_for_enter() {
    std::printf("\n%s  [press Enter to continue]%s", DIM(), RESET());
    std::fflush(stdout);
    std::string ignored;
    std::getline(std::cin, ignored);
}

}  // namespace

int run_demo(const std::string& text, bool pause, bool color) {
    g_color = color;
    std::printf("\n%s%s  Quantum-safe key establishment: encrypt / decrypt walkthrough%s\n", BOLD(),
                CYAN(), RESET());
    std::printf("  Message: %s\"%s\"%s\n", GREEN(), text.c_str(), RESET());
    std::printf("  For each scheme: key pair -> KEM -> AES-256-GCM -> send -> KEM -> decrypt\n");

    std::vector<Outcome> results;
    for (int i = 0; i < 3; i++) {
        if (i > 0 && pause) wait_for_enter();
        results.push_back(walk_through(kAllKemIds[i], i + 1, 3, text));
    }

    std::printf("\n%s%s==================== SUMMARY (single run) ====================%s\n", BOLD(),
                CYAN(), RESET());
    std::printf("%-26s %9s %10s %10s %10s  %s\n", "Scheme", "KEM ct(B)", "keygen us", "encrypt us",
                "decrypt us", "ok");
    bool all_ok = true;
    for (const auto& r : results) {
        std::printf("%-26s %9zu %10.1f %10.1f %10.1f  %s%s%s\n", r.name.c_str(), r.kem_ct,
                    r.keygen_us, r.enc_us, r.dec_us, r.ok ? GREEN() : RED(), r.ok ? "yes" : "NO",
                    RESET());
        all_ok = all_ok && r.ok;
    }
    std::printf("\nThese are single cold calls (RSA key generation in particular varies a lot).\n"
                "Use './qsbench run' for the repeated, averaged benchmark.\n");
    std::printf("%s\n", all_ok ? "All three round trips succeeded." : "At least one round trip FAILED.");
    return all_ok ? 0 : 2;
}
