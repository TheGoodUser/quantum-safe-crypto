// Functional checks, run by `kembench selftest` and `make test`.
// They do not prove the implementations correct (liboqs and OpenSSL have
// their own test suites); they check that this program wires them up right.
#include "selftest.hpp"

#include <cstdio>

#include "aead.hpp"
#include "kem.hpp"

namespace {

int g_failures = 0;

void check(bool condition, const std::string& what) {
    std::printf("  [%s] %s\n", condition ? " ok " : "FAIL", what.c_str());
    if (!condition) g_failures++;
}

void test_hex() {
    std::printf("hex encoding\n");
    Bytes in = {0x00, 0x7f, 0x80, 0xff}, out;
    check(to_hex(in) == "007f80ff", "to_hex");
    check(from_hex("007F80ff", out) && out == in, "from_hex accepts both cases");
    check(!from_hex("abc", out) && !from_hex("zz", out), "from_hex rejects bad input");
}

void test_kem(const std::string& id, const KemSizes& expected) {
    auto kem = make_kem(id);
    std::printf("%s\n", kem->name().c_str());

    KemSizes s = kem->sizes();
    // A DER-encoded RSA private key is a few bytes shorter when one of its
    // integers happens to have a leading zero, so allow a small range there.
    bool sk_ok = id == "rsa2048" ? s.secret_key >= 1184 && s.secret_key <= 1194
                                 : s.secret_key == expected.secret_key;
    check(s.public_key == expected.public_key && sk_ok && s.ciphertext == expected.ciphertext &&
              s.shared_secret == expected.shared_secret,
          "object sizes are as expected (" + std::to_string(s.public_key) + "/" +
              std::to_string(s.secret_key) + "/" + std::to_string(s.ciphertext) + "/" +
              std::to_string(s.shared_secret) + " bytes)");

    const int rounds = id == "rsa2048" ? 10 : 200;
    int good = 0;
    for (int i = 0; i < rounds; i++) {
        if (i % 50 == 0) kem->keygen();
        Bytes ct, a, b;
        kem->encaps(ct, a);
        if (kem->decaps(ct, b) && a == b && a.size() == 32) good++;
    }
    check(good == rounds, std::to_string(rounds) + " encaps/decaps round trips agree");

    Bytes ct, a, b;
    kem->encaps(ct, a);
    Bytes c2, a2;
    kem->encaps(c2, a2);
    check(ct != c2 && a != a2, "two encapsulations give different ciphertexts and secrets");

    ct[ct.size() / 2] ^= 0x01;
    bool accepted = kem->decaps(ct, b);
    check(!accepted || b != a, "a modified ciphertext does not give the sender's secret");

    // The web UI sends the secret key out and back as hex.
    auto fresh = make_kem(id, false);
    Bytes ct3, s3, r3;
    kem->encaps(ct3, s3);
    check(fresh->load_secret_key(kem->secret_key()) && fresh->decaps(ct3, r3) && r3 == s3,
          "decapsulation works with a reloaded secret key");
}

void test_aead() {
    std::printf("AES-256-GCM\n");
    Bytes key = derive_aes_key(Bytes(32, 0x42));
    std::string text = "I AM PLAIN TEXT";
    Bytes pt(text.begin(), text.end()), out;
    Sealed s = aes_gcm_seal(key, pt);
    check(aes_gcm_open(key, s, out) && out == pt, "seal then open returns the plaintext");

    Sealed bad = s;
    bad.tag[0] ^= 0x80;
    check(!aes_gcm_open(key, bad, out), "a modified tag is rejected");
    bad = s;
    bad.ciphertext[0] ^= 0x01;
    check(!aes_gcm_open(key, bad, out), "a modified ciphertext is rejected");
    Bytes other = derive_aes_key(Bytes(32, 0x43));
    check(!aes_gcm_open(other, s, out), "the wrong key is rejected");
    Sealed empty = aes_gcm_seal(key, {});
    check(aes_gcm_open(key, empty, out) && out.empty(), "empty plaintext works");
}

}  // namespace

int run_selftest() {
    test_hex();
    test_kem("mlkem512", {800, 1632, 768, 32});
    test_kem("rsa2048", {294, 1191, 256, 32});
    test_kem("x25519", {32, 32, 32, 32});
    test_aead();
    if (g_failures) {
        std::printf("\n%d check(s) FAILED\n", g_failures);
        return 1;
    }
    std::printf("\nall checks passed\n");
    return 0;
}
