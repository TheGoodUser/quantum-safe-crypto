// RSA-2048 with OAEP (SHA-256), used to transport a random 32-byte secret.
#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>

#include "kem.hpp"

namespace {

using PkeyPtr = std::unique_ptr<EVP_PKEY, void (*)(EVP_PKEY*)>;
using CtxPtr = std::unique_ptr<EVP_PKEY_CTX, void (*)(EVP_PKEY_CTX*)>;

constexpr size_t kSecretLen = 32;

// One OAEP encryption or decryption. A new context per call is what most
// application code does with the EVP interface, so we time it that way.
// Returns 0 if the operation fails (e.g. a decryption of a bad ciphertext).
size_t oaep(EVP_PKEY* key, bool encrypt, const uint8_t* in, size_t in_len, uint8_t* out,
            size_t out_cap) {
    CtxPtr ctx(EVP_PKEY_CTX_new(key, nullptr), EVP_PKEY_CTX_free);
    if (!ctx) fatal("EVP_PKEY_CTX_new failed");
    int rc = encrypt ? EVP_PKEY_encrypt_init(ctx.get()) : EVP_PKEY_decrypt_init(ctx.get());
    if (rc <= 0 || EVP_PKEY_CTX_set_rsa_padding(ctx.get(), RSA_PKCS1_OAEP_PADDING) <= 0 ||
        EVP_PKEY_CTX_set_rsa_oaep_md(ctx.get(), EVP_sha256()) <= 0)
        fatal("could not set up RSA-OAEP");
    size_t out_len = out_cap;
    rc = encrypt ? EVP_PKEY_encrypt(ctx.get(), out, &out_len, in, in_len)
                 : EVP_PKEY_decrypt(ctx.get(), out, &out_len, in, in_len);
    if (rc <= 0) {
        if (encrypt) fatal("RSA-OAEP encryption failed");
        return 0;
    }
    return out_len;
}

Bytes der(EVP_PKEY* key, bool private_part) {
    int len = private_part ? i2d_PrivateKey(key, nullptr) : i2d_PUBKEY(key, nullptr);
    if (len <= 0) fatal("could not DER-encode the RSA key");
    Bytes out(static_cast<size_t>(len));
    uint8_t* p = out.data();
    if (private_part)
        i2d_PrivateKey(key, &p);
    else
        i2d_PUBKEY(key, &p);
    return out;
}

class Rsa2048 : public Kem {
public:
    explicit Rsa2048(bool generate_key) : key_(nullptr, EVP_PKEY_free) {
        if (generate_key) keygen();
    }

    std::string id() const override { return "rsa2048"; }
    std::string name() const override { return "RSA-2048"; }
    std::string long_name() const override { return "RSA-2048 (OAEP, SHA-256)"; }
    std::string family() const override { return "classical, factoring-based"; }
    std::string encaps_label() const override { return "RSA-OAEP-Encrypt(pk, random secret)"; }
    std::string decaps_label() const override { return "RSA-OAEP-Decrypt(sk, ct)"; }

    void keygen() override {
        // e = 65537, OpenSSL's default.
        EVP_PKEY* k = EVP_PKEY_Q_keygen(nullptr, nullptr, "RSA", static_cast<size_t>(2048));
        if (!k) fatal("RSA-2048 key generation failed");
        key_.reset(k);
    }

    void encaps(Bytes& ct, Bytes& ss) const override {
        ss = random_bytes(kSecretLen);
        ct.resize(512);
        ct.resize(oaep(key_.get(), true, ss.data(), ss.size(), ct.data(), ct.size()));
    }

    bool decaps(const Bytes& ct, Bytes& ss) const override {
        uint8_t out[512];
        size_t n = oaep(key_.get(), false, ct.data(), ct.size(), out, sizeof out);
        if (n != kSecretLen) return false;
        ss.assign(out, out + n);
        return true;
    }

    Bytes public_key() const override { return der(key_.get(), false); }
    Bytes secret_key() const override { return der(key_.get(), true); }

    bool load_secret_key(const Bytes& sk) override {
        const uint8_t* p = sk.data();
        EVP_PKEY* k = d2i_PrivateKey(EVP_PKEY_RSA, nullptr, &p, static_cast<long>(sk.size()));
        if (!k) return false;
        key_.reset(k);
        return true;
    }

    KemSizes sizes() const override {
        // Sizes are DER encodings, which is what libraries store and send.
        return {public_key().size(), secret_key().size(),
                static_cast<size_t>(EVP_PKEY_get_size(key_.get())), kSecretLen};
    }

private:
    PkeyPtr key_;
};

}  // namespace

std::unique_ptr<Kem> make_rsa2048(bool generate_key) {
    return std::make_unique<Rsa2048>(generate_key);
}
