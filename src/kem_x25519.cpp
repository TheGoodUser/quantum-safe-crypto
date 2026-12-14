// X25519 used as an ephemeral-static Diffie-Hellman KEM (ECIES style).
// The raw ECDH output is used as the shared secret, without a KDF; the
// demo and the web UI hash it before use (see aead.cpp).
#include <openssl/evp.h>

#include "kem.hpp"

namespace {

using PkeyPtr = std::unique_ptr<EVP_PKEY, void (*)(EVP_PKEY*)>;
using CtxPtr = std::unique_ptr<EVP_PKEY_CTX, void (*)(EVP_PKEY_CTX*)>;

constexpr size_t kLen = 32;

PkeyPtr generate() {
    EVP_PKEY* k = EVP_PKEY_Q_keygen(nullptr, nullptr, "X25519");
    if (!k) fatal("X25519 key generation failed");
    return PkeyPtr(k, EVP_PKEY_free);
}

void ecdh(EVP_PKEY* own, EVP_PKEY* peer, uint8_t* out) {
    CtxPtr ctx(EVP_PKEY_CTX_new(own, nullptr), EVP_PKEY_CTX_free);
    size_t len = kLen;
    if (!ctx || EVP_PKEY_derive_init(ctx.get()) <= 0 ||
        EVP_PKEY_derive_set_peer(ctx.get(), peer) <= 0 ||
        EVP_PKEY_derive(ctx.get(), out, &len) <= 0 || len != kLen)
        fatal("X25519 key agreement failed");
}

class X25519 : public Kem {
public:
    explicit X25519(bool generate_key) : key_(nullptr, EVP_PKEY_free) {
        if (generate_key) keygen();
    }

    std::string id() const override { return "x25519"; }
    std::string name() const override { return "X25519"; }
    std::string long_name() const override { return "X25519 (ECC, Curve25519)"; }
    std::string family() const override { return "classical, elliptic-curve"; }
    std::string encaps_label() const override { return "ECDH(ephemeral key, pk)"; }
    std::string decaps_label() const override { return "ECDH(sk, ephemeral pk)"; }

    void keygen() override { key_ = generate(); }

    void encaps(Bytes& ct, Bytes& ss) const override {
        PkeyPtr eph = generate();
        ct.resize(kLen);
        ss.resize(kLen);
        size_t len = kLen;
        EVP_PKEY_get_raw_public_key(eph.get(), ct.data(), &len);
        ecdh(eph.get(), key_.get(), ss.data());
    }

    bool decaps(const Bytes& ct, Bytes& ss) const override {
        if (ct.size() != kLen) return false;
        PkeyPtr peer(EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, nullptr, ct.data(), kLen),
                     EVP_PKEY_free);
        if (!peer) return false;
        ss.resize(kLen);
        ecdh(key_.get(), peer.get(), ss.data());
        return true;
    }

    Bytes public_key() const override {
        Bytes pk(kLen);
        size_t len = kLen;
        EVP_PKEY_get_raw_public_key(key_.get(), pk.data(), &len);
        return pk;
    }

    Bytes secret_key() const override {
        Bytes sk(kLen);
        size_t len = kLen;
        EVP_PKEY_get_raw_private_key(key_.get(), sk.data(), &len);
        return sk;
    }

    bool load_secret_key(const Bytes& sk) override {
        if (sk.size() != kLen) return false;
        EVP_PKEY* k = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, nullptr, sk.data(), kLen);
        if (!k) return false;
        key_.reset(k);
        return true;
    }

    KemSizes sizes() const override { return {kLen, kLen, kLen, kLen}; }

private:
    PkeyPtr key_;
};

}  // namespace

std::unique_ptr<Kem> make_x25519(bool generate_key) {
    return std::make_unique<X25519>(generate_key);
}
