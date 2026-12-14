#include "aead.hpp"

#include <openssl/evp.h>

#include <memory>

namespace {
using CipherCtx = std::unique_ptr<EVP_CIPHER_CTX, void (*)(EVP_CIPHER_CTX*)>;
constexpr int kNonceLen = 12;
constexpr int kTagLen = 16;
}  // namespace

Bytes derive_aes_key(const Bytes& shared_secret) {
    static const char label[] = "PQC-DEMO-AES256-KEY";
    Bytes input(label, label + sizeof(label) - 1);
    input.insert(input.end(), shared_secret.begin(), shared_secret.end());
    Bytes key(32);
    unsigned int len = 0;
    if (EVP_Digest(input.data(), input.size(), key.data(), &len, EVP_sha256(), nullptr) != 1)
        fatal("SHA-256 failed");
    return key;
}

Sealed aes_gcm_seal(const Bytes& key, const Bytes& plaintext) {
    Sealed s;
    s.nonce = random_bytes(kNonceLen);
    s.ciphertext.resize(plaintext.size());
    s.tag.resize(kTagLen);

    CipherCtx ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    int len = 0, final_len = 0;
    if (!ctx ||
        EVP_EncryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, key.data(), s.nonce.data()) != 1 ||
        EVP_EncryptUpdate(ctx.get(), s.ciphertext.data(), &len, plaintext.data(),
                          static_cast<int>(plaintext.size())) != 1 ||
        EVP_EncryptFinal_ex(ctx.get(), s.ciphertext.data() + len, &final_len) != 1 ||
        EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_GET_TAG, kTagLen, s.tag.data()) != 1)
        fatal("AES-256-GCM encryption failed");
    return s;
}

bool aes_gcm_open(const Bytes& key, const Sealed& s, Bytes& plaintext) {
    if (key.size() != 32 || s.nonce.size() != kNonceLen || s.tag.size() != kTagLen) return false;
    plaintext.assign(s.ciphertext.size(), 0);
    Bytes tag = s.tag;  // the ctrl call wants a non-const pointer

    CipherCtx ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    int len = 0, final_len = 0;
    if (!ctx ||
        EVP_DecryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, key.data(), s.nonce.data()) != 1 ||
        EVP_DecryptUpdate(ctx.get(), plaintext.data(), &len, s.ciphertext.data(),
                          static_cast<int>(s.ciphertext.size())) != 1 ||
        EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_TAG, kTagLen, tag.data()) != 1)
        fatal("AES-256-GCM set-up failed");
    return EVP_DecryptFinal_ex(ctx.get(), plaintext.data() + len, &final_len) > 0;
}
