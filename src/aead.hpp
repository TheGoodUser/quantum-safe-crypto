// The symmetric half of the hybrid ("KEM + DEM") scheme used by the demo
// and the web UI. The benchmark itself does not use any of this.
#pragma once

#include "common.hpp"

struct Sealed {
    Bytes nonce;       // 12 bytes, random
    Bytes ciphertext;  // same length as the plaintext
    Bytes tag;         // 16 bytes
};

// AES-256 key = SHA-256("PQC-DEMO-AES256-KEY" || shared secret).
// Fine for a demonstration; a real protocol should use HKDF.
Bytes derive_aes_key(const Bytes& shared_secret);

Sealed aes_gcm_seal(const Bytes& key, const Bytes& plaintext);

// False if the tag does not verify; plaintext is then meaningless.
bool aes_gcm_open(const Bytes& key, const Sealed& sealed, Bytes& plaintext);
