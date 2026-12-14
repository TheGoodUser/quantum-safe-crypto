// One interface for the three schemes, so the benchmark, the terminal demo
// and the web back end all drive them the same way.
//
// RSA-2048 and X25519 are not KEMs. They are wrapped as follows:
//   RSA-2048  Encaps = draw a random 32-byte secret, encrypt it with RSA-OAEP
//             (SHA-256); Decaps = OAEP-decrypt it.
//   X25519    Encaps = make an ephemeral key pair and run ECDH against the
//             receiver's public key; the "ciphertext" is the ephemeral
//             public key. Decaps = ECDH(receiver secret key, ciphertext).
#pragma once

#include <memory>
#include <string>

#include "common.hpp"

struct KemSizes {
    size_t public_key = 0;
    size_t secret_key = 0;
    size_t ciphertext = 0;
    size_t shared_secret = 0;
};

class Kem {
public:
    virtual ~Kem() = default;

    virtual std::string id() const = 0;           // short name used on the command line
    virtual std::string name() const = 0;         // name used in results, e.g. "ML-KEM-512"
    virtual std::string long_name() const = 0;    // name shown in the demo
    virtual std::string family() const = 0;       // e.g. "post-quantum, lattice-based"
    virtual std::string encaps_label() const = 0;
    virtual std::string decaps_label() const = 0;

    // Generate a fresh receiver key pair, replacing the current one.
    virtual void keygen() = 0;
    virtual void encaps(Bytes& ciphertext, Bytes& shared_secret) const = 0;
    // False if the ciphertext is rejected outright. Note that ML-KEM uses
    // implicit rejection: a tampered ciphertext still "succeeds" but gives
    // a different, pseudorandom secret.
    virtual bool decaps(const Bytes& ciphertext, Bytes& shared_secret) const = 0;

    virtual Bytes public_key() const = 0;
    virtual Bytes secret_key() const = 0;
    // Replace the key pair's secret half with a serialized one (web back end).
    virtual bool load_secret_key(const Bytes& sk) = 0;

    virtual KemSizes sizes() const = 0;
};

// With generate_key = false the object starts without a key pair and must be
// given one with load_secret_key() before decaps() is called.
std::unique_ptr<Kem> make_mlkem512(bool generate_key = true);
std::unique_ptr<Kem> make_rsa2048(bool generate_key = true);
std::unique_ptr<Kem> make_x25519(bool generate_key = true);

// Accepts the ids used on the command line, plus the old names
// (kyber, rsa) so that existing scripts keep working.
std::unique_ptr<Kem> make_kem(const std::string& id, bool generate_key = true);

extern const char* const kAllKemIds[3];
