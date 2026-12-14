#include "kem.hpp"

const char* const kAllKemIds[3] = {"mlkem512", "rsa2048", "x25519"};

std::unique_ptr<Kem> make_kem(const std::string& id, bool generate_key) {
    if (id == "mlkem512" || id == "mlkem" || id == "kyber") return make_mlkem512(generate_key);
    if (id == "rsa2048" || id == "rsa") return make_rsa2048(generate_key);
    if (id == "x25519") return make_x25519(generate_key);
    return nullptr;
}
