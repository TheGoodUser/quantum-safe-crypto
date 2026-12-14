// Machine-readable encrypt/decrypt for the web UI (qsbench/server.py).
// All binary values are hex strings inside a single JSON object.
#include "webapi.hpp"

#include <cstdio>
#include <iostream>
#include <iterator>
#include <sstream>

#include "aead.hpp"
#include "kem.hpp"

namespace {

const char* kDefaultText = "I AM PLAIN TEXT";

std::string json_string(const std::string& s) {
    std::string out = "\"";
    for (unsigned char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof buf, "\\u%04x", c);
                    out += buf;
                } else {
                    out += static_cast<char>(c);
                }
        }
    }
    return out + "\"";
}

std::string field(const char* key, const std::string& json_value, bool last = false) {
    return std::string("\"") + key + "\":" + json_value + (last ? "" : ",");
}

std::string number(double v) {
    char buf[32];
    std::snprintf(buf, sizeof buf, "%.1f", v);
    return buf;
}

}  // namespace

// stdin: the plaintext (empty means the default text).
int web_encrypt() {
    std::string text((std::istreambuf_iterator<char>(std::cin)), std::istreambuf_iterator<char>());
    if (text.empty()) text = kDefaultText;
    Bytes plaintext(text.begin(), text.end());

    std::ostringstream out;
    out << "{" << field("plaintext_hex", json_string(to_hex(plaintext))) << "\"schemes\":[";
    for (int i = 0; i < 3; i++) {
        auto t0 = Clock::now();
        auto kem = make_kem(kAllKemIds[i]);
        double keygen_us = micros_since(t0);

        Bytes kem_ct, secret;
        t0 = Clock::now();
        kem->encaps(kem_ct, secret);
        double kem_us = micros_since(t0);

        t0 = Clock::now();
        Bytes key = derive_aes_key(secret);
        Sealed sealed = aes_gcm_seal(key, plaintext);
        double aes_us = micros_since(t0);

        out << (i ? "," : "") << "{" << field("id", json_string(kem->id()))
            << field("name", json_string(kem->long_name()))
            << field("desc", json_string(kem->family()))
            << field("pk", json_string(to_hex(kem->public_key())))
            << field("sk", json_string(to_hex(kem->secret_key())))
            << field("sk_len", std::to_string(kem->sizes().secret_key))
            << field("secret", json_string(to_hex(secret)))
            << field("key", json_string(to_hex(key)))
            << field("kem_ct", json_string(to_hex(kem_ct)))
            << field("nonce", json_string(to_hex(sealed.nonce)))
            << field("ct", json_string(to_hex(sealed.ciphertext)))
            << field("auth_tag", json_string(to_hex(sealed.tag)))
            << field("keygen_us", number(keygen_us)) << field("kem_us", number(kem_us))
            << field("aes_us", number(aes_us), true) << "}";
    }
    out << "]}\n";
    std::fputs(out.str().c_str(), stdout);
    return 0;
}

// stdin: one line per scheme: id sk kem_ct nonce ciphertext tag (all hex).
// An empty ciphertext is written as "-".
int web_decrypt() {
    std::ostringstream out;
    out << "{\"results\":[";
    std::string line;
    bool first = true;
    while (std::getline(std::cin, line)) {
        std::istringstream in(line);
        std::string id, sk_hex, kct_hex, nonce_hex, ct_hex, tag_hex;
        if (!(in >> id >> sk_hex >> kct_hex >> nonce_hex >> ct_hex >> tag_hex)) continue;
        if (ct_hex == "-") ct_hex.clear();

        auto kem = make_kem(id, false);
        Bytes sk, kem_ct;
        Sealed sealed;
        bool parsed = kem && from_hex(sk_hex, sk) && from_hex(kct_hex, kem_ct) &&
                      from_hex(nonce_hex, sealed.nonce) && from_hex(ct_hex, sealed.ciphertext) &&
                      from_hex(tag_hex, sealed.tag);

        Bytes secret, plaintext;
        auto t0 = Clock::now();
        bool kem_ok = parsed && kem->load_secret_key(sk) && kem->decaps(kem_ct, secret);
        double kem_us = micros_since(t0);

        t0 = Clock::now();
        bool tag_ok = kem_ok && aes_gcm_open(derive_aes_key(secret), sealed, plaintext);
        double aes_us = micros_since(t0);

        out << (first ? "" : ",") << "{" << field("id", json_string(id))
            << field("kem_ok", kem_ok ? "true" : "false")
            << field("tag_ok", tag_ok ? "true" : "false")
            << field("secret", json_string(to_hex(secret)))
            << field("plaintext_hex", json_string(tag_ok ? to_hex(plaintext) : ""))
            << field("kem_us", number(kem_us)) << field("aes_us", number(aes_us), true) << "}";
        first = false;
    }
    out << "]}\n";
    std::fputs(out.str().c_str(), stdout);
    return 0;
}
