// ML-KEM-512 (FIPS 203) through liboqs.
#include <oqs/oqs.h>

#include "kem.hpp"

namespace {

class MlKem512 : public Kem {
public:
    explicit MlKem512(bool generate_key) : kem_(OQS_KEM_new(OQS_KEM_alg_ml_kem_512), OQS_KEM_free) {
        if (!kem_) fatal("ML-KEM-512 is not enabled in this liboqs build");
        pk_.resize(kem_->length_public_key);
        sk_.resize(kem_->length_secret_key);
        if (generate_key) keygen();
    }

    std::string id() const override { return "mlkem512"; }
    std::string name() const override { return "ML-KEM-512"; }
    std::string long_name() const override { return "ML-KEM-512 (Kyber-512)"; }
    std::string family() const override { return "post-quantum, lattice-based"; }
    std::string encaps_label() const override { return "Encapsulate(pk)"; }
    std::string decaps_label() const override { return "Decapsulate(sk, ct)"; }

    void keygen() override {
        if (OQS_KEM_keypair(kem_.get(), pk_.data(), sk_.data()) != OQS_SUCCESS)
            fatal("ML-KEM-512 key generation failed");
    }

    void encaps(Bytes& ct, Bytes& ss) const override {
        ct.resize(kem_->length_ciphertext);
        ss.resize(kem_->length_shared_secret);
        if (OQS_KEM_encaps(kem_.get(), ct.data(), ss.data(), pk_.data()) != OQS_SUCCESS)
            fatal("ML-KEM-512 encapsulation failed");
    }

    bool decaps(const Bytes& ct, Bytes& ss) const override {
        if (ct.size() != kem_->length_ciphertext) return false;
        ss.resize(kem_->length_shared_secret);
        return OQS_KEM_decaps(kem_.get(), ss.data(), ct.data(), sk_.data()) == OQS_SUCCESS;
    }

    Bytes public_key() const override { return pk_; }
    Bytes secret_key() const override { return sk_; }

    bool load_secret_key(const Bytes& sk) override {
        if (sk.size() != kem_->length_secret_key) return false;
        sk_ = sk;
        return true;
    }

    KemSizes sizes() const override {
        return {kem_->length_public_key, kem_->length_secret_key, kem_->length_ciphertext,
                kem_->length_shared_secret};
    }

private:
    std::unique_ptr<OQS_KEM, void (*)(OQS_KEM*)> kem_;
    Bytes pk_, sk_;
};

}  // namespace

std::unique_ptr<Kem> make_mlkem512(bool generate_key) {
    return std::make_unique<MlKem512>(generate_key);
}
