// Station side of the phone flow: challenge encoding and record rejection.

#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <nlohmann/json.hpp>

#include <memory>
#include <string>
#include <vector>

#include "check.hpp"
#include "pm/android_record.hpp"
#include "pm/canonical_json.hpp"
#include "pm/crypto.hpp"

using nlohmann::json;

// Small certificate factory, so records with real attestation chains can be built
// without a phone. The attestation extension only carries the fields the station
// reads: version, security level and challenge.
namespace {

using Key = std::shared_ptr<EVP_PKEY>;
using Cert = std::shared_ptr<X509>;

Key new_key() {
    return Key(EVP_EC_gen("P-256"), EVP_PKEY_free);
}

void add_ext(X509* cert, X509* issuer, int nid, const char* value) {
    X509V3_CTX ctx;
    X509V3_set_ctx(&ctx, issuer, cert, nullptr, nullptr, 0);
    X509_EXTENSION* ext = X509V3_EXT_conf_nid(nullptr, &ctx, nid, value);
    X509_add_ext(cert, ext, -1);
    X509_EXTENSION_free(ext);
}

std::vector<std::uint8_t> attestation_der(const std::vector<std::uint8_t>& challenge, std::uint8_t level) {
    std::vector<std::uint8_t> body = {0x02, 0x01, 100, 0x0a, 0x01, level, 0x02, 0x01, 100, 0x0a, 0x01, level,
                                      0x04, static_cast<std::uint8_t>(challenge.size())};
    body.insert(body.end(), challenge.begin(), challenge.end());
    std::vector<std::uint8_t> der = {0x30, static_cast<std::uint8_t>(body.size())};
    der.insert(der.end(), body.begin(), body.end());
    return der;
}

struct CertSpec {
    std::string name;
    const char* basic_constraints = nullptr;  // e.g. "critical,CA:TRUE"; null leaves it out
    const char* key_usage = nullptr;
    std::vector<std::uint8_t> attestation;    // empty leaves it out
};

// Self-signed when issuer is null.
Cert make_cert(const CertSpec& spec, const Key& key, X509* issuer, const Key& issuer_key) {
    Cert cert(X509_new(), X509_free);
    X509_set_version(cert.get(), 2);
    static long serial = 1;
    ASN1_INTEGER_set(X509_get_serialNumber(cert.get()), serial++);
    X509_gmtime_adj(X509_getm_notBefore(cert.get()), 0);
    X509_gmtime_adj(X509_getm_notAfter(cert.get()), 3600);
    X509_NAME* name = X509_get_subject_name(cert.get());
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                               reinterpret_cast<const unsigned char*>(spec.name.c_str()), -1, -1, 0);
    X509_set_issuer_name(cert.get(), issuer ? X509_get_subject_name(issuer) : name);
    X509_set_pubkey(cert.get(), key.get());
    X509* signer = issuer ? issuer : cert.get();
    if (spec.basic_constraints) add_ext(cert.get(), signer, NID_basic_constraints, spec.basic_constraints);
    if (spec.key_usage) add_ext(cert.get(), signer, NID_key_usage, spec.key_usage);
    if (!spec.attestation.empty()) {
        ASN1_OBJECT* oid = OBJ_txt2obj("1.3.6.1.4.1.11129.2.1.17", 1);
        ASN1_OCTET_STRING* data = ASN1_OCTET_STRING_new();
        ASN1_OCTET_STRING_set(data, spec.attestation.data(), static_cast<int>(spec.attestation.size()));
        X509_EXTENSION* ext = X509_EXTENSION_create_by_OBJ(nullptr, oid, 0, data);
        X509_add_ext(cert.get(), ext, -1);
        X509_EXTENSION_free(ext);
        ASN1_OCTET_STRING_free(data);
        ASN1_OBJECT_free(oid);
    }
    X509_sign(cert.get(), issuer ? issuer_key.get() : key.get(), EVP_sha256());
    return cert;
}

std::string to_b64(X509* cert) {
    unsigned char* der = nullptr;
    const int len = i2d_X509(cert, &der);
    std::string out = pm::base64_encode({der, static_cast<std::size_t>(len)});
    OPENSSL_free(der);
    return out;
}

std::string to_pem(X509* cert) {
    std::unique_ptr<BIO, decltype(&BIO_free)> bio(BIO_new(BIO_s_mem()), BIO_free);
    PEM_write_bio_X509(bio.get(), cert);
    char* data = nullptr;
    const long len = BIO_get_mem_data(bio.get(), &data);
    return std::string(data, static_cast<std::size_t>(len));
}

std::vector<std::uint8_t> ecdsa_sign(const Key& key, const std::string& message) {
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    EVP_DigestSignInit(ctx.get(), nullptr, EVP_sha256(), nullptr, key.get());
    std::size_t len = 0;
    const auto* msg = reinterpret_cast<const unsigned char*>(message.data());
    EVP_DigestSign(ctx.get(), nullptr, &len, msg, message.size());
    std::vector<std::uint8_t> sig(len);
    EVP_DigestSign(ctx.get(), sig.data(), &len, msg, message.size());
    sig.resize(len);
    return sig;
}

// A record signed by leaf_key, carrying chain (leaf first) as its attestation chain.
json make_record(const std::vector<std::uint8_t>& challenge, const std::vector<Cert>& chain, const Key& leaf_key) {
    json certs = json::array();
    for (const auto& c : chain) certs.push_back(to_b64(c.get()));
    json record = {{"schema", pm::kAndroidRecordSchema},
                   {"record_id", "test"},
                   {"challenge", {{"value", pm::base64url_encode(challenge)}, {"source", "station"}}},
                   {"key", {{"security_level", "strongbox"}, {"attestation_chain", certs}}}};
    record["signature"] = pm::base64_encode(ecdsa_sign(leaf_key, pm::canonicalize(record).value()));
    return record;
}

// What a real phone's chain looks like: root, intermediate, attested leaf.
struct Phone {
    Key root_key = new_key(), mid_key = new_key(), leaf_key = new_key();
    Cert root, mid, leaf;

    explicit Phone(const std::vector<std::uint8_t>& challenge) {
        root = make_cert({"root", "critical,CA:TRUE", "critical,keyCertSign,cRLSign", {}}, root_key, nullptr, nullptr);
        mid = make_cert({"mid", "critical,CA:TRUE", "critical,keyCertSign,cRLSign", {}}, mid_key, root.get(), root_key);
        leaf = make_cert({"leaf", nullptr, "critical,digitalSignature", attestation_der(challenge, 2)}, leaf_key,
                         mid.get(), mid_key);
    }
};

}  // namespace

static void test_base64url() {
    const std::vector<std::uint8_t> bytes = {0xfb, 0xff, 0xfe, 0x00, 0x01};
    const std::string text = pm::base64url_encode(bytes);
    CHECK(text.find_first_of("+/=") == std::string::npos);
    const auto back = pm::base64url_decode(text);
    CHECK(back && back.value() == bytes);
    CHECK(!pm::base64url_decode("ab+/"));
}

static void test_challenge() {
    const auto bytes = pm::random_bytes(pm::kChallengeSize);
    const auto parsed = pm::parse_challenge_payload(pm::challenge_payload(bytes));
    CHECK(parsed && parsed.value() == bytes);

    CHECK(!pm::parse_challenge_payload("hello"));
    CHECK(!pm::parse_challenge_payload(std::string(pm::kChallengePrefix) + "AAAA"));  // too short
}

static void test_bad_records() {
    CHECK(!pm::check_android_record(json::array(), std::nullopt, std::nullopt).error.empty());
    CHECK(!pm::check_android_record({{"schema", "other"}}, std::nullopt, std::nullopt).error.empty());
    // Right schema, missing everything else: reported, not thrown.
    CHECK(!pm::check_android_record({{"schema", pm::kAndroidRecordSchema}}, std::nullopt, std::nullopt).error.empty());

    const json garbage = {{"schema", pm::kAndroidRecordSchema},
                          {"key", {{"attestation_chain", {"AAAA", "AAAA"}}}}};
    CHECK(!pm::check_android_record(garbage, std::nullopt, std::nullopt).error.empty());
}

static void test_passed_needs_everything() {
    pm::AndroidRecordCheck c;
    c.signature_ok = c.chain_ok = c.challenge_in_attestation = c.level_consistent = true;
    c.challenge_expected = true;
    c.root_trusted = true;
    c.security_level = "tee";
    CHECK(c.passed());

    auto software = c;
    software.security_level = "software";
    CHECK(!software.passed());

    auto no_root = c;
    no_root.root_trusted.reset();  // an unchecked root is not a pass
    CHECK(!no_root.passed());

    auto wrong_challenge = c;
    wrong_challenge.challenge_expected = false;
    CHECK(!wrong_challenge.passed());
}

static pm::AndroidRecordCheck check(const json& record, const std::vector<std::uint8_t>& challenge, X509* root) {
    return pm::check_android_record(record, challenge, to_pem(root));
}

static void test_genuine_record() {
    const auto challenge = pm::random_bytes(pm::kChallengeSize);
    const Phone phone(challenge);
    const auto r = check(make_record(challenge, {phone.leaf, phone.mid, phone.root}, phone.leaf_key), challenge,
                         phone.root.get());
    CHECK(r.error.empty());
    CHECK(r.chain_ok);
    CHECK(r.signature_ok);
    CHECK(r.security_level == "strongbox");
    CHECK(r.passed());

    // Changing any signed field breaks the signature.
    auto edited = make_record(challenge, {phone.leaf, phone.mid, phone.root}, phone.leaf_key);
    edited["key"]["security_level"] = "tee";
    CHECK(!check(edited, challenge, phone.root.get()).signature_ok);
}

// Issue #3: a key that isn't a CA, here another phone's attested key, signs a
// made-up leaf with the station's challenge. Every signature in the chain is
// valid, so only path validation catches it.
static void test_forged_leaf_under_attested_key() {
    const auto challenge = pm::random_bytes(pm::kChallengeSize);
    const Phone other(pm::random_bytes(pm::kChallengeSize));
    const Key forged_key = new_key();
    const Cert forged = make_cert({"forged", nullptr, "critical,digitalSignature", attestation_der(challenge, 2)},
                                  forged_key, other.leaf.get(), other.leaf_key);
    const auto r = check(make_record(challenge, {forged, other.leaf, other.mid, other.root}, forged_key), challenge,
                         other.root.get());
    CHECK(r.signature_ok);
    CHECK(r.challenge_expected.value_or(false));
    CHECK(!r.chain_ok);
    CHECK(!r.passed());
}

static void test_signer_must_be_allowed_to_sign_certs() {
    const auto challenge = pm::random_bytes(pm::kChallengeSize);
    const Phone phone(challenge);
    // CA:TRUE but no keyCertSign, then a certificate with no basicConstraints at all.
    const std::vector<CertSpec> bad_signers = {
        {"no-certsign", "critical,CA:TRUE", "critical,digitalSignature", {}},
        {"no-constraints", nullptr, "critical,digitalSignature,keyCertSign", {}},
        {"ca-false", "critical,CA:FALSE", "critical,keyCertSign", {}},
    };
    for (const auto& spec : bad_signers) {
        const Key signer_key = new_key();
        const Cert signer = make_cert(spec, signer_key, phone.root.get(), phone.root_key);
        const Key leaf_key = new_key();
        const Cert leaf = make_cert({"leaf", nullptr, "critical,digitalSignature", attestation_der(challenge, 2)},
                                    leaf_key, signer.get(), signer_key);
        const auto r = check(make_record(challenge, {leaf, signer, phone.root}, leaf_key), challenge,
                             phone.root.get());
        CHECK(!r.chain_ok);
        CHECK(!r.passed());
    }
}

static void test_chain_must_be_complete_and_in_order() {
    const auto challenge = pm::random_bytes(pm::kChallengeSize);
    const Phone phone(challenge);
    const Phone stranger(challenge);
    const std::vector<std::vector<Cert>> bad_chains = {
        {phone.leaf, phone.root, phone.mid},                  // out of order
        {phone.leaf, phone.mid, stranger.mid, phone.root},    // an unrelated certificate in the middle
        {phone.leaf, phone.mid},                              // stops before the root
        {phone.leaf, phone.mid, stranger.root},               // ends in a root that didn't sign it
    };
    for (const auto& chain : bad_chains) {
        const auto r = check(make_record(challenge, chain, phone.leaf_key), challenge, chain.back().get());
        CHECK(!r.chain_ok);
        CHECK(!r.passed());
    }
}

int main() {
    test_base64url();
    test_challenge();
    test_bad_records();
    test_passed_needs_everything();
    test_genuine_record();
    test_forged_leaf_under_attested_key();
    test_signer_must_be_allowed_to_sign_certs();
    test_chain_must_be_complete_and_in_order();
    return finish("android");
}
