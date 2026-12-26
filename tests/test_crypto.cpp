// Canonical JSON, Ed25519 certificates, keys on disk, and the keystream.

#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

#include "check.hpp"
#include "pm/canonical_json.hpp"
#include "pm/certificate.hpp"
#include "pm/crypto.hpp"
#include "pm/text.hpp"

namespace fs = std::filesystem;
using nlohmann::json;

static std::string canon(const json& j) {
    const auto r = pm::canonicalize(j);
    return r ? r.value() : "<error: " + r.error() + ">";
}

static void test_canonical() {
    // Key order and whitespace don't matter; output is stable.
    CHECK(canon(json::parse(R"({ "b": 1, "a": [true, null, "x"] })")) == R"({"a":[true,null,"x"],"b":1})");

    // RFC 8785 §3.2.3: sort by UTF-16 code units. U+1F600 (surrogate pair D83D DE00)
    // sorts before U+FB33, the opposite of code point order.
    const json keys = json::parse(R"({"\ufb33":1,"\ud83d\ude00":2,"\u20ac":3,"\u00f6":4,"\u0080":5,"1":6,"\r":7})");
    CHECK(canon(keys) == "{\"\\r\":7,\"1\":6,\"\u0080\":5,\"\u00f6\":4,\"\u20ac\":3,\"\U0001F600\":2,\"\uFB33\":1}");

    // Escaping: short forms, lowercase \u00xx for other controls, '/' and DEL verbatim.
    CHECK(canon(json(std::string("q\"b\\n\n\x01/\x7f"))) == "\"q\\\"b\\\\n\\n\\u0001/\x7f\"");

    CHECK(canon(json(9007199254740991LL)) == "9007199254740991");
    CHECK(!pm::canonicalize(json(9007199254740992ULL)));  // 2^53 is out of range
    CHECK(!pm::canonicalize(json(-9007199254740992LL)));
    CHECK(!pm::canonicalize(json(1.5)));
    CHECK(!pm::canonicalize(json(std::string("\xC3\x28"))));      // invalid UTF-8
    CHECK(!pm::canonicalize(json(std::string("\xED\xA0\x80"))));  // encoded surrogate
    CHECK(!pm::canonicalize(json(std::string("\xC0\xAF"))));      // overlong '/'

    // Strict parsing. The same cases are in verifier/test.js.
    for (const char* bad : {R"({"a":1.0})", R"({"a":1e2})", R"({"a":-0.5})", "[1E-3]", R"({"a":1,"a":1})",
                            R"({"x":{"a":1,"b":2,"a":3}})", R"({"a":1,"a":2})", "{nope}"}) {
        CHECK(!pm::parse_strict(bad));
    }
    for (const char* good : {R"({"a":1,"b":[{"a":2},{"a":3}]})", R"({"s":"1.5e3 \" {\"a\":1,\"a\":2}"})",
                             "[-0, 10, true, null]", R"({"":1})"}) {
        CHECK(static_cast<bool>(pm::parse_strict(good)));
    }
    const auto dup = pm::parse_strict(R"({"a":1,"a":2})");
    CHECK(!dup && dup.error().find("duplicate key") != std::string::npos);
}

static void test_base64() {
    for (const std::string s : {"", "f", "fo", "foo", "foob", "fooba", "foobar"}) {
        const auto enc = pm::base64_encode(pm::bytes_of(s));
        const auto dec = pm::base64_decode(enc);
        CHECK(dec && std::string(dec->begin(), dec->end()) == s);
    }
    CHECK(pm::base64_encode(pm::bytes_of("foobar")) == "Zm9vYmFy");
    CHECK(!pm::base64_decode("abc"));
}

static json sample_body() {
    pm::CertificateInput in;
    in.device.model = "Samsung SSD 860 EVO 500GB";
    in.device.serial = "S3Z9NB0K123456X";
    in.device.size_bytes = 500107862016ULL;
    in.sanitization.completed = true;
    in.sanitization.started_at = "2026-10-30T10:00:00Z";
    in.sanitization.finished_at = "2026-10-30T10:42:00Z";
    in.verification.mode = "pattern";
    in.verification.samples = 1000;
    in.verification.seed = 0xFFFFFFFFFFFFFFFFULL;  // must survive as a string
    in.operator_name = "Ravi Kumar";
    return pm::make_certificate_body(in);
}

static void test_hidden_area_field() {
    pm::CertificateInput in;
    CHECK(!pm::make_certificate_body(in)["device"].contains("hidden_area_check"));
    in.device.hidden_area_unchecked = true;
    CHECK(pm::make_certificate_body(in)["device"]["hidden_area_check"] == "incomplete");
}

static void test_utf8_escape() {
    for (const std::string good : {"", "plain", "\u0930\u0935\u093f", "\u20ac\U0001F600", "back\\slash"}) {
        CHECK(pm::is_valid_utf8(good) && pm::escape_invalid_utf8(good) == good);
    }
    const auto escapes = [](const std::string& bad, const std::string& want) {
        return !pm::is_valid_utf8(bad) && pm::escape_invalid_utf8(bad) == want && pm::is_valid_utf8(want);
    };
    CHECK(escapes("a\xFF" "b", "a\\xFFb"));
    CHECK(escapes("\xC3\x28", "\\xC3("));                        // missing continuation byte
    CHECK(escapes("x\xE2\x82", "x\\xE2\\x82"));                 // cut off at the end
    CHECK(escapes("\xED\xA0\x80", "\\xED\\xA0\\x80"));        // surrogate
    CHECK(escapes("\xC0\xAF", "\\xC0\\xAF"));                   // overlong
    CHECK(escapes("\xF4\x90\x80\x80", "\\xF4\\x90\\x80\\x80"));  // past U+10FFFF
    CHECK(escapes("\xFF\u20ac", "\\xFF\u20ac"));                 // good text after a bad byte survives
}

// Text from drives and certificates mustn't be able to change the layout of a screen.
static void test_control_escape() {
    for (const std::string plain : {"", "Samsung SSD 980", "\u0930\u0935\u093f \u20ac\U0001F600", "back\\slash"}) {
        CHECK(pm::escape_control(plain) == plain);
    }
    CHECK(pm::escape_control("a\nb") == "a\\x0Ab");
    CHECK(pm::escape_control("\r\t\x1b[2K") == "\\x0D\\x09\\x1B[2K");
    CHECK(pm::escape_control(std::string("a\0b", 3)) == "a\\x00b");
    CHECK(pm::escape_control("del\x7f") == "del\\x7F");
    CHECK(pm::escape_control("\u0085next") == "\\u0085next");      // C1 next line
    CHECK(pm::escape_control("\u202Egnp.exe") == "\\u202Egnp.exe");  // right-to-left override
    CHECK(pm::escape_control("\u2066x\u2069") == "\\u2066x\\u2069");
    CHECK(pm::escape_control("bad\xFF") == "bad\\xFF");              // invalid UTF-8 as before
    CHECK(pm::is_valid_utf8(pm::escape_control("\xC3\x28\x1b\u202E")));
}

// By the time a certificate is signed the drive is already erased, so no text may stop it.
static void test_invalid_text_still_signs() {
    const std::string bad = "bad\xFF";
    pm::CertificateInput in;
    in.device.model = in.device.serial = in.device.firmware = bad;
    in.operator_name = in.organization = bad;
    in.sanitization.pattern = in.sanitization.error = bad;
    in.verification.error = bad;
    const auto key = pm::SigningKey::generate();
    const auto cert = pm::sign_certificate(pm::make_certificate_body(in), key, pm::Attestation::OperatorKey);
    CHECK(static_cast<bool>(cert));
    if (!cert) return;
    const std::string want = "bad\\xFF";
    CHECK(cert->at("device").at("model") == want && cert->at("device").at("serial") == want);
    CHECK(cert->at("device").at("firmware") == want);
    CHECK(cert->at("operator").at("name") == want && cert->at("operator").at("organization") == want);
    CHECK(cert->at("sanitization").at("pattern") == want && cert->at("sanitization").at("error") == want);
    CHECK(cert->at("verification").at("error") == want);

    const fs::path dir = fs::temp_directory_path() / "pm-test-invalid-text";
    fs::remove_all(dir);
    const auto path = pm::save_certificate(cert.value(), dir.string());
    CHECK(static_cast<bool>(path));
    if (path) {
        std::ifstream file(path.value());
        const std::string text((std::istreambuf_iterator<char>(file)), std::istreambuf_iterator<char>());
        const auto parsed = pm::parse_strict(text);
        CHECK(parsed && pm::verify_certificate(parsed.value(), key.public_raw()).trusted);
    }
    fs::remove_all(dir);
}

static void test_certificate() {
    const auto key = pm::SigningKey::generate();
    const auto body = sample_body();
    CHECK(body["result"] == "sanitized");
    CHECK(body["verification"]["sample_seed"] == "18446744073709551615");

    const auto signed_cert = pm::sign_certificate(body, key, pm::Attestation::SelfAttested);
    CHECK(static_cast<bool>(signed_cert));
    if (!signed_cert) return;
    const json& cert = signed_cert.value();

    auto c = pm::verify_certificate(cert, std::nullopt);
    CHECK(c.signature_valid && !c.trusted && c.attestation == "self-attested");
    CHECK(c.key_id == pm::key_id(key.public_raw()));

    // Survives a pretty-printed round trip: the signature covers the canonical form.
    c = pm::verify_certificate(json::parse(cert.dump(4)), key.public_raw());
    CHECK(c.signature_valid && c.trusted);

    auto tampered = cert;
    tampered["device"]["serial"] = "SOMETHING-ELSE";
    CHECK(!pm::verify_certificate(tampered, std::nullopt).signature_valid);

    tampered = cert;
    tampered["result"] = "sanitized ";
    CHECK(!pm::verify_certificate(tampered, std::nullopt).signature_valid);

    // Swapping in an attacker's key re-signs nothing: key_id and signature both break.
    const auto other = pm::SigningKey::generate();
    tampered = cert;
    tampered["signer"]["public_key"] = pm::base64_encode(other.public_raw());
    CHECK(!pm::verify_certificate(tampered, std::nullopt).signature_valid);

    // A cert properly signed by another key is valid but not trusted.
    const auto foreign = pm::sign_certificate(body, other, pm::Attestation::OperatorKey);
    c = pm::verify_certificate(foreign.value(), key.public_raw());
    CHECK(c.signature_valid && !c.trusted);

    // Wrong types in untrusted input fail cleanly instead of throwing.
    tampered = cert;
    tampered["signer"]["algorithm"] = 42;
    CHECK(!pm::verify_certificate(tampered, std::nullopt).signature_valid);
    CHECK(!pm::verify_certificate(json::array(), std::nullopt).signature_valid);
}

static void test_key_files() {
    const fs::path dir = fs::temp_directory_path() / "pm-test-keys";
    fs::remove_all(dir);
    fs::create_directories(dir);
    const std::string prefix = (dir / "op").string();

    const auto key = pm::SigningKey::generate();
    CHECK(static_cast<bool>(key.save_pem(prefix + ".key", prefix + ".pub")));
    CHECK(!key.save_pem(prefix + ".key", prefix + ".pub"));  // never overwrites
    CHECK((fs::status(prefix + ".key").permissions() & fs::perms::others_read) == fs::perms::none);

    const auto loaded = pm::SigningKey::load_private_pem(prefix + ".key");
    CHECK(loaded && loaded->public_raw() == key.public_raw());
    const auto pub = pm::load_public_pem(prefix + ".pub");
    CHECK(pub && pub.value() == key.public_raw());
    CHECK(!pm::load_public_pem(prefix + ".key"));
    fs::remove_all(dir);
}

static void test_keystream() {
    const auto ks = pm::Keystream::random();
    std::vector<std::uint8_t> whole(1000);
    ks.fill(0, whole);
    // Any fragment, at any unaligned offset, matches the corresponding slice.
    for (const std::uint64_t off : {0ULL, 1ULL, 15ULL, 16ULL, 17ULL, 333ULL, 999ULL}) {
        std::vector<std::uint8_t> part(std::min<std::size_t>(77, 1000 - off));
        ks.fill(off, part);
        CHECK(std::equal(part.begin(), part.end(), whole.begin() + static_cast<long>(off)));
    }
    CHECK(std::any_of(whole.begin(), whole.end(), [](std::uint8_t b) { return b != 0; }));
    std::vector<std::uint8_t> other(1000);
    pm::Keystream::random().fill(0, other);
    CHECK(other != whole);
}

int main() {
    test_canonical();
    test_base64();
    test_certificate();
    test_utf8_escape();
    test_control_escape();
    test_invalid_text_still_signs();
    test_hidden_area_field();
    test_key_files();
    test_keystream();
    CHECK(pm::uuid_v4().size() == 36 && pm::uuid_v4()[14] == '4');
    return finish("crypto");
}
