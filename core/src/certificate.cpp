#include "pm/certificate.hpp"

#include <fcntl.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <filesystem>

#include "pm/canonical_json.hpp"
#include "pm/text.hpp"

namespace pm {

using nlohmann::json;

namespace {

const char* attestation_name(Attestation a) {
    return a == Attestation::OperatorKey ? "operator-key" : "self-attested";
}

// Signing refuses text that isn't valid UTF-8, and by then the drive is already
// erased. Error messages and image names can carry any bytes, so escape them here.
void escape_strings(json& value) {
    if (value.is_string()) {
        auto& s = value.get_ref<std::string&>();
        s = escape_invalid_utf8(s);
    } else if (value.is_structured()) {
        for (auto& item : value) escape_strings(item);
    }
}

}  // namespace

std::string key_id(std::span<const std::uint8_t> public_raw) { return hex(sha256(public_raw)).substr(0, 16); }

json make_certificate_body(const CertificateInput& in) {
    const auto& d = in.device;
    const auto& s = in.sanitization;
    const auto& v = in.verification;

    json sanitization = {
        {"method", method_id(s.method)},
        {"method_name", to_string(s.method)},
        {"nist_level", to_string(s.level)},
        {"standard", "NIST SP 800-88"},
        {"started_at", s.started_at},
        {"finished_at", s.finished_at},
        {"completed", s.completed},
    };
    if (!s.pattern.empty()) sanitization["pattern"] = s.pattern;
    if (s.bytes_written) sanitization["bytes_written"] = s.bytes_written;
    if (!s.error.empty()) sanitization["error"] = s.error;

    json verification = {
        {"mode", v.mode},
        {"passed", v.passed()},
        {"samples", v.samples},
        {"sample_bytes", v.sample_bytes},
        {"bytes_checked", v.bytes_checked},
        {"mismatches", v.mismatches},
        {"scope", v.full ? "full" : "sampled"},
        // A string, because certificates carry no floats.
        {"coverage", coverage_percent(v.bytes_checked, v.target_bytes)},
    };
    // The seed is a 64-bit value; as a decimal string it survives JSON
    // parsers that only handle 53-bit integers. A full read-back has no seed.
    if (!v.full) verification["sample_seed"] = std::to_string(v.seed);
    if (v.skipped) verification["skipped_uniform_samples"] = v.skipped;
    if (v.inconclusive) verification["inconclusive"] = true;
    if (v.first_mismatch) verification["first_mismatch_offset"] = *v.first_mismatch;
    if (!v.error.empty()) verification["error"] = v.error;

    const bool success = s.completed && v.passed();
    json body = {
        {"schema", kCertificateSchema},
        {"certificate_id", uuid_v4()},
        {"issued_at", utc_now_iso8601()},
        {"result", success ? "sanitized" : "failed"},
        {"tool", {{"name", "purgemark"}, {"version", kToolVersion}}},
        {"device",
         {{"model", d.model},
          {"serial", d.serial},
          {"firmware", d.firmware},
          {"bus", to_string(d.bus)},
          {"media", d.rotational ? "hdd" : "ssd"},
          {"capacity_bytes", d.size_bytes}}},
        {"sanitization", sanitization},
        {"verification", verification},
    };
    if (d.hidden_area_unchecked) body["device"]["hidden_area_check"] = "incomplete";
    if (!in.operator_name.empty() || !in.organization.empty()) {
        body["operator"] = {{"name", in.operator_name}, {"organization", in.organization}};
    }
    escape_strings(body);
    return body;
}

Result<json> sign_certificate(json body, const SigningKey& key, Attestation attestation) {
    body.erase("signature");
    const auto pub = key.public_raw();
    body["signer"] = {
        {"algorithm", "Ed25519"},
        {"public_key", base64_encode(pub)},
        {"key_id", key_id(pub)},
        {"attestation", attestation_name(attestation)},
    };
    const auto canonical = canonicalize(body);
    if (!canonical) return Result<json>::fail("cannot canonicalize certificate: " + canonical.error());
    body["signature"] = base64_encode(key.sign(bytes_of(canonical.value())));
    return Result<json>::ok(std::move(body));
}

namespace {

CertificateCheck verify_unchecked(const json& cert, const std::optional<std::vector<std::uint8_t>>& trusted) {
    CertificateCheck c;
    auto fail = [&](std::string why) {
        c.error = std::move(why);
        return c;
    };

    if (!cert.is_object()) return fail("certificate is not a JSON object");
    if (cert.value("schema", "") != kCertificateSchema) return fail("unknown schema");
    if (!cert.contains("signature") || !cert["signature"].is_string()) return fail("missing signature");
    if (!cert.contains("signer") || !cert["signer"].is_object()) return fail("missing signer");

    const auto& signer = cert["signer"];
    if (signer.value("algorithm", "") != "Ed25519") return fail("unsupported signature algorithm");
    const auto pub = base64_decode(signer.value("public_key", ""));
    if (!pub || pub->size() != 32) return fail("malformed signer public key");
    c.key_id = key_id(pub.value());
    c.attestation = signer.value("attestation", "");
    if (signer.value("key_id", "") != c.key_id) return fail("signer key_id does not match its public key");

    const auto sig = base64_decode(cert["signature"].get<std::string>());
    if (!sig) return fail("malformed signature");

    json body = cert;
    body.erase("signature");
    const auto canonical = canonicalize(body);
    if (!canonical) return fail("cannot canonicalize: " + canonical.error());

    c.signature_valid = ed25519_verify(pub.value(), bytes_of(canonical.value()), sig.value());
    if (!c.signature_valid) return fail("signature does not match certificate contents");
    c.trusted = trusted && *trusted == pub.value();
    return c;
}

}  // namespace

Result<std::string> save_certificate(const json& cert, const std::string& dir) {
    using R = Result<std::string>;
    std::error_code ec;
    std::filesystem::create_directories(dir, ec);
    if (ec) return R::fail("cannot create " + dir + ": " + ec.message());

    const auto id = cert.find("certificate_id");
    if (id == cert.end() || !id->is_string()) return R::fail("certificate has no id");
    const std::string path = (std::filesystem::path(dir) / ("purgemark-" + id->get<std::string>() + ".json")).string();
    const std::string text = cert.dump(2) + "\n";

    // The certificate may be the only record of the erase: make sure it hits the disk.
    const int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0644);
    if (fd < 0) return R::fail("create " + path + ": " + std::strerror(errno));
    std::size_t done = 0;
    int err = 0;
    while (done < text.size()) {
        const ssize_t n = ::write(fd, text.data() + done, text.size() - done);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) {
            err = n < 0 ? errno : ENOSPC;
            break;
        }
        done += static_cast<std::size_t>(n);
    }
    if (err == 0 && ::fsync(fd) != 0) err = errno;
    if (::close(fd) != 0 && err == 0) err = errno;
    if (err != 0) {
        // A cut-off file would look like a certificate that fails to verify.
        ::unlink(path.c_str());
        return R::fail("write " + path + ": " + std::strerror(err));
    }
    return R::ok(path);
}

CertificateSave save_or_set_aside(const json& cert, const std::string& dir, const std::string& fallback_dir) {
    CertificateSave s;
    const auto saved = save_certificate(cert, dir);
    if (saved) {
        s.path = saved.value();
        return s;
    }
    s.error = saved.error();
    if (const auto aside = save_certificate(cert, fallback_dir)) s.path = aside.value();
    return s;
}

void retry_save(CertificateSave& save, const json& cert, const std::string& dir) {
    if (save.saved()) return;
    const auto saved = save_certificate(cert, dir);
    if (!saved) {
        save.error = saved.error();
        return;
    }
    std::error_code ec;
    if (!save.path.empty()) std::filesystem::remove(save.path, ec);
    save.path = saved.value();
    save.error.clear();
}

CertificateCheck verify_certificate(const json& cert, const std::optional<std::vector<std::uint8_t>>& trusted) {
    // Certificates are untrusted input; wrong field types must fail, not throw.
    try {
        return verify_unchecked(cert, trusted);
    } catch (const json::exception& e) {
        CertificateCheck c;
        c.error = std::string("malformed certificate: ") + e.what();
        return c;
    }
}

}  // namespace pm
