// `pmark keygen` and `pmark verify-cert`.

#include <cstdint>
#include <fstream>
#include <iostream>
#include <iterator>
#include <optional>
#include <sstream>
#include <string>

#include <nlohmann/json.hpp>

#include "common.hpp"
#include "pm/canonical_json.hpp"
#include "pm/certificate.hpp"
#include "pm/text.hpp"

namespace pmcli {

int cmd_keygen(const std::vector<std::string_view>& argv) {
    if (argv.size() != 1) {
        std::cerr << "usage: pmark keygen PREFIX   (writes PREFIX.key and PREFIX.pub)\n";
        return 2;
    }
    const std::string prefix(argv[0]);
    const auto key = pm::SigningKey::generate();
    if (auto r = key.save_pem(prefix + ".key", prefix + ".pub"); !r) {
        std::cerr << "pmark: " << r.error() << "\n";
        return 1;
    }
    std::cout << "private key: " << prefix << ".key (keep offline; mode 0600)\n"
              << "public key : " << prefix << ".pub (give to verifiers)\n"
              << "key id     : " << pm::key_id(key.public_raw()) << "\n";
    return 0;
}

int cmd_verify_cert(const std::vector<std::string_view>& argv) {
    const auto parsed = parse_args(argv, {"trusted-key"}, {"allow-untrusted"});
    const bool both = parsed && parsed->options.count("trusted-key") && parsed->has("allow-untrusted");
    if (!parsed || parsed->positional.size() != 1 || both) {
        if (!parsed) std::cerr << "pmark: " << parsed.error() << "\n";
        if (both) std::cerr << "pmark: --trusted-key and --allow-untrusted can't be used together\n";
        std::cerr << "usage: pmark verify-cert CERT.json (--trusted-key PUBLIC.pem | --allow-untrusted)\n"
                     "exit status 0 only if the signature is valid, the signer matches the trusted key,\n"
                     "and the certificate reports success. --allow-untrusted accepts any signer, which\n"
                     "proves nothing about who made the certificate.\n";
        return 2;
    }
    const Args& args = parsed.value();
    const bool allow_untrusted = args.has("allow-untrusted");

    std::optional<std::vector<std::uint8_t>> trusted;
    if (args.options.count("trusted-key")) {
        auto pub = pm::load_public_pem(args.get("trusted-key"));
        if (!pub) {
            std::cerr << "pmark: " << pub.error() << "\n";
            return 1;
        }
        trusted = pub.value();
    }

    std::ifstream in(args.positional[0]);
    if (!in) {
        std::cerr << "pmark: cannot read " << args.positional[0] << "\n";
        return 1;
    }
    const std::string text((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    const auto parsed_cert = pm::parse_strict(text);
    if (!parsed_cert) {
        std::cerr << "pmark: " << parsed_cert.error() << "\n";
        return 1;
    }
    const auto& cert = parsed_cert.value();

    const auto check = pm::verify_certificate(cert, trusted);
    if (!check.signature_valid) {
        std::cout << "signature : INVALID, " << check.error << "\n";
        return 1;
    }
    // Anyone can sign a certificate, so read every field before printing any of it:
    // a field of the wrong type makes it malformed, and text is escaped so it can't
    // start a new line or move the cursor (and so fake the trust line).
    std::ostringstream details;
    std::string result;
    try {
        const auto section = [&](const char* name) {
            const auto it = cert.find(name);
            return it != cert.end() && it->is_object() ? *it : nlohmann::json::object();
        };
        const auto shown = [](const nlohmann::json& obj, const char* key, const char* fallback = "") {
            return pm::escape_control(obj.value(key, std::string(fallback)));
        };
        const auto dev = section("device");
        const auto san = section("sanitization");
        const auto ver = section("verification");
        result = cert.value("result", std::string());
        // Certificates from before 0.4 have no scope; they were always sampled.
        std::string checked = ver.value("scope", std::string()) == "full"
                                  ? std::string("whole disk read back")
                                  : std::to_string(ver.value("samples", std::uint64_t{0})) + " samples";
        if (const std::string coverage = shown(ver, "coverage"); !coverage.empty()) checked += ", " + coverage + " of the disk";
        details << "result    : " << shown(cert, "result", "?") << "\n"
                << "device    : " << shown(dev, "model") << ", serial " << shown(dev, "serial") << "\n"
                << (dev.value("hidden_area_check", std::string()) == "incomplete"
                        ? "warning   : hidden-area check was incomplete; the drive may hold sectors the erase never saw\n"
                        : "")
                << "method    : " << shown(san, "method_name") << " (NIST " << shown(san, "nist_level") << ")\n"
                << "verified  : " << (ver.value("passed", false) ? "yes" : "no") << ", " << checked << "\n"
                << "issued at : " << shown(cert, "issued_at") << "\n";
    } catch (const nlohmann::json::exception& e) {
        std::cout << "signature : valid, but the certificate is malformed: " << e.what() << "\n";
        return 1;
    }

    std::cout << "signature : valid\n";
    std::cout << "signer    : key " << check.key_id << " (" << pm::escape_control(check.attestation) << ")\n";
    if (!trusted && allow_untrusted) std::cout << "trust     : not checked (--allow-untrusted); anyone could have signed it\n";
    else if (!trusted) std::cout << "trust     : NOT CHECKED, pass --trusted-key to confirm who signed it, or --allow-untrusted\n";
    else if (check.trusted) std::cout << "trust     : signer matches the trusted key\n";
    else std::cout << "trust     : NOT TRUSTED, signer differs from the trusted key\n";
    std::cout << details.str();

    // Without a trusted key, a valid signature only proves the file is intact, so it isn't a pass.
    const bool signer_ok = trusted ? check.trusted : allow_untrusted;
    const bool ok = signer_ok && result == "sanitized";
    return ok ? 0 : 1;
}

}  // namespace pmcli
