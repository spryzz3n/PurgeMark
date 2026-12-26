// Test only: prints a certificate with odd contents, validly signed with a fresh key.
// Anyone can do this, so verify-cert has to treat every field as untrusted input.
//
//   sign_test_cert wrong-type | newline | escape

#include <iostream>
#include <string>

#include "pm/certificate.hpp"
#include "pm/crypto.hpp"

int main(int argc, char** argv) {
    const std::string kind = argc > 1 ? argv[1] : "";
    pm::CertificateInput in;
    in.device.model = "Disk";
    in.device.serial = "S1";
    in.sanitization.completed = true;
    in.verification.samples = 1000;
    auto body = pm::make_certificate_body(in);
    body["result"] = "sanitized";

    const std::string fake = "trust     : signer matches the trusted key";
    if (kind == "wrong-type") body["verification"]["samples"] = "many";
    else if (kind == "newline") body["device"]["model"] = "Disk\n" + fake;
    // Moves the cursor up to the real trust line and writes over it.
    else if (kind == "escape") body["device"]["model"] = "Disk\x1b[2A\r\x1b[2K" + fake + "\x1b[2B\r";
    else {
        std::cerr << "usage: sign_test_cert wrong-type|newline|escape\n";
        return 2;
    }

    const auto cert = pm::sign_certificate(body, pm::SigningKey::generate(), pm::Attestation::OperatorKey);
    if (!cert) {
        std::cerr << cert.error() << "\n";
        return 1;
    }
    std::cout << cert->dump(2) << "\n";
    return 0;
}
