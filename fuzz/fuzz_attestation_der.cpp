// The input is one DER certificate, used as the leaf of an otherwise fixed record.
// This reaches the X.509 parsing and the attestation extension reader directly,
// which a JSON-level fuzzer rarely gets to through the base64. Seed it with the
// certificates in tests/data/android.
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>
#include <nlohmann/json.hpp>
#include "pm/android_record.hpp"
#include "pm/crypto.hpp"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    const auto der = pm::base64_encode(std::span<const std::uint8_t>(data, size));
    const std::vector<std::uint8_t> challenge(pm::kChallengeSize, 0x5a);
    nlohmann::json record = {
        {"schema", pm::kAndroidRecordSchema},
        {"challenge", {{"source", "station"}, {"value", pm::base64url_encode(challenge)}}},
        {"key", {{"security_level", "tee"}, {"attestation_chain", {der, der}}}},
        {"signature", "AAAA"},
    };
    (void)pm::check_android_record(record, challenge, std::nullopt);
    return 0;
}
