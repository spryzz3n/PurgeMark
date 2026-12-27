// Certificates come from whoever hands one over, so every byte is untrusted.
#include <cstddef>
#include <cstdint>
#include <string_view>
#include "pm/canonical_json.hpp"
#include "pm/certificate.hpp"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    const auto parsed = pm::parse_strict(std::string_view(reinterpret_cast<const char*>(data), size));
    if (!parsed) return 0;
    (void)pm::canonicalize(parsed.value());
    (void)pm::verify_certificate(parsed.value(), std::nullopt);
    return 0;
}
