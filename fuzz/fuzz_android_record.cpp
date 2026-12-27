// An Android record as `pmark android verify` reads it: JSON from the phone.
#include <cstddef>
#include <cstdint>
#include <string_view>
#include "pm/android_record.hpp"
#include "pm/canonical_json.hpp"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    const auto parsed = pm::parse_strict(std::string_view(reinterpret_cast<const char*>(data), size));
    if (!parsed) return 0;
    (void)pm::check_android_record(parsed.value(), std::nullopt, std::nullopt);
    return 0;
}
