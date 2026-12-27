// Small parsers and escapers that see text from certificates, drives, the
// command line or a QR code.
#include <cstddef>
#include <cstdint>
#include <string_view>
#include "pm/android_record.hpp"
#include "pm/crypto.hpp"
#include "pm/methods.hpp"
#include "pm/text.hpp"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    const std::string_view s(reinterpret_cast<const char*>(data), size);
    (void)pm::is_valid_utf8(s);
    for (std::size_t pos = 0; pos < s.size();) {
        const auto c = pm::decode_utf8(s, pos);
        pos += c ? c->length : 1;
    }
    // Escaped text must be plain printable text that is valid UTF-8.
    const auto shown = pm::escape_control(pm::escape_invalid_utf8(s));
    if (!pm::is_valid_utf8(shown)) __builtin_trap();
    for (const char ch : shown) {
        const auto c = static_cast<unsigned char>(ch);
        if (c < 0x20 || c == 0x7f) __builtin_trap();
    }
    if (const auto bytes = pm::base64_decode(s)) {
        if (pm::base64_decode(pm::base64_encode(bytes.value())).value() != bytes.value()) __builtin_trap();
    }
    if (const auto bytes = pm::base64url_decode(s)) {
        if (pm::base64url_decode(pm::base64url_encode(bytes.value())).value() != bytes.value()) __builtin_trap();
    }
    (void)pm::parse_challenge_payload(s);
    (void)pm::method_from_id(std::string(s));
    return 0;
}
