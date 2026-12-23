#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace pm {

struct Utf8Char {
    std::uint32_t code_point = 0;
    std::size_t length = 0;  // in bytes
};

// Decodes the character starting at s[pos]; nullopt if the bytes there aren't
// well-formed UTF-8 (stray or missing continuation bytes, overlongs, surrogates,
// out-of-range code points).
std::optional<Utf8Char> decode_utf8(std::string_view s, std::size_t pos);

bool is_valid_utf8(std::string_view s);

// Turns each byte that isn't part of well-formed UTF-8 into the four characters
// \xNN and leaves the rest alone. Certificates can only hold valid UTF-8, and
// unlike U+FFFD this keeps the value and can be typed to confirm a serial.
std::string escape_invalid_utf8(std::string_view s);

}  // namespace pm
