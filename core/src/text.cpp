#include "pm/text.hpp"

namespace pm {

std::optional<Utf8Char> decode_utf8(std::string_view s, std::size_t pos) {
    if (pos >= s.size()) return std::nullopt;
    const auto b0 = static_cast<unsigned char>(s[pos]);
    Utf8Char c;
    if (b0 < 0x80) c = {b0, 1};
    else if ((b0 & 0xE0) == 0xC0) c = {b0 & 0x1FU, 2};
    else if ((b0 & 0xF0) == 0xE0) c = {b0 & 0x0FU, 3};
    else if ((b0 & 0xF8) == 0xF0) c = {b0 & 0x07U, 4};
    else return std::nullopt;
    if (c.length > s.size() - pos) return std::nullopt;
    for (std::size_t k = 1; k < c.length; ++k) {
        const auto b = static_cast<unsigned char>(s[pos + k]);
        if ((b & 0xC0) != 0x80) return std::nullopt;
        c.code_point = (c.code_point << 6) | (b & 0x3FU);
    }
    static constexpr std::uint32_t min_for_len[] = {0, 0, 0x80, 0x800, 0x10000};
    if (c.code_point < min_for_len[c.length] || c.code_point > 0x10FFFF ||
        (c.code_point >= 0xD800 && c.code_point <= 0xDFFF)) {
        return std::nullopt;
    }
    return c;
}

bool is_valid_utf8(std::string_view s) {
    for (std::size_t i = 0; i < s.size();) {
        const auto c = decode_utf8(s, i);
        if (!c) return false;
        i += c->length;
    }
    return true;
}

std::string escape_invalid_utf8(std::string_view s) {
    static constexpr char digits[] = "0123456789ABCDEF";
    std::string out;
    out.reserve(s.size());
    for (std::size_t i = 0; i < s.size();) {
        if (const auto c = decode_utf8(s, i)) {
            out.append(s.substr(i, c->length));
            i += c->length;
            continue;
        }
        const auto b = static_cast<unsigned char>(s[i++]);
        out += "\\x";
        out.push_back(digits[b >> 4]);
        out.push_back(digits[b & 0xF]);
    }
    return out;
}

std::string escape_control(std::string_view s) {
    static constexpr char digits[] = "0123456789ABCDEF";
    std::string out;
    out.reserve(s.size());
    for (std::size_t i = 0; i < s.size();) {
        const auto c = decode_utf8(s, i);
        const std::uint32_t cp = c ? c->code_point : static_cast<unsigned char>(s[i]);
        if (!c || cp < 0x20 || cp == 0x7F) {
            out += "\\x";
            out.push_back(digits[(cp >> 4) & 0xF]);
            out.push_back(digits[cp & 0xF]);
            ++i;
            continue;
        }
        const bool layout = (cp >= 0x80 && cp <= 0x9F) || cp == 0x061C || cp == 0x200E || cp == 0x200F ||
                            (cp >= 0x202A && cp <= 0x202E) || (cp >= 0x2066 && cp <= 0x2069);
        if (layout) {
            out += "\\u";
            for (int shift = 12; shift >= 0; shift -= 4) out.push_back(digits[(cp >> shift) & 0xF]);
        } else {
            out.append(s.substr(i, c->length));
        }
        i += c->length;
    }
    return out;
}

}  // namespace pm
