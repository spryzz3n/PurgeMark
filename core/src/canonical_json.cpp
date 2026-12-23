#include "pm/canonical_json.hpp"

#include <algorithm>
#include <cstdio>
#include <optional>
#include <set>
#include <utility>
#include <vector>

#include "pm/text.hpp"

namespace pm {

namespace {

constexpr std::int64_t kMaxSafeInteger = (std::int64_t{1} << 53) - 1;

// Decodes UTF-8 to UTF-16 code units; nullopt on malformed input.
std::optional<std::u16string> utf8_to_utf16(const std::string& s) {
    std::u16string out;
    for (std::size_t i = 0; i < s.size();) {
        const auto c = decode_utf8(s, i);
        if (!c) return std::nullopt;
        std::uint32_t cp = c->code_point;
        if (cp >= 0x10000) {
            cp -= 0x10000;
            out.push_back(static_cast<char16_t>(0xD800 + (cp >> 10)));
            out.push_back(static_cast<char16_t>(0xDC00 + (cp & 0x3FF)));
        } else {
            out.push_back(static_cast<char16_t>(cp));
        }
        i += c->length;
    }
    return out;
}

void write_string(const std::string& s, std::string& out) {
    out.push_back('"');
    for (const char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (static_cast<unsigned char>(c) < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof buf, "\\u%04x", static_cast<unsigned>(c));
                    out += buf;
                } else {
                    out.push_back(c);  // everything else, including non-ASCII UTF-8, verbatim
                }
        }
    }
    out.push_back('"');
}

Result<bool> write_value(const nlohmann::json& v, std::string& out) {
    using nlohmann::json;
    switch (v.type()) {
        case json::value_t::null: out += "null"; break;
        case json::value_t::boolean: out += v.get<bool>() ? "true" : "false"; break;
        case json::value_t::number_integer: {
            const auto n = v.get<std::int64_t>();
            if (n > kMaxSafeInteger || n < -kMaxSafeInteger) return Result<bool>::fail("integer outside ±2^53");
            out += std::to_string(n);
            break;
        }
        case json::value_t::number_unsigned: {
            const auto n = v.get<std::uint64_t>();
            if (n > static_cast<std::uint64_t>(kMaxSafeInteger)) return Result<bool>::fail("integer outside ±2^53");
            out += std::to_string(n);
            break;
        }
        case json::value_t::number_float: return Result<bool>::fail("floating-point numbers are not allowed");
        case json::value_t::string: {
            const auto& s = v.get_ref<const std::string&>();
            if (!is_valid_utf8(s)) return Result<bool>::fail("string is not valid UTF-8");
            write_string(s, out);
            break;
        }
        case json::value_t::array: {
            out.push_back('[');
            bool first = true;
            for (const auto& item : v) {
                if (!first) out.push_back(',');
                first = false;
                if (auto r = write_value(item, out); !r) return r;
            }
            out.push_back(']');
            break;
        }
        case json::value_t::object: {
            std::vector<std::pair<std::u16string, const std::string*>> keys;
            for (auto it = v.begin(); it != v.end(); ++it) {
                auto k16 = utf8_to_utf16(it.key());
                if (!k16) return Result<bool>::fail("object key is not valid UTF-8");
                keys.emplace_back(std::move(*k16), &it.key());
            }
            std::sort(keys.begin(), keys.end(), [](const auto& a, const auto& b) { return a.first < b.first; });
            out.push_back('{');
            bool first = true;
            for (const auto& [k16, key] : keys) {
                if (!first) out.push_back(',');
                first = false;
                write_string(*key, out);
                out.push_back(':');
                if (auto r = write_value(v.at(*key), out); !r) return r;
            }
            out.push_back('}');
            break;
        }
        case json::value_t::binary:
        case json::value_t::discarded: return Result<bool>::fail("unsupported JSON value");
    }
    return Result<bool>::ok(true);
}

}  // namespace

Result<nlohmann::json> parse_strict(std::string_view text) {
    using nlohmann::json;
    std::vector<std::set<std::string>> keys;  // one set per open object
    std::string problem;
    const json::parser_callback_t check = [&](int, json::parse_event_t event, json& parsed) {
        if (!problem.empty()) return true;
        switch (event) {
            case json::parse_event_t::object_start: keys.emplace_back(); break;
            case json::parse_event_t::object_end:
                if (!keys.empty()) keys.pop_back();
                break;
            case json::parse_event_t::key:
                if (!keys.empty() && !keys.back().insert(parsed.get<std::string>()).second)
                    problem = "duplicate key \"" + parsed.get<std::string>() + "\"";
                break;
            case json::parse_event_t::value:
                if (parsed.is_number_float()) problem = "numbers must be whole, with no decimal point or exponent";
                break;
            default: break;
        }
        return true;
    };
    auto value = json::parse(text.begin(), text.end(), check, /*allow_exceptions=*/false);
    if (value.is_discarded()) return Result<json>::fail("not valid JSON");
    if (!problem.empty()) return Result<json>::fail(problem);
    return Result<json>::ok(std::move(value));
}

Result<std::string> canonicalize(const nlohmann::json& value) {
    std::string out;
    if (auto r = write_value(value, out); !r) return Result<std::string>::fail(r.error());
    return Result<std::string>::ok(std::move(out));
}

}  // namespace pm
