#include "sensibility/json.hpp"

#include <charconv>
#include <cmath>
#include <cstdlib>
#include <fstream>
#include <iomanip>
#include <sstream>
#include <stdexcept>

namespace sensibility {

bool JsonValue::as_bool() const {
    if (const auto* p = std::get_if<bool>(&value)) return *p;
    throw std::runtime_error("JSON value is not a boolean");
}

int64_t JsonValue::as_int() const {
    if (const auto* p = std::get_if<int64_t>(&value)) return *p;
    throw std::runtime_error("JSON value is not an integer");
}

double JsonValue::as_double() const {
    if (const auto* p = std::get_if<double>(&value)) return *p;
    if (const auto* i = std::get_if<int64_t>(&value)) return static_cast<double>(*i);
    throw std::runtime_error("JSON value is not a number");
}

const std::string& JsonValue::as_string() const {
    if (const auto* p = std::get_if<std::string>(&value)) return *p;
    throw std::runtime_error("JSON value is not a string");
}

const JsonArray& JsonValue::as_array() const {
    if (const auto* p = std::get_if<JsonArray>(&value)) return *p;
    throw std::runtime_error("JSON value is not an array");
}

const JsonObject& JsonValue::as_object() const {
    if (const auto* p = std::get_if<JsonObject>(&value)) return *p;
    throw std::runtime_error("JSON value is not an object");
}

const JsonValue* JsonValue::find(std::string_view key) const {
    const auto* obj = std::get_if<JsonObject>(&value);
    if (!obj) return nullptr;
    for (const auto& [k, v] : *obj) {
        if (k == key) return &v;
    }
    return nullptr;
}

namespace {

class Parser {
public:
    explicit Parser(std::string_view src) : src_(src) {
        if (src_.size() >= 3 &&
            static_cast<uint8_t>(src_[0]) == 0xEF &&
            static_cast<uint8_t>(src_[1]) == 0xBB &&
            static_cast<uint8_t>(src_[2]) == 0xBF) {
            pos_ = 3;
        }
    }

    JsonValue parse_root() {
        skip_ws();
        JsonValue val = parse_value();
        skip_ws();
        if (pos_ != src_.size()) {
            throw std::runtime_error("Unexpected trailing characters in JSON");
        }
        return val;
    }

private:
    void skip_ws() {
        while (pos_ < src_.size()) {
            const char c = src_[pos_];
            if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
                ++pos_;
            } else {
                break;
            }
        }
    }

    char peek() const {
        if (pos_ >= src_.size()) throw std::runtime_error("Unexpected end of JSON");
        return src_[pos_];
    }

    char get() {
        char c = peek();
        ++pos_;
        return c;
    }

    JsonValue parse_value() {
        skip_ws();
        const char c = peek();
        if (c == '"') return JsonValue(parse_string());
        if (c == '{') return parse_object();
        if (c == '[') return parse_array();
        if (c == 't') {
            expect("true");
            return JsonValue(true);
        }
        if (c == 'f') {
            expect("false");
            return JsonValue(false);
        }
        if (c == 'n') {
            expect("null");
            return JsonValue(nullptr);
        }
        if (c == '-' || (c >= '0' && c <= '9')) {
            return parse_number();
        }
        throw std::runtime_error("Invalid token in JSON");
    }

    void expect(std::string_view lit) {
        if (src_.substr(pos_, lit.size()) != lit) {
            throw std::runtime_error("Invalid literal in JSON");
        }
        pos_ += lit.size();
    }

    std::string parse_string() {
        if (get() != '"') throw std::runtime_error("Expected '\"'");
        std::string out;
        while (pos_ < src_.size()) {
            const char c = get();
            if (c == '"') return out;
            if (c == '\\') {
                const char esc = get();
                switch (esc) {
                    case '"': out.push_back('"'); break;
                    case '\\': out.push_back('\\'); break;
                    case '/': out.push_back('/'); break;
                    case 'b': out.push_back('\b'); break;
                    case 'f': out.push_back('\f'); break;
                    case 'n': out.push_back('\n'); break;
                    case 'r': out.push_back('\r'); break;
                    case 't': out.push_back('\t'); break;
                    case 'u': {
                        if (pos_ + 4 > src_.size()) throw std::runtime_error("Incomplete \\u escape");
                        uint32_t code = 0;
                        for (int i = 0; i < 4; ++i) {
                            const char h = get();
                            code <<= 4;
                            if (h >= '0' && h <= '9') code |= static_cast<uint32_t>(h - '0');
                            else if (h >= 'a' && h <= 'f') code |= static_cast<uint32_t>(h - 'a' + 10);
                            else if (h >= 'A' && h <= 'F') code |= static_cast<uint32_t>(h - 'A' + 10);
                            else throw std::runtime_error("Invalid hex in \\u escape");
                        }
                        if (code <= 0x7F) {
                            out.push_back(static_cast<char>(code));
                        } else if (code <= 0x7FF) {
                            out.push_back(static_cast<char>(0xC0 | (code >> 6)));
                            out.push_back(static_cast<char>(0x80 | (code & 0x3F)));
                        } else {
                            out.push_back(static_cast<char>(0xE0 | (code >> 12)));
                            out.push_back(static_cast<char>(0x80 | ((code >> 6) & 0x3F)));
                            out.push_back(static_cast<char>(0x80 | (code & 0x3F)));
                        }
                        break;
                    }
                    default:
                        throw std::runtime_error("Unsupported escape sequence in JSON");
                }
            } else {
                out.push_back(c);
            }
        }
        throw std::runtime_error("Unterminated JSON string");
    }

    JsonValue parse_number() {
        const size_t start = pos_;
        bool is_float = false;
        if (src_[pos_] == '-') ++pos_;
        while (pos_ < src_.size() && src_[pos_] >= '0' && src_[pos_] <= '9') ++pos_;
        if (pos_ < src_.size() && src_[pos_] == '.') {
            is_float = true;
            ++pos_;
            while (pos_ < src_.size() && src_[pos_] >= '0' && src_[pos_] <= '9') ++pos_;
        }
        if (pos_ < src_.size() && (src_[pos_] == 'e' || src_[pos_] == 'E')) {
            is_float = true;
            ++pos_;
            if (pos_ < src_.size() && (src_[pos_] == '+' || src_[pos_] == '-')) ++pos_;
            while (pos_ < src_.size() && src_[pos_] >= '0' && src_[pos_] <= '9') ++pos_;
        }
        const std::string token(src_.substr(start, pos_ - start));
        if (!is_float) {
            int64_t v = 0;
            const auto res = std::from_chars(token.data(), token.data() + token.size(), v);
            if (res.ec == std::errc{} && res.ptr == token.data() + token.size()) {
                return JsonValue(v);
            }
        }
        char* end_ptr = nullptr;
        const double dv = std::strtod(token.c_str(), &end_ptr);
        if (!end_ptr || end_ptr != token.c_str() + token.size() || !std::isfinite(dv)) {
            throw std::runtime_error("Invalid numeric literal in JSON: " + token);
        }
        return JsonValue(dv);
    }

    JsonValue parse_array() {
        get(); // '['
        JsonArray arr;
        skip_ws();
        if (peek() == ']') {
            get();
            return JsonValue(std::move(arr));
        }
        while (true) {
            arr.push_back(parse_value());
            skip_ws();
            const char c = get();
            if (c == ']') break;
            if (c != ',') throw std::runtime_error("Expected ',' or ']' in JSON array");
        }
        return JsonValue(std::move(arr));
    }

    JsonValue parse_object() {
        get(); // '{'
        JsonObject obj;
        skip_ws();
        if (peek() == '}') {
            get();
            return JsonValue(std::move(obj));
        }
        while (true) {
            skip_ws();
            std::string key = parse_string();
            skip_ws();
            if (get() != ':') throw std::runtime_error("Expected ':' in JSON object");
            JsonValue val = parse_value();
            obj.emplace_back(std::move(key), std::move(val));
            skip_ws();
            const char c = get();
            if (c == '}') break;
            if (c != ',') throw std::runtime_error("Expected ',' or '}' in JSON object");
        }
        return JsonValue(std::move(obj));
    }

    std::string_view src_;
    size_t pos_ = 0;
};

void escape_json_string(std::ostringstream& os, std::string_view s) {
    os << '"';
    for (unsigned char c : s) {
        switch (c) {
            case '"': os << "\\\""; break;
            case '\\': os << "\\\\"; break;
            case '\b': os << "\\b"; break;
            case '\f': os << "\\f"; break;
            case '\n': os << "\\n"; break;
            case '\r': os << "\\r"; break;
            case '\t': os << "\\t"; break;
            default:
                if (c < 0x20) {
                    os << "\\u00"
                       << "0123456789abcdef"[(c >> 4) & 0xF]
                       << "0123456789abcdef"[c & 0xF];
                } else {
                    os << static_cast<char>(c);
                }
                break;
        }
    }
    os << '"';
}

void dump_impl(std::ostringstream& os, const JsonValue& v, int indent, int depth) {
    const auto pad = [&](int d) {
        if (indent > 0) os << std::string(static_cast<size_t>(d * indent), ' ');
    };
    if (v.is_null()) {
        os << "null";
    } else if (v.is_bool()) {
        os << (v.as_bool() ? "true" : "false");
    } else if (v.is_int()) {
        os << v.as_int();
    } else if (v.is_number()) {
        std::ostringstream num;
        num << std::setprecision(17) << v.as_double();
        os << num.str();
    } else if (v.is_string()) {
        escape_json_string(os, v.as_string());
    } else if (v.is_array()) {
        const auto& arr = v.as_array();
        if (arr.empty()) {
            os << "[]";
            return;
        }
        os << '[';
        if (indent > 0) os << '\n';
        for (size_t i = 0; i < arr.size(); ++i) {
            pad(depth + 1);
            dump_impl(os, arr[i], indent, depth + 1);
            if (i + 1 < arr.size()) os << ',';
            if (indent > 0) os << '\n';
        }
        pad(depth);
        os << ']';
    } else if (v.is_object()) {
        const auto& obj = v.as_object();
        if (obj.empty()) {
            os << "{}";
            return;
        }
        os << '{';
        if (indent > 0) os << '\n';
        for (size_t i = 0; i < obj.size(); ++i) {
            pad(depth + 1);
            escape_json_string(os, obj[i].first);
            os << (indent > 0 ? ": " : ":");
            dump_impl(os, obj[i].second, indent, depth + 1);
            if (i + 1 < obj.size()) os << ',';
            if (indent > 0) os << '\n';
        }
        pad(depth);
        os << '}';
    }
}

} // namespace

JsonValue JsonValue::parse(std::string_view text) {
    return Parser(text).parse_root();
}

JsonValue JsonValue::parse_file(const std::filesystem::path& path) {
    std::ifstream file(path, std::ios::binary);
    if (!file) {
        throw std::runtime_error("Unable to open JSON file: " + path.string());
    }
    std::string content((std::istreambuf_iterator<char>(file)), std::istreambuf_iterator<char>());
    return parse(content);
}

std::string JsonValue::dump(int indent) const {
    std::ostringstream os;
    dump_impl(os, *this, indent, 0);
    return os.str();
}

} // namespace sensibility
