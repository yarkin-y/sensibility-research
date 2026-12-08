#include "sensibility/bplist.hpp"

#include <cstring>
#include <fstream>
#include <stdexcept>
#include <string>
#include <vector>

namespace sensibility::logicx {

namespace {

uint64_t read_be_uint(const uint8_t* p, uint8_t nbytes) {
    uint64_t v = 0;
    for (uint8_t i = 0; i < nbytes; ++i) {
        v = (v << 8) | p[i];
    }
    return v;
}

std::string utf16be_to_utf8(const uint8_t* p, size_t code_units) {
    std::string out;
    out.reserve(code_units);
    for (size_t i = 0; i < code_units; ++i) {
        uint32_t cp = (static_cast<uint32_t>(p[i * 2]) << 8) | p[i * 2 + 1];
        if (cp >= 0xD800u && cp <= 0xDBFFu && i + 1 < code_units) {
            const uint32_t lo = (static_cast<uint32_t>(p[(i + 1) * 2]) << 8) | p[(i + 1) * 2 + 1];
            if (lo >= 0xDC00u && lo <= 0xDFFFu) {
                cp = 0x10000u + (((cp - 0xD800u) << 10) | (lo - 0xDC00u));
                ++i;
            }
        }
        if (cp <= 0x7Fu) {
            out.push_back(static_cast<char>(cp));
        } else if (cp <= 0x7FFu) {
            out.push_back(static_cast<char>(0xC0u | (cp >> 6)));
            out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
        } else if (cp <= 0xFFFFu) {
            out.push_back(static_cast<char>(0xE0u | (cp >> 12)));
            out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
            out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
        } else {
            out.push_back(static_cast<char>(0xF0u | (cp >> 18)));
            out.push_back(static_cast<char>(0x80u | ((cp >> 12) & 0x3Fu)));
            out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
            out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
        }
    }
    return out;
}

class BplistReader {
public:
    explicit BplistReader(std::span<const uint8_t> bytes) : bytes_(bytes) {
        if (bytes_.size() < 40 || std::memcmp(bytes_.data(), "bplist00", 8) != 0) {
            throw std::runtime_error("Expected bplist00 binary plist header");
        }
        const uint8_t* trailer = bytes_.data() + bytes_.size() - 32;
        offset_int_size_ = trailer[6];
        object_ref_size_ = trailer[7];
        num_objects_ = read_be_uint(trailer + 8, 8);
        top_object_ = read_be_uint(trailer + 16, 8);
        offset_table_off_ = read_be_uint(trailer + 24, 8);

        auto valid_sz = [](uint8_t s) { return s == 1 || s == 2 || s == 4 || s == 8; };
        if (!valid_sz(offset_int_size_) || !valid_sz(object_ref_size_)) {
            throw std::runtime_error("Invalid bplist00 integer/ref sizes");
        }
        const uint64_t body_end = bytes_.size() - 32;
        if (offset_table_off_ < 8 ||
            num_objects_ == 0 ||
            num_objects_ > (body_end - offset_table_off_) / offset_int_size_ ||
            top_object_ >= num_objects_) {
            throw std::runtime_error("Corrupt bplist00 offset table bounds");
        }
    }

    JsonValue decode_root() {
        return decode_object(top_object_, 0);
    }

private:
    uint64_t read_offset(uint64_t obj_idx) const {
        if (obj_idx >= num_objects_) {
            throw std::runtime_error("bplist00 object index out of range");
        }
        const size_t pos = static_cast<size_t>(offset_table_off_ + obj_idx * offset_int_size_);
        return read_be_uint(bytes_.data() + pos, offset_int_size_);
    }

    uint64_t read_ref(size_t pos) const {
        if (pos + object_ref_size_ > offset_table_off_) {
            throw std::runtime_error("bplist00 object ref out of bounds");
        }
        return read_be_uint(bytes_.data() + pos, object_ref_size_);
    }

    uint64_t read_length(uint8_t low_nibble, size_t& cursor) const {
        if (low_nibble != 0x0Fu) {
            return low_nibble;
        }
        if (cursor >= offset_table_off_) {
            throw std::runtime_error("bplist00 extended length truncated");
        }
        const uint8_t marker = bytes_[cursor++];
        if ((marker & 0xF0u) != 0x10u) {
            throw std::runtime_error("Expected integer marker for bplist00 extended length");
        }
        const uint8_t nbytes = static_cast<uint8_t>(1u << (marker & 0x0Fu));
        if (nbytes > 8 || cursor + nbytes > offset_table_off_) {
            throw std::runtime_error("Invalid bplist00 extended length integer");
        }
        const uint64_t len = read_be_uint(bytes_.data() + cursor, nbytes);
        cursor += nbytes;
        return len;
    }

    JsonValue decode_object(uint64_t obj_idx, int depth) {
        if (depth > 32) {
            throw std::runtime_error("bplist00 recursion depth exceeded 32");
        }
        const uint64_t off64 = read_offset(obj_idx);
        if (off64 < 8 || off64 >= offset_table_off_) {
            throw std::runtime_error("bplist00 object offset out of range");
        }
        size_t pos = static_cast<size_t>(off64);
        const uint8_t marker = bytes_[pos++];
        const uint8_t kind = marker & 0xF0u;
        const uint8_t info = marker & 0x0Fu;

        if (kind == 0x00u) {
            if (info == 0x08u) return JsonValue(false);
            if (info == 0x09u) return JsonValue(true);
            return JsonValue(nullptr);
        }
        if (kind == 0x10u) {
            if (info > 3) return JsonValue(nullptr);
            const uint8_t nbytes = static_cast<uint8_t>(1u << info);
            if (pos + nbytes > offset_table_off_) {
                throw std::runtime_error("bplist00 integer truncated");
            }
            const uint64_t u = read_be_uint(bytes_.data() + pos, nbytes);
            return JsonValue(static_cast<int64_t>(u));
        }
        if (kind == 0x20u) {
            if (info == 2 && pos + 4 <= offset_table_off_) {
                const uint32_t bits = static_cast<uint32_t>(read_be_uint(bytes_.data() + pos, 4));
                float f = 0.0f;
                std::memcpy(&f, &bits, 4);
                return JsonValue(static_cast<double>(f));
            }
            if (info == 3 && pos + 8 <= offset_table_off_) {
                const uint64_t bits = read_be_uint(bytes_.data() + pos, 8);
                double d = 0.0;
                std::memcpy(&d, &bits, 8);
                return JsonValue(d);
            }
            return JsonValue(nullptr);
        }
        if (kind == 0x30u || kind == 0x80u) {
            return JsonValue(nullptr); // Date or UID
        }
        if (kind == 0x40u) {
            const uint64_t len = read_length(info, pos);
            if (len > offset_table_off_ - pos) {
                throw std::runtime_error("bplist00 data blob truncated");
            }
            return JsonValue(std::string("<data:") + std::to_string(len) + " bytes>");
        }
        if (kind == 0x50u) {
            const uint64_t len = read_length(info, pos);
            if (len > offset_table_off_ - pos) {
                throw std::runtime_error("bplist00 ASCII string truncated");
            }
            return JsonValue(std::string(reinterpret_cast<const char*>(bytes_.data() + pos),
                                         static_cast<size_t>(len)));
        }
        if (kind == 0x60u) {
            const uint64_t units = read_length(info, pos);
            if (units > (offset_table_off_ - pos) / 2u) {
                throw std::runtime_error("bplist00 UTF-16 string truncated");
            }
            return JsonValue(utf16be_to_utf8(bytes_.data() + pos, static_cast<size_t>(units)));
        }
        if (kind == 0xA0u || kind == 0xC0u) {
            const uint64_t count = read_length(info, pos);
            if (count > (offset_table_off_ - pos) / object_ref_size_) {
                throw std::runtime_error("bplist00 array truncated");
            }
            JsonArray arr;
            arr.reserve(static_cast<size_t>(count));
            for (uint64_t i = 0; i < count; ++i) {
                const uint64_t ref = read_ref(pos + static_cast<size_t>(i * object_ref_size_));
                arr.push_back(decode_object(ref, depth + 1));
            }
            return JsonValue(std::move(arr));
        }
        if (kind == 0xD0u) {
            const uint64_t count = read_length(info, pos);
            if (count > (offset_table_off_ - pos) / (2u * object_ref_size_)) {
                throw std::runtime_error("bplist00 dictionary truncated");
            }
            JsonObject obj;
            obj.reserve(static_cast<size_t>(count));
            const size_t vals_base = pos + static_cast<size_t>(count * object_ref_size_);
            for (uint64_t i = 0; i < count; ++i) {
                const uint64_t kref = read_ref(pos + static_cast<size_t>(i * object_ref_size_));
                const uint64_t vref = read_ref(vals_base + static_cast<size_t>(i * object_ref_size_));
                const auto k = decode_object(kref, depth + 1);
                auto v = decode_object(vref, depth + 1);
                if (k.is_string()) {
                    obj.emplace_back(k.as_string(), std::move(v));
                }
            }
            return JsonValue(std::move(obj));
        }
        return JsonValue(nullptr);
    }

    std::span<const uint8_t> bytes_;
    uint8_t offset_int_size_ = 0;
    uint8_t object_ref_size_ = 0;
    uint64_t num_objects_ = 0;
    uint64_t top_object_ = 0;
    uint64_t offset_table_off_ = 0;
};

} // namespace

JsonValue parse_bplist(std::span<const uint8_t> bytes) {
    return BplistReader(bytes).decode_root();
}

JsonValue parse_bplist_file(const std::filesystem::path& path) {
    std::ifstream file(path, std::ios::binary | std::ios::ate);
    if (!file) {
        throw std::runtime_error("Cannot open bplist file: " + path.string());
    }
    const auto sz = static_cast<size_t>(file.tellg());
    file.seekg(0, std::ios::beg);
    std::vector<uint8_t> raw(sz);
    if (sz > 0 && !file.read(reinterpret_cast<char*>(raw.data()), static_cast<std::streamsize>(sz))) {
        throw std::runtime_error("Failed reading bplist file: " + path.string());
    }
    return parse_bplist(raw);
}

} // namespace sensibility::logicx
