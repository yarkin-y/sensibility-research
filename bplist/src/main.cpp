#include "sensibility/bplist.hpp"
#include "sensibility/json.hpp"

#include <array>
#include <bit>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <string>
#include <vector>

using namespace sensibility;

namespace {

int g_failures = 0;

void check(bool cond, const char* msg) {
    if (!cond) {
        std::cerr << "[FAIL] " << msg << "\n";
        ++g_failures;
    } else {
        std::cout << "[PASS] " << msg << "\n";
    }
}

// Build a synthetic Apple bplist00 binary buffer containing a dictionary with:
//   "SampleRate" -> 48000 (int)
//   "BeatsPerMinute" -> 128.5 (float64)
//   "HasProjectFolder" -> true (bool)
//   "Format" -> "LogicX" (ASCII string)
//   "Tracks" -> [1, 2] (array of ints)
std::vector<uint8_t> build_synthetic_bplist() {
    std::vector<uint8_t> bp = {'b', 'p', 'l', 'i', 's', 't', '0', '0'};
    std::vector<uint8_t> offsets;

    auto add_obj = [&](const std::vector<uint8_t>& obj) -> uint8_t {
        const uint8_t idx = static_cast<uint8_t>(offsets.size());
        offsets.push_back(static_cast<uint8_t>(bp.size()));
        bp.insert(bp.end(), obj.begin(), obj.end());
        return idx;
    };

    auto make_ascii = [](const std::string& s) {
        std::vector<uint8_t> v;
        if (s.size() < 15) {
            v.push_back(static_cast<uint8_t>(0x50u | s.size()));
        } else {
            v.push_back(0x5Fu);
            v.push_back(0x10u);
            v.push_back(static_cast<uint8_t>(s.size()));
        }
        v.insert(v.end(), s.begin(), s.end());
        return v;
    };

    auto make_int16 = [](uint16_t val) {
        return std::vector<uint8_t>{0x11u, static_cast<uint8_t>(val >> 8), static_cast<uint8_t>(val & 0xFFu)};
    };

    auto make_int8 = [](uint8_t val) {
        return std::vector<uint8_t>{0x10u, val};
    };

    auto make_f64 = [](double d) {
        const uint64_t bits = std::bit_cast<uint64_t>(d);
        std::vector<uint8_t> v{0x23u};
        for (int shift = 56; shift >= 0; shift -= 8) {
            v.push_back(static_cast<uint8_t>((bits >> shift) & 0xFFu));
        }
        return v;
    };

    // Object 0: root dict (5 entries) - reserve placeholder, patch after children
    // Simpler: place root dict at index 0 with known child indices:
    //   Keys: 1..5, Vals: 6..10, Array elements: 11, 12
    const std::vector<uint8_t> root_dict = {
        0xD5u,
        1, 2, 3, 4, 5,       // key refs
        6, 7, 8, 9, 10       // val refs
    };
    add_obj(root_dict);                      // 0
    add_obj(make_ascii("SampleRate"));       // 1
    add_obj(make_ascii("BeatsPerMinute"));   // 2
    add_obj(make_ascii("HasProjectFolder")); // 3
    add_obj(make_ascii("Format"));           // 4
    add_obj(make_ascii("Tracks"));           // 5
    add_obj(make_int16(48000));              // 6
    add_obj(make_f64(128.5));                // 7
    add_obj({0x09u});                        // 8: true
    add_obj(make_ascii("LogicX"));           // 9
    add_obj({0xA2u, 11, 12});                // 10: array [11, 12]
    add_obj(make_int8(1));                   // 11
    add_obj(make_int8(2));                   // 12

    const uint8_t off_table = static_cast<uint8_t>(bp.size());
    bp.insert(bp.end(), offsets.begin(), offsets.end());

    std::array<uint8_t, 32> trailer{};
    trailer[6] = 1; // offsetIntSize
    trailer[7] = 1; // objectRefSize
    trailer[15] = static_cast<uint8_t>(offsets.size()); // numObjects
    trailer[23] = 0; // topObject
    trailer[31] = off_table; // offsetTableOffset
    bp.insert(bp.end(), trailer.begin(), trailer.end());
    return bp;
}

int run_selftest() {
    std::cout << "Sensibility Apple bplist00 Parser Self-Test\n";
    std::cout << "===========================================\n";

    const auto blob = build_synthetic_bplist();
    const JsonValue decoded = logicx::parse_bplist(blob);

    const auto* sr = decoded.find("SampleRate");
    const auto* bpm = decoded.find("BeatsPerMinute");
    const auto* hpf = decoded.find("HasProjectFolder");
    const auto* fmt = decoded.find("Format");
    const auto* trk = decoded.find("Tracks");

    check(sr && sr->as_int() == 48000, "Decode big-endian integer (SampleRate == 48000)");
    check(bpm && bpm->as_double() == 128.5, "Decode IEEE-754 float64 (BeatsPerMinute == 128.5)");
    check(hpf && hpf->as_bool() == true, "Decode boolean marker (HasProjectFolder == true)");
    check(fmt && fmt->as_string() == "LogicX", "Decode ASCII string (Format == \"LogicX\")");
    check(trk && trk->is_array() && trk->as_array().size() == 2 &&
          trk->as_array()[0].as_int() == 1 && trk->as_array()[1].as_int() == 2,
          "Decode nested array container (Tracks == [1, 2])");

    // Verify invalid header rejection
    bool rejected = false;
    try {
        const std::vector<uint8_t> bad = {'n', 'o', 't', 'p', 'l', 'i', 's', 't'};
        (void)logicx::parse_bplist(bad);
    } catch (const std::exception&) {
        rejected = true;
    }
    check(rejected, "Reject malformed/truncated bplist00 input cleanly");

    std::cout << "\nResult: " << (g_failures == 0 ? "ALL PASSED" : "FAILED") << "\n";
    return g_failures == 0 ? 0 : 1;
}

} // namespace

int main(int argc, char** argv) {
    if (argc == 1 || (argc == 2 && std::string(argv[1]) == "--selftest")) {
        return run_selftest();
    }
    if (argc == 2 && (std::string(argv[1]) == "-h" || std::string(argv[1]) == "--help")) {
        std::cout << "Usage:\n"
                  << "  bplist-tool --selftest\n"
                  << "  bplist-tool <path-to-binary.plist>\n";
        return 0;
    }
    try {
        const JsonValue val = logicx::parse_bplist_file(argv[1]);
        std::cout << val.dump(2) << "\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "Error: " << e.what() << "\n";
        return 1;
    }
}
