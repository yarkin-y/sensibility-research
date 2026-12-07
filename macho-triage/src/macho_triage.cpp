#include "sensibility/macho.hpp"

#include <algorithm>
#include <cstring>
#include <fstream>
#include <set>
#include <stdexcept>
#include <string_view>

namespace sensibility::macho {

namespace {

constexpr uint32_t kFatMagicBE   = 0xCAFEBABEu;
constexpr uint32_t kFatMagic64BE = 0xCAFEBABFu;
constexpr uint32_t kMhMagic64LE  = 0xFEEDFACFu;

constexpr uint32_t kCpuTypeX86_64 = 0x01000007u;
constexpr uint32_t kCpuTypeArm64  = 0x0100000Cu;

constexpr uint32_t kLcSegment64         = 0x19u;
constexpr uint32_t kLcSymtab            = 0x02u;
constexpr uint32_t kLcLoadDylib         = 0x0Cu;
constexpr uint32_t kLcIdDylib           = 0x0Du;
constexpr uint32_t kLcLoadWeakDylib     = 0x80000018u;
constexpr uint32_t kLcReexportDylib     = 0x8000001Fu;
constexpr uint32_t kLcLoadUpwardDylib   = 0x80000023u;
constexpr uint32_t kLcFunctionStarts    = 0x26u;
constexpr uint32_t kLcEncryptionInfo64  = 0x2Cu;
constexpr uint32_t kLcDyldExportsTrie   = 0x80000033u;
constexpr uint32_t kLcDyldChainedFixups = 0x80000034u;

uint32_t read_u32_le(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

uint64_t read_u64_le(const uint8_t* p) {
    return static_cast<uint64_t>(read_u32_le(p)) |
           (static_cast<uint64_t>(read_u32_le(p + 4)) << 32);
}

uint32_t read_u32_be(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) |
           static_cast<uint32_t>(p[3]);
}

uint64_t read_u64_be(const uint8_t* p) {
    return (static_cast<uint64_t>(read_u32_be(p)) << 32) |
           static_cast<uint64_t>(read_u32_be(p + 4));
}

std::string read_fixed_str16(const uint8_t* p) {
    size_t len = 0;
    while (len < 16 && p[len] != 0) ++len;
    return std::string(reinterpret_cast<const char*>(p), len);
}

std::string cpu_arch_name(uint32_t cpu_type, uint32_t cpu_subtype) {
    if (cpu_type == kCpuTypeX86_64) {
        return (cpu_subtype & 0xFFu) == 8u ? "x86_64h" : "x86_64";
    }
    if (cpu_type == kCpuTypeArm64) {
        return (cpu_subtype & 0xFFu) == 2u ? "arm64e" : "arm64";
    }
    return "unknown";
}

uint32_t count_uleb128_functions(std::ifstream& file, uint64_t abs_offset, uint32_t byte_size) {
    if (byte_size == 0 || byte_size > 16u * 1024u * 1024u) return 0;
    std::vector<uint8_t> buf(byte_size);
    file.seekg(static_cast<std::streamoff>(abs_offset), std::ios::beg);
    if (!file.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(byte_size))) {
        return 0;
    }
    uint32_t count = 0;
    size_t i = 0;
    while (i < buf.size()) {
        uint64_t delta = 0;
        unsigned shift = 0;
        while (i < buf.size()) {
            const uint8_t byte = buf[i++];
            delta |= static_cast<uint64_t>(byte & 0x7Fu) << shift;
            if ((byte & 0x80u) == 0) break;
            shift += 7;
            if (shift >= 64) break;
        }
        if (delta == 0) break;
        ++count;
    }
    return count;
}

SliceInfo parse_macho64_slice(std::ifstream& file, uint64_t slice_offset, uint64_t slice_size) {
    if (slice_size < 32) {
        throw std::runtime_error("Mach-O slice smaller than 64-bit header");
    }
    uint8_t hdr[32]{};
    file.seekg(static_cast<std::streamoff>(slice_offset), std::ios::beg);
    if (!file.read(reinterpret_cast<char*>(hdr), 32)) {
        throw std::runtime_error("Failed reading Mach-O64 header");
    }
    if (read_u32_le(hdr) != kMhMagic64LE) {
        throw std::runtime_error("Unsupported Mach-O slice magic (expected MH_MAGIC_64)");
    }

    SliceInfo info;
    info.cpu_type = read_u32_le(hdr + 4);
    info.cpu_subtype = read_u32_le(hdr + 8);
    info.arch_name = cpu_arch_name(info.cpu_type, info.cpu_subtype);
    info.file_type = read_u32_le(hdr + 12);
    const uint32_t ncmds = read_u32_le(hdr + 16);
    const uint32_t sizeofcmds = read_u32_le(hdr + 20);
    info.slice_offset = slice_offset;
    info.slice_size = slice_size;

    if (sizeofcmds > slice_size - 32 || sizeofcmds > 4u * 1024u * 1024u) {
        throw std::runtime_error("Invalid Mach-O load commands size");
    }

    std::vector<uint8_t> cmds(sizeofcmds);
    if (sizeofcmds > 0 && !file.read(reinterpret_cast<char*>(cmds.data()), static_cast<std::streamsize>(sizeofcmds))) {
        throw std::runtime_error("Failed reading Mach-O load commands");
    }

    uint32_t fn_starts_off = 0;
    uint32_t fn_starts_sz = 0;

    size_t pos = 0;
    for (uint32_t c = 0; c < ncmds && pos + 8 <= cmds.size(); ++c) {
        const uint32_t cmd = read_u32_le(cmds.data() + pos);
        const uint32_t cmdsize = read_u32_le(cmds.data() + pos + 4);
        if (cmdsize < 8 || pos + cmdsize > cmds.size()) break;

        if (cmd == kLcSegment64 && cmdsize >= 72) {
            const uint32_t nsects = read_u32_le(cmds.data() + pos + 64);
            for (uint32_t s = 0; s < nsects; ++s) {
                const size_t soff = pos + 72 + static_cast<size_t>(s) * 80;
                if (soff + 80 > pos + cmdsize) break;
                const std::string sect_name = read_fixed_str16(cmds.data() + soff);
                const uint64_t sect_size = read_u64_le(cmds.data() + soff + 40);
                const uint32_t sect_flags = read_u32_le(cmds.data() + soff + 64);
                const uint32_t sect_type = sect_flags & 0xFFu;

                if (sect_name == "__text") {
                    info.text_section_bytes += sect_size;
                } else if (sect_name == "__objc_classlist") {
                    info.objc_class_count += static_cast<uint32_t>(sect_size / 8u);
                } else if (sect_name == "__swift5_types") {
                    info.swift_type_count += static_cast<uint32_t>(sect_size / 4u);
                } else if (sect_name == "__unwind_info" || sect_name == "__eh_frame") {
                    info.has_unwind_info = true;
                } else if (sect_name == "__thread_vars" || sect_type == 0x13u) {
                    info.has_tlv_descriptors = true;
                } else if (sect_name == "__mod_init_func" || sect_name == "__init_offsets" ||
                           sect_type == 0x09u || sect_type == 0x16u) {
                    info.has_static_initializers = true;
                }
            }
        } else if (cmd == kLcSymtab && cmdsize >= 24) {
            info.symbol_count = read_u32_le(cmds.data() + pos + 12);
        } else if (cmd == kLcEncryptionInfo64 && cmdsize >= 24) {
            const uint32_t cryptid = read_u32_le(cmds.data() + pos + 16);
            if (cryptid != 0) info.is_encrypted = true;
        } else if (cmd == kLcFunctionStarts && cmdsize >= 16) {
            fn_starts_off = read_u32_le(cmds.data() + pos + 8);
            fn_starts_sz = read_u32_le(cmds.data() + pos + 12);
        } else if (cmd == kLcDyldChainedFixups) {
            info.has_chained_fixups = true;
        } else if (cmd == kLcDyldExportsTrie) {
            info.has_exports_trie = true;
        } else if ((cmd == kLcLoadDylib || cmd == kLcLoadWeakDylib ||
                    cmd == kLcReexportDylib || cmd == kLcLoadUpwardDylib) && cmdsize >= 24) {
            const uint32_t str_off = read_u32_le(cmds.data() + pos + 8);
            if (str_off < cmdsize) {
                const char* start = reinterpret_cast<const char*>(cmds.data() + pos + str_off);
                const size_t max_len = cmdsize - str_off;
                size_t len = 0;
                while (len < max_len && start[len] != 0) ++len;
                std::string dep(start, len);
                if (dep.rfind("@rpath/", 0) == 0 || dep.rfind("@executable_path/", 0) == 0 ||
                    dep.rfind("@loader_path/", 0) == 0) {
                    info.rpath_dependencies.push_back(std::move(dep));
                } else if (cmd != kLcIdDylib) {
                    info.system_dependencies.push_back(std::move(dep));
                }
            }
        }

        pos += cmdsize;
    }

    if (fn_starts_sz > 0 && static_cast<uint64_t>(fn_starts_off) + fn_starts_sz <= slice_size) {
        info.function_starts_count = count_uleb128_functions(file, slice_offset + fn_starts_off, fn_starts_sz);
    }

    return info;
}

bool ends_with(std::string_view s, std::string_view suffix) {
    return s.size() >= suffix.size() && s.substr(s.size() - suffix.size()) == suffix;
}

bool contains_ci(std::string_view haystack, std::string_view needle) {
    auto it = std::search(haystack.begin(), haystack.end(), needle.begin(), needle.end(),
        [](char a, char b) {
            if (a >= 'A' && a <= 'Z') a = static_cast<char>(a - 'A' + 'a');
            if (b >= 'A' && b <= 'Z') b = static_cast<char>(b - 'A' + 'a');
            return a == b;
        });
    return it != haystack.end();
}

bool is_quarantined_name(std::string_view name) {
    return contains_ci(name, "Subscription") ||
           contains_ci(name, "Analytics") ||
           name == "AppleMediaServicesKit" ||
           name == "EmbeddedRemoteConfiguration";
}

bool is_dedicated_ui_target(std::string_view name, std::string_view rel_path) {
    if (contains_ci(rel_path, ".appex/") || contains_ci(rel_path, ".appex\\")) return true;
    if (name == "Logic Pro Creator Studio") return true;
    if (ends_with(name, "UI") || ends_with(name, "UISwift") || ends_with(name, "UIControls")) return true;
    static const std::set<std::string_view> kUiTargets = {
        "MAGUI", "MAToolKit", "MAToolKitHighLevel", "MAVectorUIKit",
        "MAPlugInGUI", "MAPlugInGUISwift", "MAPlaySurface", "MAWorkspace",
        "UnifiedMessagingKit2P", "Jet2P"
    };
    return kUiTargets.count(name) > 0;
}

bool is_ui_system_dep(std::string_view dep) {
    return contains_ci(dep, "/AppKit.framework/") ||
           contains_ci(dep, "/SwiftUI.framework/") ||
           contains_ci(dep, "/Metal.framework/") ||
           contains_ci(dep, "/MetalKit.framework/") ||
           contains_ci(dep, "/WebKit.framework/") ||
           contains_ci(dep, "/QuickLookUI.framework/");
}

void classify_binary(BinaryReport& report) {
    bool any_encrypted = false;
    for (const auto& s : report.slices) {
        if (s.cpu_type == kCpuTypeX86_64) report.has_x86_64 = true;
        if (s.cpu_type == kCpuTypeArm64) report.has_arm64 = true;
        if (s.is_encrypted) any_encrypted = true;
        for (const auto& dep : s.system_dependencies) {
            if (is_ui_system_dep(dep)) report.links_ui_frameworks = true;
            if (contains_ci(dep, "/Accelerate.framework/") || contains_ci(dep, "libswiftAccelerate")) {
                report.links_dsp_accelerate = true;
            }
        }
    }

    if (any_encrypted || is_quarantined_name(report.name)) {
        report.tier = MigrationTier::QuarantinedExcluded;
        report.tier_rationale = any_encrypted
            ? "Encrypted Mach-O slice detected; strictly untouched under non-circumvention policy."
            : "Licensing, subscription, receipt, or telemetry module; permanently excluded.";
        return;
    }

    if (is_dedicated_ui_target(report.name, report.relative_path)) {
        report.tier = MigrationTier::Tier3_NativeWindowsReplace;
        report.tier_rationale = "Dedicated macOS AppKit/SwiftUI/View/Extension layer; replace with native Windows C++ UI.";
        return;
    }

    if (report.has_x86_64) {
        report.tier = MigrationTier::Tier1_X86_64_HeadlessBridge;
        report.tier_rationale = report.links_ui_frameworks
            ? "Contains native x86_64 slice; bridge directly via SysV-to-MS-x64 ABI thunks with headless Cocoa/AppKit symbol stubs."
            : "Contains pure headless native x86_64 slice; bridge directly via SysV-to-MS-x64 ABI thunks and CFLite/vDSP shim.";
        return;
    }

    report.tier = MigrationTier::Tier2_ARM64_StaticRecomp;
    report.tier_rationale = "ARM64-only core/engine/project module; lift non-UI subsystems ahead-of-time to C++20 + SIMDe.";
}

bool looks_like_macho(const std::filesystem::path& path) {
    std::ifstream f(path, std::ios::binary);
    if (!f) return false;
    uint8_t magic[4]{};
    if (!f.read(reinterpret_cast<char*>(magic), 4)) return false;
    const uint32_t be = read_u32_be(magic);
    const uint32_t le = read_u32_le(magic);
    if (le == kMhMagic64LE) return true;
    if (be == kFatMagicBE || be == kFatMagic64BE) {
        uint8_t nfat_buf[4]{};
        if (!f.read(reinterpret_cast<char*>(nfat_buf), 4)) return false;
        const uint32_t nfat = read_u32_be(nfat_buf);
        // Distinguish Universal Mach-O (typically 1..8 slices) from Java .class files.
        return nfat >= 1 && nfat <= 16;
    }
    return false;
}

} // namespace

std::string tier_to_string(MigrationTier tier) {
    switch (tier) {
        case MigrationTier::Tier1_X86_64_HeadlessBridge: return "Tier1_X86_64_HeadlessBridge";
        case MigrationTier::Tier2_ARM64_StaticRecomp:    return "Tier2_ARM64_StaticRecomp";
        case MigrationTier::Tier3_NativeWindowsReplace:  return "Tier3_NativeWindowsReplace";
        case MigrationTier::QuarantinedExcluded:         return "QuarantinedExcluded";
    }
    return "Unknown";
}

BinaryReport inspect_macho_file(const std::filesystem::path& file_path,
                                const std::filesystem::path& bundle_root) {
    std::ifstream file(file_path, std::ios::binary | std::ios::ate);
    if (!file) {
        throw std::runtime_error("Cannot open Mach-O file: " + file_path.string());
    }
    const uint64_t total_size = static_cast<uint64_t>(file.tellg());
    if (total_size < 32) {
        throw std::runtime_error("File too small to be Mach-O: " + file_path.string());
    }

    file.seekg(0, std::ios::beg);
    uint8_t header[8]{};
    file.read(reinterpret_cast<char*>(header), 8);

    BinaryReport report;
    report.name = file_path.filename().string();
    report.file_size = total_size;
    if (!bundle_root.empty()) {
        std::error_code ec;
        const auto rel = std::filesystem::relative(file_path, bundle_root, ec);
        report.relative_path = ec ? file_path.string() : rel.generic_string();
    } else {
        report.relative_path = file_path.generic_string();
    }

    const uint32_t magic_be = read_u32_be(header);
    const uint32_t magic_le = read_u32_le(header);

    if (magic_be == kFatMagicBE || magic_be == kFatMagic64BE) {
        report.is_universal = true;
        const uint32_t nfat = read_u32_be(header + 4);
        const size_t arch_entry_sz = (magic_be == kFatMagic64BE) ? 32u : 20u;
        if (nfat == 0 || nfat > 16 || 8u + nfat * arch_entry_sz > total_size) {
            throw std::runtime_error("Invalid FAT header in: " + file_path.string());
        }
        std::vector<uint8_t> table(nfat * arch_entry_sz);
        file.read(reinterpret_cast<char*>(table.data()), static_cast<std::streamsize>(table.size()));
        for (uint32_t i = 0; i < nfat; ++i) {
            const uint8_t* entry = table.data() + i * arch_entry_sz;
            uint64_t off = 0;
            uint64_t sz = 0;
            if (magic_be == kFatMagic64BE) {
                off = read_u64_be(entry + 8);
                sz  = read_u64_be(entry + 16);
            } else {
                off = read_u32_be(entry + 8);
                sz  = read_u32_be(entry + 12);
            }
            if (off + sz > total_size) {
                throw std::runtime_error("FAT slice exceeds file bounds in: " + file_path.string());
            }
            report.slices.push_back(parse_macho64_slice(file, off, sz));
        }
    } else if (magic_le == kMhMagic64LE) {
        report.is_universal = false;
        report.slices.push_back(parse_macho64_slice(file, 0, total_size));
    } else {
        throw std::runtime_error("Unrecognized Mach-O magic in: " + file_path.string());
    }

    classify_binary(report);
    return report;
}

BundleTriageSummary triage_app_bundle(const std::filesystem::path& app_bundle_path) {
    const auto contents = app_bundle_path / "Contents";
    if (!std::filesystem::is_directory(contents)) {
        throw std::runtime_error("Expected macOS .app bundle with Contents/ at: " + app_bundle_path.string());
    }

    std::vector<std::filesystem::path> candidates;

    const auto macos_dir = contents / "MacOS";
    if (std::filesystem::is_directory(macos_dir)) {
        for (const auto& entry : std::filesystem::directory_iterator(macos_dir)) {
            if (!entry.is_regular_file()) continue;
            const auto fname = entry.path().filename().string();
            if (fname.rfind("._", 0) == 0) continue;
            if (looks_like_macho(entry.path())) candidates.push_back(entry.path());
        }
    }

    const auto fw_dir = contents / "Frameworks";
    if (std::filesystem::is_directory(fw_dir)) {
        for (const auto& entry : std::filesystem::directory_iterator(fw_dir)) {
            const auto fname = entry.path().filename().string();
            if (fname.rfind("._", 0) == 0) continue;
            if (entry.is_regular_file() && looks_like_macho(entry.path())) {
                candidates.push_back(entry.path());
            } else if (entry.is_directory() && entry.path().extension() == ".framework") {
                const auto stem = entry.path().stem().string();
                const auto versioned = entry.path() / "Versions" / "A" / stem;
                const auto direct = entry.path() / stem;
                if (std::filesystem::is_regular_file(versioned) && looks_like_macho(versioned)) {
                    candidates.push_back(versioned);
                } else if (std::filesystem::is_regular_file(direct) && looks_like_macho(direct)) {
                    candidates.push_back(direct);
                }
            }
        }
    }

    std::sort(candidates.begin(), candidates.end());

    BundleTriageSummary summary;
    summary.bundle_name = app_bundle_path.filename().string();

    for (const auto& path : candidates) {
        auto rep = inspect_macho_file(path, app_bundle_path);
        ++summary.total_binaries;
        switch (rep.tier) {
            case MigrationTier::Tier1_X86_64_HeadlessBridge:
                ++summary.tier1_x86_64_bridge_count;
                for (const auto& s : rep.slices) {
                    if (s.cpu_type == kCpuTypeX86_64) summary.tier1_x86_64_code_bytes += s.text_section_bytes;
                }
                break;
            case MigrationTier::Tier2_ARM64_StaticRecomp:
                ++summary.tier2_arm64_recomp_count;
                for (const auto& s : rep.slices) {
                    if (s.cpu_type == kCpuTypeArm64) summary.tier2_arm64_code_bytes += s.text_section_bytes;
                }
                break;
            case MigrationTier::Tier3_NativeWindowsReplace:
                ++summary.tier3_windows_replace_count;
                break;
            case MigrationTier::QuarantinedExcluded:
                ++summary.quarantined_excluded_count;
                break;
        }
        summary.binaries.push_back(std::move(rep));
    }

    return summary;
}

JsonValue BundleTriageSummary::to_json() const {
    JsonArray bins;
    bins.reserve(binaries.size());
    for (const auto& b : binaries) {
        JsonArray slice_arr;
        for (const auto& s : b.slices) {
            JsonArray rpaths;
            for (const auto& r : s.rpath_dependencies) rpaths.emplace_back(r);
            JsonArray sysdeps;
            for (const auto& d : s.system_dependencies) sysdeps.emplace_back(d);

            slice_arr.emplace_back(JsonObject{
                {"arch", s.arch_name},
                {"slice_size", s.slice_size},
                {"text_section_bytes", s.text_section_bytes},
                {"symbol_count", static_cast<int64_t>(s.symbol_count)},
                {"function_starts_count", static_cast<int64_t>(s.function_starts_count)},
                {"objc_class_count", static_cast<int64_t>(s.objc_class_count)},
                {"swift_type_count", static_cast<int64_t>(s.swift_type_count)},
                {"is_encrypted", s.is_encrypted},
                {"has_chained_fixups", s.has_chained_fixups},
                {"has_exports_trie", s.has_exports_trie},
                {"has_unwind_info", s.has_unwind_info},
                {"has_tlv_descriptors", s.has_tlv_descriptors},
                {"has_static_initializers", s.has_static_initializers},
                {"rpath_dependencies", std::move(rpaths)},
                {"system_dependencies", std::move(sysdeps)}
            });
        }
        bins.emplace_back(JsonObject{
            {"name", b.name},
            {"relative_path", b.relative_path},
            {"file_size", b.file_size},
            {"is_universal", b.is_universal},
            {"has_x86_64", b.has_x86_64},
            {"has_arm64", b.has_arm64},
            {"links_ui_frameworks", b.links_ui_frameworks},
            {"links_dsp_accelerate", b.links_dsp_accelerate},
            {"tier", tier_to_string(b.tier)},
            {"tier_rationale", b.tier_rationale},
            {"slices", std::move(slice_arr)}
        });
    }

    return JsonObject{
        {"bundle_name", bundle_name},
        {"total_binaries", static_cast<int64_t>(total_binaries)},
        {"tier1_x86_64_bridge_count", static_cast<int64_t>(tier1_x86_64_bridge_count)},
        {"tier2_arm64_recomp_count", static_cast<int64_t>(tier2_arm64_recomp_count)},
        {"tier3_windows_replace_count", static_cast<int64_t>(tier3_windows_replace_count)},
        {"quarantined_excluded_count", static_cast<int64_t>(quarantined_excluded_count)},
        {"tier1_x86_64_code_bytes", tier1_x86_64_code_bytes},
        {"tier2_arm64_code_bytes", tier2_arm64_code_bytes},
        {"binaries", std::move(bins)}
    };
}

} // namespace sensibility::macho
