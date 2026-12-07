#include "sensibility/macho.hpp"

#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <string>

int main(int argc, char** argv) {
    if (argc < 2) {
        std::cerr << "Usage: macho-triage <path-to-.app-bundle | Mach-O file> [--json-out <file.json>]\n";
        return 2;
    }

    const std::filesystem::path bundle_path(argv[1]);
    std::filesystem::path json_out;
    for (int i = 2; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--json-out" && i + 1 < argc) {
            json_out = argv[++i];
        } else {
            std::cerr << "Unknown argument: " << arg << "\n";
            return 2;
        }
    }

    try {
        if (std::filesystem::is_regular_file(bundle_path)) {
            // Single-binary mode: works on any FAT or 64-bit Mach-O file.
            const auto rep = sensibility::macho::inspect_macho_file(bundle_path);
            std::cout << "Binary:      " << rep.name << "\n"
                      << "Universal:   " << (rep.is_universal ? "yes" : "no") << "\n"
                      << "Tier:        " << sensibility::macho::tier_to_string(rep.tier) << "\n"
                      << "Rationale:   " << rep.tier_rationale << "\n\n";
            for (const auto& s : rep.slices) {
                std::cout << "  [" << s.arch_name << "] size=" << s.slice_size
                          << " __text=" << s.text_section_bytes
                          << " symbols=" << s.symbol_count
                          << " fn_starts=" << s.function_starts_count
                          << " objc_classes=" << s.objc_class_count
                          << " swift_types=" << s.swift_type_count
                          << " chained_fixups=" << (s.has_chained_fixups ? "yes" : "no")
                          << " deps=" << (s.rpath_dependencies.size() + s.system_dependencies.size())
                          << "\n";
            }
            return 0;
        }

        const auto summary = sensibility::macho::triage_app_bundle(bundle_path);

        std::cout << "=== Sensibility Mach-O Bundle Architectural Triage ===\n";
        std::cout << "Bundle:                        " << summary.bundle_name << "\n";
        std::cout << "Total Mach-O binaries:         " << summary.total_binaries << "\n";
        std::cout << "  Tier 1 (x86_64 Bridge):      " << summary.tier1_x86_64_bridge_count
                  << " (" << (summary.tier1_x86_64_code_bytes / 1024) << " KiB __text)\n";
        std::cout << "  Tier 2 (ARM64 StaticRecomp): " << summary.tier2_arm64_recomp_count
                  << " (" << (summary.tier2_arm64_code_bytes / 1024) << " KiB __text)\n";
        std::cout << "  Tier 3 (Windows UI Replace): " << summary.tier3_windows_replace_count << "\n";
        std::cout << "  Quarantined / Excluded:      " << summary.quarantined_excluded_count << "\n\n";

        std::cout << std::left
                  << std::setw(32) << "Binary"
                  << std::setw(14) << "Arch"
                  << std::setw(30) << "Tier"
                  << std::right
                  << std::setw(10) << "Symbols"
                  << std::setw(10) << "FnStarts"
                  << std::setw(9)  << "ObjCCls"
                  << std::setw(9)  << "SwiftTyp"
                  << "\n";
        std::cout << std::string(114, '-') << "\n";

        for (const auto& b : summary.binaries) {
            std::string archs;
            uint32_t syms = 0;
            uint32_t fn_starts = 0;
            uint32_t objc_cls = 0;
            uint32_t swift_typ = 0;
            for (size_t i = 0; i < b.slices.size(); ++i) {
                if (i > 0) archs += "+";
                archs += b.slices[i].arch_name;
                syms = std::max(syms, b.slices[i].symbol_count);
                fn_starts = std::max(fn_starts, b.slices[i].function_starts_count);
                objc_cls = std::max(objc_cls, b.slices[i].objc_class_count);
                swift_typ = std::max(swift_typ, b.slices[i].swift_type_count);
            }
            std::cout << std::left
                      << std::setw(32) << b.name.substr(0, 31)
                      << std::setw(14) << archs
                      << std::setw(30) << sensibility::macho::tier_to_string(b.tier)
                      << std::right
                      << std::setw(10) << syms
                      << std::setw(10) << fn_starts
                      << std::setw(9)  << objc_cls
                      << std::setw(9)  << swift_typ
                      << "\n";
        }

        if (!json_out.empty()) {
            if (json_out.has_parent_path()) {
                std::filesystem::create_directories(json_out.parent_path());
            }
            std::ofstream out(json_out, std::ios::binary);
            if (!out) {
                std::cerr << "Failed to open output JSON path: " << json_out.string() << "\n";
                return 1;
            }
            out << summary.to_json().dump(2) << "\n";
            std::cout << "\nWrote machine-readable dependency graph to: " << json_out.string() << "\n";
        }
        return 0;
    } catch (const std::exception& ex) {
        std::cerr << "triage error: " << ex.what() << "\n";
        return 1;
    }
}
