#pragma once

#include "sensibility/json.hpp"

#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

namespace sensibility::macho {

enum class MigrationTier {
    Tier1_X86_64_HeadlessBridge,
    Tier2_ARM64_StaticRecomp,
    Tier3_NativeWindowsReplace,
    QuarantinedExcluded
};

std::string tier_to_string(MigrationTier tier);

struct SliceInfo {
    std::string arch_name;      // "x86_64", "arm64", "arm64e", etc.
    uint32_t cpu_type = 0;
    uint32_t cpu_subtype = 0;
    uint64_t slice_offset = 0;
    uint64_t slice_size = 0;
    uint32_t file_type = 0;
    bool is_encrypted = false;
    uint32_t symbol_count = 0;
    uint32_t function_starts_count = 0;
    uint64_t text_section_bytes = 0;
    uint32_t objc_class_count = 0;
    uint32_t swift_type_count = 0;
    bool has_chained_fixups = false;
    bool has_exports_trie = false;
    bool has_unwind_info = false;
    bool has_tlv_descriptors = false;
    bool has_static_initializers = false;
    std::vector<std::string> rpath_dependencies;
    std::vector<std::string> system_dependencies;
};

struct BinaryReport {
    std::string name;
    std::string relative_path;
    uint64_t file_size = 0;
    bool is_universal = false;
    bool has_x86_64 = false;
    bool has_arm64 = false;
    bool links_ui_frameworks = false;
    bool links_dsp_accelerate = false;
    MigrationTier tier = MigrationTier::Tier3_NativeWindowsReplace;
    std::string tier_rationale;
    std::vector<SliceInfo> slices;
};

struct BundleTriageSummary {
    std::string bundle_name;
    size_t total_binaries = 0;
    size_t tier1_x86_64_bridge_count = 0;
    size_t tier2_arm64_recomp_count = 0;
    size_t tier3_windows_replace_count = 0;
    size_t quarantined_excluded_count = 0;
    uint64_t tier1_x86_64_code_bytes = 0;
    uint64_t tier2_arm64_code_bytes = 0;
    std::vector<BinaryReport> binaries;

    JsonValue to_json() const;
};

BinaryReport inspect_macho_file(const std::filesystem::path& file_path,
                                const std::filesystem::path& bundle_root = {});
BundleTriageSummary triage_app_bundle(const std::filesystem::path& app_bundle_path);

} // namespace sensibility::macho
