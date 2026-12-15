#pragma once

#include "common.hpp"
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace dma {

enum class CfgRegionKind : uint8_t {
    ZeroOrEmpty = 0,
    Header = 1,
    StdCap = 2,
    ExtCap = 3,
    DsnCap = 4,
    MsixCap = 5,
    VsecDanger = 6
};

struct CfgStandardCap {
    uint8_t offset = 0;
    uint8_t id = 0;
    uint8_t next = 0;
    uint8_t byte_len = 4;
    std::string name;
    std::string details;
};

struct CfgExtCap {
    uint16_t offset = 0;
    uint16_t id = 0;
    uint8_t  version = 0;
    uint16_t next = 0;
    uint16_t byte_len = 16;
    std::string name;
    std::string details;
};

struct CfgBarRaw {
    int index = 0;
    uint32_t raw_low = 0;
    uint32_t raw_high = 0;
    bool is_io = false;
    bool is_64bit = false;
    bool is_prefetch = false;
    uint64_t addr = 0;
};

struct CfgFinding {
    Severity severity = Severity::Info;
    std::string code;
    std::string title;
    std::string evidence;
    std::string why;
    std::string fix;
};

struct CfgAuditResult {
    bool loaded = false;
    std::string path;
    std::string input_format; // "raw-bin" or "hex-text"
    size_t byte_size = 0;
    std::vector<uint8_t> raw;
    std::vector<CfgRegionKind> region_map; // per-byte tag for Hex viewer

    uint16_t vendor_id = 0;
    uint16_t device_id = 0;
    uint16_t command = 0;
    uint16_t status = 0;
    uint8_t  rev_id = 0;
    uint8_t  prog_if = 0;
    uint8_t  sub_class = 0;
    uint8_t  base_class = 0;
    uint8_t  cache_line = 0;
    uint8_t  latency_timer = 0;
    uint8_t  header_type = 0;
    uint8_t  bist = 0;
    uint16_t subsys_vid = 0;
    uint16_t subsys_did = 0;
    uint8_t  cap_ptr = 0;
    uint8_t  int_line = 0;
    uint8_t  int_pin = 0;

    // Parsed PM (0x01)
    bool     has_pm = false;
    uint16_t pm_pmc = 0;
    uint16_t pm_pmcsr = 0;

    // Parsed PCIe Cap (0x10)
    bool     has_pcie_cap = false;
    uint8_t  pcie_cap_ver = 0;
    uint8_t  pcie_dev_type = 0;
    uint32_t pcie_dev_cap = 0;
    uint16_t pcie_dev_ctl = 0;
    uint32_t pcie_link_cap = 0;
    uint16_t pcie_link_sta = 0;
    uint32_t pcie_dev_cap2 = 0;
    uint32_t pcie_link_cap2 = 0;

    // Parsed MSI-X (0x11)
    bool     has_msix = false;
    uint16_t msix_table_size = 0;
    uint8_t  msix_table_bir = 0;
    uint32_t msix_table_offset = 0;
    uint8_t  msix_pba_bir = 0;
    uint32_t msix_pba_offset = 0;

    // Parsed AER (0x0001)
    bool     has_aer = false;
    uint32_t aer_uncorr_sta = 0;
    uint32_t aer_uncorr_mask = 0;
    uint32_t aer_uncorr_sev = 0;
    uint32_t aer_corr_sta = 0;
    uint32_t aer_corr_mask = 0;

    // Parsed DSN (0x0003)
    bool     has_dsn = false;
    uint64_t dsn = 0;

    // Parsed L1SS (0x001E) & LTR (0x0018)
    bool     has_l1ss = false;
    uint32_t l1ss_cap = 0;
    bool     has_ltr = false;

    std::vector<CfgBarRaw> bars;
    std::vector<CfgStandardCap> std_caps;
    std::vector<CfgExtCap> ext_caps;
    std::vector<CfgFinding> findings;
};

struct CfgDiffEntry {
    Severity severity = Severity::Info;
    std::string field;
    std::string offset_str;
    std::string donor_val;
    std::string card_val;
    std::string note;
};

struct CfgDiffResult {
    bool valid = false;
    CfgAuditResult donor;
    CfgAuditResult card;
    size_t differing_bytes = 0;
    std::vector<size_t> diff_offsets;
    std::vector<CfgDiffEntry> entries;
};

CfgAuditResult parse_and_audit_cfg_file(const std::string& path);
CfgAuditResult parse_and_audit_cfg_bytes(const std::vector<uint8_t>& bytes, const std::string& label, const std::string& fmt = "raw-bin");
bool try_parse_hex_text_cfg(const std::string& text, std::vector<uint8_t>& out_bytes);
CfgDiffResult diff_cfg(const CfgAuditResult& donor, const CfgAuditResult& card);

} // namespace dma
