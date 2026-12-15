#pragma once

#include "common.hpp"
#include "sys_posture.hpp"
#include "pci_collector.hpp"
#include "usb_collector.hpp"
#include "cfg_parser.hpp"

#include <optional>
#include <string>
#include <vector>

namespace dma {

struct AcFinding {
    Severity severity = Severity::Info;
    std::string code;
    std::string category;
    std::string title;
    std::string evidence;
    std::string why;
    std::string fix;
};

struct AuditedDevice {
    PciDeviceInfo dev;
    std::string parent_bdf;
    std::optional<uint32_t> parent_max_speed;
    std::optional<uint32_t> parent_max_width;
    std::optional<uint32_t> parent_max_payload;
    std::optional<uint32_t> parent_acs_support;

    bool is_bridge = false;
    bool is_suspected_dma = false;
    int risk_score = 0;
    std::string verdict;
    std::vector<AcFinding> findings;
    std::optional<CfgAuditResult> matched_cfg;
};

struct SystemAuditReport {
    SystemPosture posture;
    UsbScanResult usb;
    std::vector<AcFinding> global_findings;
    std::vector<AuditedDevice> devices;
    std::vector<PciDeviceInfo> ghost_devices;
    std::optional<CfgAuditResult> cfg_audit;
    std::optional<CfgDiffResult> cfg_diff;

    int critical_count = 0;
    int high_count = 0;
    int med_count = 0;
    int flagged_devices = 0;
};

struct AuditParams {
    std::optional<std::string> cfg_file;
    std::optional<std::string> cfg_dir;
    std::optional<std::string> diff_donor;
    std::optional<std::string> diff_card;
};

SystemAuditReport run_full_audit(const AuditParams& params = {});

} // namespace dma
