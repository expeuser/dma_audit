#pragma once

#include "common.hpp"
#include "sys_posture.hpp"
#include "pci_collector.hpp"
#include "usb_collector.hpp"
#include "cfg_parser.hpp"
#include "active_probes.hpp"
#include "kernel_probe.hpp"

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

    // Layer A: Active User-Mode Probes + Kernel EventLog
    ActiveProbeResult active_probe;
    std::vector<WheaPciError> whea_errors;

    // Layer B: Ring-0 Live Hardware Telemetry
    std::optional<RdtscProfile> ring0_cfg_timing;
    std::optional<Ring0BarPeek> ring0_bar0_peek;
    uint16_t ring0_dev_sta = 0;
    bool has_ring0_dev_sta = false;
};

struct SystemAuditReport {
    SystemPosture posture;
    UsbScanResult usb;
    HostActiveTelemetry host_telemetry;
    Ring0Status ring0_status;
    std::vector<DMA_ECAM_DEV_ENTRY> ecam_hidden_devices;
    std::optional<Ring0IommuHw> ring0_iommu_hw;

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
    bool no_probes = false;
    bool try_ring0 = false;
    bool keep_driver = false;
    std::optional<std::string> cfg_file;
    std::optional<std::string> cfg_dir;
    std::optional<std::string> diff_donor;
    std::optional<std::string> diff_card;
};

SystemAuditReport run_full_audit(const AuditParams& params = {});

} // namespace dma
