#pragma once

#include "common.hpp"
#include "pci_collector.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace dma {

struct WheaPciError {
    std::string timestamp;
    uint16_t vendor_id = 0;
    uint16_t device_id = 0;
    uint32_t bus = 0;
    uint32_t device = 0;
    uint32_t function = 0;
    bool has_bdf = false;
    std::string primary_device_name;
    std::string raw_summary;
};

struct ActiveProbeResult {
    bool probed = false;
    std::string probe_kind; // "NVMe", "NDIS", "WLAN", "xHCI", "DXGI"
    bool passed = true;
    double latency_ms = 0.0;
    std::string summary;
    std::string detail;
    std::vector<std::string> anomalies;
};

struct HostActiveTelemetry {
    std::vector<WheaPciError> whea_errors;
    bool whea_query_ok = false;
};

HostActiveTelemetry collect_host_active_telemetry();
ActiveProbeResult probe_pci_device_actively(const PciDeviceInfo& dev);
std::vector<WheaPciError> parse_whea17_events_from_xmls(const std::vector<std::string>& xml_list);

} // namespace dma
