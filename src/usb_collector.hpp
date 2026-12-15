#pragma once

#include "common.hpp"
#include <cstdint>
#include <string>
#include <vector>

namespace dma {

struct UsbBridgeHit {
    bool present = false;
    uint16_t vid = 0;
    uint16_t pid = 0;
    std::string instance_id;
    std::string description;
    std::string service;
    std::string bridge_role; // e.g. "FT601 SuperSpeed FIFO", "FT2232H JTAG/FIFO", "Xilinx JTAG"
    Severity severity = Severity::Info;
};

struct UsbScanResult {
    std::vector<UsbBridgeHit> hits;
    std::vector<std::string> suspicious_drivers; // active/installed in System32\drivers or Services
};

UsbScanResult collect_usb_bridges();

} // namespace dma
