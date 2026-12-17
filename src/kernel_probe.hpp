#pragma once

#include "common.hpp"
#include "../driver/dma_audit_drv.h"

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace dma {

struct RdtscProfile {
    uint32_t min_cycles = 0;
    uint32_t p50_cycles = 0;
    uint32_t p95_cycles = 0;
    uint32_t p99_cycles = 0;
    uint32_t max_cycles = 0;
    uint32_t std_p50_cycles = 0; // 0x000..0x0FF
    uint32_t ext_p50_cycles = 0; // 0x100..0xFFF
    uint32_t outlier_count = 0;  // > max(4 * p50, p50 + 2000)
};

struct Ring0CfgRead {
    bool ok = false;
    std::vector<uint8_t> raw_4k;
    RdtscProfile timing;
};

struct Ring0BarPeek {
    bool ok = false;
    std::vector<uint8_t> data;
    uint32_t p50_cycles = 0;
    uint32_t max_cycles = 0;
    bool all_ff = false;
    bool all_zero = false;
};

struct Ring0IommuHw {
    bool ok = false;
    bool hw_enabled = false;
    uint64_t cap = 0;
    uint64_t ctrl_or_ecap = 0;
    uint32_t status_reg = 0;
};

struct Ring0Status {
    bool available = false;
    bool embedded_present = false;
    bool loaded_by_us = false;
    uint32_t drv_version = 0;
    uint64_t qpc_freq_hz = 0;
    std::string message;
};

class KernelProbeSession {
public:
    KernelProbeSession() = default;
    ~KernelProbeSession();

    KernelProbeSession(const KernelProbeSession&) = delete;
    KernelProbeSession& operator=(const KernelProbeSession&) = delete;

    bool open_or_load(bool try_load_embedded, bool keep_driver = false);
    void close();

    const Ring0Status& status() const { return status_; }
    bool is_open() const { return h_dev_ != INVALID_HANDLE_VALUE; }

    std::vector<DMA_ECAM_DEV_ENTRY> scan_ecam(uint16_t segment, uint64_t ecam_base, uint8_t start_bus, uint8_t end_bus);
    Ring0CfgRead read_cfg_timed(uint64_t ecam_base, uint8_t start_bus, uint8_t bus, uint8_t dev, uint8_t fn);
    Ring0BarPeek peek_bar_timed(uint64_t phys_addr, uint32_t byte_len);
    Ring0IommuHw read_iommu_mmio(uint64_t phys_base, bool is_intel);

private:
    HANDLE h_dev_ = INVALID_HANDLE_VALUE;
    bool we_created_service_ = false;
    bool keep_driver_ = false;
    std::wstring temp_sys_path_;
    Ring0Status status_;
};

RdtscProfile analyze_rdtsc_profile(const uint32_t* cycles, size_t count);
bool has_embedded_driver_resource();
bool extract_embedded_driver(const std::string& out_path, std::string& err_msg);

} // namespace dma
