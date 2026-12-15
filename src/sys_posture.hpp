#pragma once

#include "common.hpp"
#include <cstdint>
#include <string>
#include <vector>

namespace dma {

struct McfgAllocation {
    uint64_t base_address = 0;
    uint16_t segment_group = 0;
    uint8_t  start_bus = 0;
    uint8_t  end_bus = 0;
};

struct DmarDrhd {
    uint8_t  flags = 0;
    uint16_t segment = 0;
    uint64_t register_base = 0;
    std::vector<std::string> scopes;
};

struct DmarRmrr {
    uint16_t segment = 0;
    uint64_t base = 0;
    uint64_t limit = 0;
    std::vector<std::string> scopes;
};

struct DmarInfo {
    bool present = false;
    uint8_t host_address_width = 0;
    uint8_t flags = 0;
    std::vector<DmarDrhd> drhds;
    std::vector<DmarRmrr> rmrrs;
};

struct IvrsIvhd {
    uint8_t  type = 0;
    uint8_t  flags = 0;
    uint16_t device_id = 0;
    uint16_t capability_offset = 0;
    uint64_t iommu_base = 0;
    uint16_t segment_group = 0;
    uint16_t iommu_info = 0;
    uint32_t entry_count = 0;
};

struct IvrsInfo {
    bool present = false;
    uint32_t iv_info = 0;
    bool ats_resp_blocked = false;
    bool dma_remap_supported = false;
    std::vector<IvrsIvhd> ivhds;
};

struct SmbiosSlotInfo {
    uint16_t slot_id = 0;
    std::string designation;
    uint8_t  slot_type = 0;
    uint8_t  data_bus_width = 0;
    uint8_t  current_usage = 0; // 3=Available, 4=In Use
    uint16_t segment = 0xFFFF;
    uint8_t  bus = 0xFF;
    uint8_t  device = 0xFF;
    uint8_t  function = 0xFF;
    bool     has_bdf = false;

    std::string usage_str() const;
    std::string width_str() const;
};

struct RootBusInfo {
    std::string instance_id;
    std::optional<uint32_t> secondary_interface;
    std::optional<bool> ext_config_available;
    std::optional<bool> aspm_support;
    std::optional<bool> msi_support;
    std::optional<bool> system_msi_support;
    std::optional<bool> native_pcie_control;
    std::optional<bool> aer_control;
};

struct SystemPosture {
    bool is_elevated = false;
    std::string os_build;
    uint64_t os_install_unix = 0;
    std::string os_install_str;
    std::string cpu_vendor;
    std::string firmware_type;

    bool ci_queried = false;
    uint32_t ci_options = 0;
    bool ci_enabled = false;
    bool test_signing = false;
    bool debug_mode = false;
    bool hvci_kmci = false;
    bool hvci_ium = false;

    bool kdbg_queried = false;
    bool kdbg_enabled = false;
    bool kdbg_not_present = true;

    std::optional<bool> secure_boot_enabled;
    std::optional<bool> vbs_running;
    std::optional<bool> hvci_reg_enabled;
    std::optional<uint32_t> dma_guard_policy;
    std::optional<bool> kernel_dma_protection;
    std::vector<std::string> dma_allowed_buses;

    std::vector<std::string> acpi_tables;
    std::vector<McfgAllocation> mcfg_entries;
    DmarInfo dmar;
    IvrsInfo ivrs;
    std::vector<SmbiosSlotInfo> smbios_slots;
    std::vector<RootBusInfo> root_buses;
};

SystemPosture collect_system_posture();

} // namespace dma
