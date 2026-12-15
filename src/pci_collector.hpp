#pragma once

#include "common.hpp"
#include "sys_posture.hpp"
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace dma {

struct BarResource {
    uint64_t base = 0;
    uint64_t end = 0;
    uint64_t size = 0;
    bool is_io = false;
    bool is_64bit = false;
    bool is_prefetchable = false;
    bool is_memory_bar = false;
    bool is_bridge_window = false;
};

struct IrqResource {
    uint32_t irq_num = 0;
    uint32_t count = 1;
    uint16_t flags = 0;
    bool is_msi = false;
    bool is_edge = false;
    bool is_shared = false;
};

enum class DriverSigStatus {
    Unknown = 0,
    None = 1,
    TrustedSigned = 2,
    UntrustedOrTestSigned = 3,
    UnsignedOrInvalid = 4
};

struct PciDeviceInfo {
    bool is_present = true;
    std::string instance_id;
    std::string parent_instance_id;
    std::vector<std::string> children_instance_ids;

    // BDF
    std::optional<uint32_t> bus;
    std::optional<uint32_t> device;
    std::optional<uint32_t> function;
    std::string bdf_str;

    // Physical SMBIOS Slot (if mapped)
    std::string physical_slot_name;
    std::string physical_slot_usage;
    std::string physical_slot_width;

    // IDs parsed from HardwareIDs
    uint16_t vendor_id = 0;
    uint16_t device_id = 0;
    uint16_t subsys_vid = 0;
    uint16_t subsys_did = 0;
    uint8_t  rev_id = 0;
    bool     has_subsys = false;
    bool     ids_parsed = false;

    // Class / Subclass / ProgIF
    std::optional<uint8_t> base_class;
    std::optional<uint8_t> sub_class;
    std::optional<uint8_t> prog_if;

    // Descriptive Strings
    std::string device_desc;
    std::string friendly_name;
    std::string manufacturer;
    std::string device_class;
    std::string service_name;
    std::string driver_desc;
    std::string driver_provider;
    std::string driver_version;
    std::string driver_inf;
    std::string matching_device_id;
    std::string location_info;
    std::vector<std::string> hardware_ids;
    std::vector<std::string> compatible_ids;
    std::vector<std::string> location_paths;

    // Driver Binary & Signature
    std::string driver_sys_path;
    DriverSigStatus driver_sig_status = DriverSigStatus::Unknown;
    std::string driver_sig_detail;

    // Timestamps
    uint64_t first_install_unix = 0;
    std::string first_install_str;
    uint64_t install_unix = 0;
    std::string install_str;
    uint64_t last_arrival_unix = 0;
    std::string last_arrival_str;
    std::string driver_date_str;

    // PnP Status
    uint32_t devnode_status = 0;
    uint32_t problem_code = 0;
    int32_t  problem_ntstatus = 0;
    bool     has_problem = false;
    uint32_t cm_capabilities = 0;

    // DEVPKEY_PciDevice_*
    std::optional<uint32_t> pcie_device_type;
    std::optional<uint32_t> current_link_speed;
    std::optional<uint32_t> max_link_speed;
    std::optional<uint32_t> current_link_width;
    std::optional<uint32_t> max_link_width;
    std::optional<uint32_t> current_payload_size;
    std::optional<uint32_t> max_payload_size;
    std::optional<uint32_t> max_read_request_size;
    std::optional<uint32_t> express_spec_version;
    std::optional<uint32_t> interrupt_support;
    std::optional<uint32_t> interrupt_msg_max;
    std::optional<uint32_t> bar_types_raw;
    std::optional<bool>     aer_present;
    std::optional<uint32_t> aer_uncorr_mask;
    std::optional<uint32_t> aer_uncorr_sev;
    std::optional<uint32_t> aer_corr_mask;
    std::optional<uint32_t> error_reporting;
    std::optional<bool>     s0_wakeup_supported;
    std::optional<uint32_t> d3_cold_support;
    std::optional<uint32_t> supported_link_substate;
    std::optional<uint32_t> acs_support;
    std::optional<uint32_t> acs_up_hierarchy;
    std::optional<uint32_t> acs_cap_register;
    std::optional<bool>     ari_support;
    std::optional<bool>     ats_support;
    std::optional<bool>     requires_rmrr;
    std::optional<bool>     atomics_supported;
    std::optional<uint32_t> sriov_support;
    std::optional<uint64_t> serial_number;
    std::optional<uint64_t> parent_serial_number;
    std::optional<bool>     on_post_path;
    std::optional<bool>     is_tunneled;

    // Power Data (CM_POWER_DATA)
    bool     has_power_data = false;
    uint32_t pd_most_recent_state = 0;
    uint32_t pd_capabilities = 0;

    // Allocated Resources
    std::vector<BarResource> bars;
    std::vector<IrqResource> irqs;
};

struct PciInventory {
    std::vector<PciDeviceInfo> present_devices;
    std::vector<PciDeviceInfo> ghost_devices;
};

PciInventory collect_pci_devices(const std::vector<SmbiosSlotInfo>& slots = {});

const char* pcie_device_type_name(uint32_t t);
const char* link_speed_str(uint32_t spd);
const char* payload_size_str(uint32_t code);
std::string problem_code_desc(uint32_t code);
std::string device_power_state_str(uint32_t state);
std::string decode_bar_types(uint32_t raw);
std::string decode_link_substates(uint32_t raw);
const char* driver_sig_str(DriverSigStatus s);

} // namespace dma
