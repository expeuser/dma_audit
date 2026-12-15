#include "sys_posture.hpp"

#include <winternl.h>
#include <setupapi.h>
#include <devpkey.h>
#include <pciprop.h>

#include <ctime>
#include <cstring>
#include <intrin.h>

namespace dma {

namespace {

constexpr uint32_t kSysCodeIntegrityInfo = 103;
constexpr uint32_t kSysKernelDebuggerInfo = 35;
constexpr uint32_t kSysBootEnvironmentInfo = 90;

#pragma pack(push, 1)
struct AcpiSdtHeader {
    char     signature[4];
    uint32_t length;
    uint8_t  revision;
    uint8_t  checksum;
    char     oem_id[6];
    char     oem_table_id[8];
    uint32_t oem_revision;
    uint32_t creator_id;
    uint32_t creator_revision;
};

struct McfgRawEntry {
    uint64_t base_address;
    uint16_t pci_segment;
    uint8_t  start_bus;
    uint8_t  end_bus;
    uint32_t reserved;
};

struct RawSmbiosData {
    uint8_t  used_20_calling_method;
    uint8_t  smbios_major_version;
    uint8_t  smbios_minor_version;
    uint8_t  dmi_revision;
    uint32_t length;
};
#pragma pack(pop)

struct KernelDbgInfo {
    BOOLEAN KernelDebuggerEnabled;
    BOOLEAN KernelDebuggerNotPresent;
};

struct BootEnvInfo {
    GUID BootIdentifier;
    FIRMWARE_TYPE FirmwareType;
    ULONGLONG BootFlags;
};

bool check_elevated() {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
        return false;
    }
    TOKEN_ELEVATION elev{};
    DWORD ret_len = 0;
    BOOL ok = GetTokenInformation(token, TokenElevation, &elev, sizeof(elev), &ret_len);
    CloseHandle(token);
    return ok && elev.TokenIsElevated != 0;
}

std::optional<uint32_t> reg_read_dword(HKEY root, const wchar_t* subkey, const wchar_t* value_name) {
    HKEY hkey = nullptr;
    if (RegOpenKeyExW(root, subkey, 0, KEY_READ, &hkey) != ERROR_SUCCESS) {
        return std::nullopt;
    }
    DWORD type = 0;
    DWORD data = 0;
    DWORD size = sizeof(data);
    LONG rc = RegQueryValueExW(hkey, value_name, nullptr, &type, reinterpret_cast<LPBYTE>(&data), &size);
    RegCloseKey(hkey);
    if (rc == ERROR_SUCCESS && type == REG_DWORD) {
        return data;
    }
    return std::nullopt;
}

std::string reg_read_string(HKEY root, const wchar_t* subkey, const wchar_t* value_name) {
    HKEY hkey = nullptr;
    if (RegOpenKeyExW(root, subkey, 0, KEY_READ, &hkey) != ERROR_SUCCESS) {
        return {};
    }
    DWORD type = 0;
    DWORD size = 0;
    LONG rc = RegQueryValueExW(hkey, value_name, nullptr, &type, nullptr, &size);
    if (rc != ERROR_SUCCESS || (type != REG_SZ && type != REG_EXPAND_SZ) || size < 2) {
        RegCloseKey(hkey);
        return {};
    }
    std::wstring buf(size / sizeof(wchar_t), L'\0');
    rc = RegQueryValueExW(hkey, value_name, nullptr, &type, reinterpret_cast<LPBYTE>(buf.data()), &size);
    RegCloseKey(hkey);
    if (rc != ERROR_SUCCESS) return {};
    while (!buf.empty() && buf.back() == L'\0') buf.pop_back();
    return wide_to_utf8(buf);
}

std::vector<std::string> reg_enum_values(HKEY root, const wchar_t* subkey) {
    std::vector<std::string> out;
    HKEY hkey = nullptr;
    if (RegOpenKeyExW(root, subkey, 0, KEY_READ, &hkey) != ERROR_SUCCESS) return out;
    wchar_t name[256];
    for (DWORD i = 0; ; ++i) {
        DWORD nlen = 256;
        LONG rc = RegEnumValueW(hkey, i, name, &nlen, nullptr, nullptr, nullptr, nullptr);
        if (rc != ERROR_SUCCESS) break;
        out.push_back(wide_to_utf8(std::wstring(name, nlen)));
    }
    RegCloseKey(hkey);
    return out;
}

std::string format_unix_utc(uint64_t unix_sec) {
    if (unix_sec == 0) return "";
    std::time_t t = static_cast<std::time_t>(unix_sec);
    std::tm tm_utc{};
    if (gmtime_s(&tm_utc, &t) != 0) return "";
    char buf[32];
    std::snprintf(buf, sizeof(buf), "%04d-%02d-%02d %02d:%02dZ",
                  tm_utc.tm_year + 1900, tm_utc.tm_mon + 1, tm_utc.tm_mday,
                  tm_utc.tm_hour, tm_utc.tm_min);
    return std::string(buf);
}

std::string get_cpu_vendor() {
    int regs[4] = {0, 0, 0, 0};
    __cpuid(regs, 0);
    char vendor[13] = {};
    std::memcpy(vendor + 0, &regs[1], 4);
    std::memcpy(vendor + 4, &regs[3], 4);
    std::memcpy(vendor + 8, &regs[2], 4);
    return std::string(vendor);
}

std::vector<uint8_t> read_acpi_table(DWORD table_id) {
    UINT needed = GetSystemFirmwareTable('ACPI', table_id, nullptr, 0);
    if (needed == 0) return {};
    std::vector<uint8_t> buf(needed);
    UINT got = GetSystemFirmwareTable('ACPI', table_id, buf.data(), needed);
    if (got != needed) return {};
    return buf;
}

std::vector<std::string> parse_dmar_scopes(const uint8_t* data, size_t len) {
    std::vector<std::string> out;
    size_t pos = 0;
    while (pos + 6 <= len) {
        uint8_t type = data[pos];
        uint8_t slen = data[pos + 1];
        if (slen < 6 || pos + slen > len) break;
        uint8_t start_bus = data[pos + 5];
        std::ostringstream oss;
        switch (type) {
            case 1: oss << "Endpoint "; break;
            case 2: oss << "Bridge "; break;
            case 3: oss << "IOAPIC "; break;
            case 4: oss << "HPET "; break;
            case 5: oss << "ACPI_NS "; break;
            default: oss << "Type" << static_cast<int>(type) << " "; break;
        }
        oss << hex8(start_bus);
        for (size_t p = pos + 6; p + 1 < pos + slen; p += 2) {
            oss << ":" << hex8(data[p]) << "." << static_cast<int>(data[p + 1]);
        }
        out.push_back(oss.str());
        pos += slen;
    }
    return out;
}

void parse_mcfg(const std::vector<uint8_t>& raw, std::vector<McfgAllocation>& out) {
    if (raw.size() < sizeof(AcpiSdtHeader) + 8) return;
    size_t offset = sizeof(AcpiSdtHeader) + 8;
    while (offset + sizeof(McfgRawEntry) <= raw.size()) {
        McfgRawEntry e{};
        std::memcpy(&e, raw.data() + offset, sizeof(e));
        McfgAllocation a;
        a.base_address = e.base_address;
        a.segment_group = e.pci_segment;
        a.start_bus = e.start_bus;
        a.end_bus = e.end_bus;
        out.push_back(a);
        offset += sizeof(McfgRawEntry);
    }
}

void parse_dmar(const std::vector<uint8_t>& raw, DmarInfo& out) {
    if (raw.size() < sizeof(AcpiSdtHeader) + 12) return;
    out.present = true;
    const size_t base = sizeof(AcpiSdtHeader);
    out.host_address_width = raw[base + 0];
    out.flags = raw[base + 1];
    size_t pos = base + 12;
    while (pos + 4 <= raw.size()) {
        uint16_t type = 0, len = 0;
        std::memcpy(&type, raw.data() + pos, 2);
        std::memcpy(&len, raw.data() + pos + 2, 2);
        if (len < 4 || pos + len > raw.size()) break;
        if (type == 0 && len >= 16) {
            DmarDrhd d;
            d.flags = raw[pos + 4];
            std::memcpy(&d.segment, raw.data() + pos + 6, 2);
            std::memcpy(&d.register_base, raw.data() + pos + 8, 8);
            if (len > 16) {
                d.scopes = parse_dmar_scopes(raw.data() + pos + 16, len - 16);
            }
            out.drhds.push_back(std::move(d));
        } else if (type == 1 && len >= 24) {
            DmarRmrr r;
            std::memcpy(&r.segment, raw.data() + pos + 6, 2);
            std::memcpy(&r.base, raw.data() + pos + 8, 8);
            std::memcpy(&r.limit, raw.data() + pos + 16, 8);
            if (len > 24) {
                r.scopes = parse_dmar_scopes(raw.data() + pos + 24, len - 24);
            }
            out.rmrrs.push_back(std::move(r));
        }
        pos += len;
    }
}

void parse_ivrs(const std::vector<uint8_t>& raw, IvrsInfo& out) {
    if (raw.size() < sizeof(AcpiSdtHeader) + 12) return;
    out.present = true;
    const size_t base = sizeof(AcpiSdtHeader);
    std::memcpy(&out.iv_info, raw.data() + base, 4);
    out.ats_resp_blocked = (out.iv_info & (1u << 22)) != 0;
    out.dma_remap_supported = ((out.iv_info >> 1) & 1u) != 0 || (out.iv_info != 0);

    size_t pos = base + 12;
    while (pos + 4 <= raw.size()) {
        uint8_t type = raw[pos];
        uint16_t len = 0;
        std::memcpy(&len, raw.data() + pos + 2, 2);
        if (len < 4 || pos + len > raw.size()) break;
        if ((type == 0x10 || type == 0x11 || type == 0x40) && len >= 24) {
            IvrsIvhd h;
            h.type = type;
            h.flags = raw[pos + 1];
            std::memcpy(&h.device_id, raw.data() + pos + 4, 2);
            std::memcpy(&h.capability_offset, raw.data() + pos + 6, 2);
            std::memcpy(&h.iommu_base, raw.data() + pos + 8, 8);
            std::memcpy(&h.segment_group, raw.data() + pos + 16, 2);
            std::memcpy(&h.iommu_info, raw.data() + pos + 18, 2);
            size_t hdr_size = (type == 0x10) ? 24 : 40;
            if (len > hdr_size) {
                size_t p = pos + hdr_size;
                while (p + 4 <= pos + len) {
                    uint8_t etype = raw[p];
                    size_t esz = 4;
                    if (etype >= 0x40 && etype <= 0x4F) esz = 8;
                    else if (etype >= 0x70) esz = 8;
                    if (p + esz > pos + len) break;
                    ++h.entry_count;
                    p += esz;
                }
            }
            out.ivhds.push_back(h);
        }
        pos += len;
    }
}

std::string get_smbios_string(const uint8_t* str_area, size_t max_len, uint8_t idx) {
    if (idx == 0) return {};
    size_t pos = 0;
    uint8_t cur_idx = 1;
    while (pos < max_len) {
        if (str_area[pos] == 0) break;
        size_t start = pos;
        while (pos < max_len && str_area[pos] != 0) ++pos;
        if (cur_idx == idx) {
            return std::string(reinterpret_cast<const char*>(str_area + start), pos - start);
        }
        ++cur_idx;
        ++pos; // skip null
    }
    return {};
}

void parse_smbios_slots(std::vector<SmbiosSlotInfo>& out) {
    UINT needed = GetSystemFirmwareTable('RSMB', 0, nullptr, 0);
    if (needed < sizeof(RawSmbiosData)) return;
    std::vector<uint8_t> buf(needed);
    if (GetSystemFirmwareTable('RSMB', 0, buf.data(), needed) != needed) return;

    RawSmbiosData hdr{};
    std::memcpy(&hdr, buf.data(), sizeof(hdr));
    size_t pos = sizeof(RawSmbiosData);
    size_t end = std::min(buf.size(), pos + static_cast<size_t>(hdr.length));

    while (pos + 4 <= end) {
        uint8_t type = buf[pos];
        uint8_t len = buf[pos + 1];
        if (len < 4 || pos + len > end) break;

        size_t str_start = pos + len;
        size_t p = str_start;
        while (p + 1 < end) {
            if (buf[p] == 0 && buf[p + 1] == 0) {
                p += 2;
                break;
            }
            ++p;
        }
        if (p >= end) p = end;

        if (type == 9 && len >= 13) {
            SmbiosSlotInfo slot;
            uint8_t desig_idx = buf[pos + 4];
            slot.slot_type = buf[pos + 5];
            slot.data_bus_width = buf[pos + 6];
            slot.current_usage = buf[pos + 7];
            std::memcpy(&slot.slot_id, buf.data() + pos + 9, 2);
            slot.designation = get_smbios_string(buf.data() + str_start, p - str_start, desig_idx);

            if (len >= 17) {
                uint16_t seg = 0;
                std::memcpy(&seg, buf.data() + pos + 13, 2);
                uint8_t bus = buf[pos + 15];
                uint8_t df = buf[pos + 16];
                if (bus != 0xFF && df != 0xFF && seg != 0xFFFF) {
                    slot.segment = seg;
                    slot.bus = bus;
                    slot.device = (df >> 3) & 0x1F;
                    slot.function = df & 0x07;
                    slot.has_bdf = true;
                }
            }
            out.push_back(std::move(slot));
        }

        if (type == 127) break; // End-of-table
        pos = p;
    }
}

std::optional<bool> get_rb_bool(HDEVINFO devs, SP_DEVINFO_DATA* dev, const DEVPROPKEY& key) {
    DEVPROPTYPE pt = 0;
    DWORD needed = 0;
    if (!SetupDiGetDevicePropertyW(devs, dev, &key, &pt, nullptr, 0, &needed, 0) &&
        GetLastError() != ERROR_INSUFFICIENT_BUFFER) {
        return std::nullopt;
    }
    if (needed == 0) return std::nullopt;
    std::vector<uint8_t> buf(needed);
    if (!SetupDiGetDevicePropertyW(devs, dev, &key, &pt, buf.data(), needed, &needed, 0)) {
        return std::nullopt;
    }
    return buf[0] != 0;
}

std::optional<uint32_t> get_rb_u32(HDEVINFO devs, SP_DEVINFO_DATA* dev, const DEVPROPKEY& key) {
    DEVPROPTYPE pt = 0;
    DWORD needed = 0;
    if (!SetupDiGetDevicePropertyW(devs, dev, &key, &pt, nullptr, 0, &needed, 0) &&
        GetLastError() != ERROR_INSUFFICIENT_BUFFER) {
        return std::nullopt;
    }
    if (needed < 4) return std::nullopt;
    std::vector<uint8_t> buf(needed);
    if (!SetupDiGetDevicePropertyW(devs, dev, &key, &pt, buf.data(), needed, &needed, 0)) {
        return std::nullopt;
    }
    uint32_t v = 0;
    std::memcpy(&v, buf.data(), 4);
    return v;
}

void collect_root_buses(std::vector<RootBusInfo>& out) {
    HDEVINFO devs = SetupDiGetClassDevsW(nullptr, L"ACPI", nullptr, DIGCF_ALLCLASSES | DIGCF_PRESENT);
    if (devs == INVALID_HANDLE_VALUE) return;
    SP_DEVINFO_DATA dev{};
    dev.cbSize = sizeof(dev);
    for (DWORD idx = 0; SetupDiEnumDeviceInfo(devs, idx, &dev); ++idx) {
        wchar_t inst[256] = {};
        if (!SetupDiGetDeviceInstanceIdW(devs, &dev, inst, 256, nullptr)) continue;
        std::string s = wide_to_utf8(inst);
        std::string su = to_upper_ascii(s);
        if (su.find("PNP0A08") == std::string::npos && su.find("PNP0A03") == std::string::npos) {
            continue;
        }
        RootBusInfo rb;
        rb.instance_id = s;
        rb.secondary_interface = get_rb_u32(devs, &dev, DEVPKEY_PciRootBus_SecondaryInterface);
        rb.ext_config_available = get_rb_bool(devs, &dev, DEVPKEY_PciRootBus_ExtendedConfigAvailable);
        rb.aspm_support = get_rb_bool(devs, &dev, DEVPKEY_PciRootBus_ASPMSupport);
        rb.msi_support = get_rb_bool(devs, &dev, DEVPKEY_PciRootBus_MSISupport);
        rb.system_msi_support = get_rb_bool(devs, &dev, DEVPKEY_PciRootBus_SystemMsiSupport);
        rb.native_pcie_control = get_rb_bool(devs, &dev, DEVPKEY_PciRootBus_NativePciExpressControl);
        rb.aer_control = get_rb_bool(devs, &dev, DEVPKEY_PciRootBus_PCIExpressAERControl);
        out.push_back(std::move(rb));
    }
    SetupDiDestroyDeviceInfoList(devs);
}

} // namespace

std::string SmbiosSlotInfo::usage_str() const {
    switch (current_usage) {
        case 3: return "Available";
        case 4: return "In Use";
        case 5: return "Unavailable";
        default: return "Other";
    }
}

std::string SmbiosSlotInfo::width_str() const {
    switch (data_bus_width) {
        case 8:  return "x1";
        case 9:  return "x2";
        case 10: return "x4";
        case 11: return "x8";
        case 12: return "x12";
        case 13: return "x16";
        case 14: return "x32";
        default: return "";
    }
}

SystemPosture collect_system_posture() {
    SystemPosture sp;
    sp.is_elevated = check_elevated();
    sp.cpu_vendor = get_cpu_vendor();

    std::string prod = reg_read_string(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", L"ProductName");
    std::string build = reg_read_string(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", L"CurrentBuildNumber");
    std::string disp = reg_read_string(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", L"DisplayVersion");
    sp.os_build = prod;
    if (!disp.empty()) sp.os_build += " " + disp;
    if (!build.empty()) sp.os_build += " (Build " + build + ")";

    if (auto idate = reg_read_dword(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", L"InstallDate")) {
        sp.os_install_unix = *idate;
        sp.os_install_str = format_unix_utc(*idate);
    }

    using NtQuerySystemInformationFn = NTSTATUS(NTAPI*)(ULONG, PVOID, ULONG, PULONG);
    auto ntqsi = reinterpret_cast<NtQuerySystemInformationFn>(
        GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQuerySystemInformation"));

    if (ntqsi) {
        SYSTEM_CODEINTEGRITY_INFORMATION sci{};
        sci.Length = sizeof(sci);
        ULONG ret = 0;
        if (NT_SUCCESS(ntqsi(kSysCodeIntegrityInfo, &sci, sizeof(sci), &ret))) {
            sp.ci_queried = true;
            sp.ci_options = sci.CodeIntegrityOptions;
            sp.ci_enabled = (sci.CodeIntegrityOptions & CODEINTEGRITY_OPTION_ENABLED) != 0;
            sp.test_signing = (sci.CodeIntegrityOptions & CODEINTEGRITY_OPTION_TESTSIGN) != 0;
            sp.debug_mode = (sci.CodeIntegrityOptions & CODEINTEGRITY_OPTION_DEBUGMODE_ENABLED) != 0;
            sp.hvci_kmci = (sci.CodeIntegrityOptions & CODEINTEGRITY_OPTION_HVCI_KMCI_ENABLED) != 0;
            sp.hvci_ium = (sci.CodeIntegrityOptions & CODEINTEGRITY_OPTION_HVCI_IUM_ENABLED) != 0;
        }

        KernelDbgInfo kdbg{};
        if (NT_SUCCESS(ntqsi(kSysKernelDebuggerInfo, &kdbg, sizeof(kdbg), &ret))) {
            sp.kdbg_queried = true;
            sp.kdbg_enabled = kdbg.KernelDebuggerEnabled != 0;
            sp.kdbg_not_present = kdbg.KernelDebuggerNotPresent != 0;
        }

        BootEnvInfo boot{};
        if (NT_SUCCESS(ntqsi(kSysBootEnvironmentInfo, &boot, sizeof(boot), &ret))) {
            if (boot.FirmwareType == FirmwareTypeUefi) sp.firmware_type = "UEFI";
            else if (boot.FirmwareType == FirmwareTypeBios) sp.firmware_type = "Legacy BIOS";
            else sp.firmware_type = "Unknown";
        }
    }

    if (auto sb = reg_read_dword(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\SecureBoot\\State", L"UEFISecureBootEnabled")) {
        sp.secure_boot_enabled = (*sb != 0);
    }

    if (auto hvci = reg_read_dword(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\DeviceGuard\\Scenarios\\HypervisorEnforcedCodeIntegrity", L"Enabled")) {
        sp.hvci_reg_enabled = (*hvci != 0);
    }

    if (auto vbs = reg_read_dword(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\DeviceGuard", L"EnableVirtualizationBasedSecurity")) {
        sp.vbs_running = (*vbs != 0) || sp.hvci_kmci || sp.hvci_ium;
    } else if (sp.hvci_kmci || sp.hvci_ium) {
        sp.vbs_running = true;
    }

    if (auto dg = reg_read_dword(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\DmaSecurity", L"DmaGuardPolicy")) {
        sp.dma_guard_policy = *dg;
    }
    if (auto kdp = reg_read_dword(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\DmaSecurity", L"KernelDmaProtection")) {
        sp.kernel_dma_protection = (*kdp != 0);
    }
    sp.dma_allowed_buses = reg_enum_values(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\DmaSecurity\\AllowedBuses");

    UINT tbl_bytes = EnumSystemFirmwareTables('ACPI', nullptr, 0);
    if (tbl_bytes >= 4) {
        std::vector<DWORD> ids(tbl_bytes / sizeof(DWORD));
        UINT got = EnumSystemFirmwareTables('ACPI', ids.data(), tbl_bytes);
        size_t count = got / sizeof(DWORD);
        for (size_t i = 0; i < count; ++i) {
            char sig[5] = {};
            std::memcpy(sig, &ids[i], 4);
            std::string sname(sig, 4);
            sp.acpi_tables.push_back(sname);
            if (sname == "MCFG") parse_mcfg(read_acpi_table(ids[i]), sp.mcfg_entries);
            else if (sname == "DMAR") parse_dmar(read_acpi_table(ids[i]), sp.dmar);
            else if (sname == "IVRS") parse_ivrs(read_acpi_table(ids[i]), sp.ivrs);
        }
    }

    parse_smbios_slots(sp.smbios_slots);
    collect_root_buses(sp.root_buses);

    return sp;
}

} // namespace dma
