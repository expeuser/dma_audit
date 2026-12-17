#include "pci_collector.hpp"

#include <initguid.h>
#include <setupapi.h>
#include <cfgmgr32.h>
#include <devpkey.h>
#include <pciprop.h>
#include <usbiodef.h>
#include <wintrust.h>
#include <softpub.h>
#include <mscat.h>

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <unordered_map>

namespace dma {

namespace {

std::optional<std::vector<uint8_t>> get_dev_prop_raw(HDEVINFO devs, SP_DEVINFO_DATA* dev, const DEVPROPKEY& key, DEVPROPTYPE* out_type) {
    DEVPROPTYPE ptype = 0;
    DWORD needed = 0;
    BOOL ok = SetupDiGetDevicePropertyW(devs, dev, &key, &ptype, nullptr, 0, &needed, 0);
    if (!ok && GetLastError() != ERROR_INSUFFICIENT_BUFFER) {
        return std::nullopt;
    }
    if (needed == 0) return std::nullopt;
    std::vector<uint8_t> buf(needed);
    if (!SetupDiGetDevicePropertyW(devs, dev, &key, &ptype, buf.data(), needed, &needed, 0)) {
        return std::nullopt;
    }
    if (out_type) *out_type = ptype;
    return buf;
}

std::optional<uint32_t> get_prop_u32(HDEVINFO devs, SP_DEVINFO_DATA* dev, const DEVPROPKEY& key) {
    DEVPROPTYPE t = 0;
    auto raw = get_dev_prop_raw(devs, dev, key, &t);
    if (!raw || raw->size() < 4) return std::nullopt;
    uint32_t v = 0;
    std::memcpy(&v, raw->data(), 4);
    return v;
}

std::optional<int32_t> get_prop_i32(HDEVINFO devs, SP_DEVINFO_DATA* dev, const DEVPROPKEY& key) {
    DEVPROPTYPE t = 0;
    auto raw = get_dev_prop_raw(devs, dev, key, &t);
    if (!raw || raw->size() < 4) return std::nullopt;
    int32_t v = 0;
    std::memcpy(&v, raw->data(), 4);
    return v;
}

std::optional<uint64_t> get_prop_u64(HDEVINFO devs, SP_DEVINFO_DATA* dev, const DEVPROPKEY& key) {
    DEVPROPTYPE t = 0;
    auto raw = get_dev_prop_raw(devs, dev, key, &t);
    if (!raw || raw->size() < 8) return std::nullopt;
    uint64_t v = 0;
    std::memcpy(&v, raw->data(), 8);
    return v;
}

std::optional<bool> get_prop_bool(HDEVINFO devs, SP_DEVINFO_DATA* dev, const DEVPROPKEY& key) {
    DEVPROPTYPE t = 0;
    auto raw = get_dev_prop_raw(devs, dev, key, &t);
    if (!raw || raw->empty()) return std::nullopt;
    if (t == DEVPROP_TYPE_BOOLEAN) return (*raw)[0] != 0;
    if (raw->size() >= 4) {
        uint32_t v = 0;
        std::memcpy(&v, raw->data(), 4);
        return v != 0;
    }
    return (*raw)[0] != 0;
}

void get_prop_filetime(HDEVINFO devs, SP_DEVINFO_DATA* dev, const DEVPROPKEY& key, uint64_t& unix_out, std::string& str_out) {
    DEVPROPTYPE t = 0;
    auto raw = get_dev_prop_raw(devs, dev, key, &t);
    if (!raw || raw->size() < sizeof(FILETIME)) return;
    FILETIME ft{};
    std::memcpy(&ft, raw->data(), sizeof(ft));
    ULARGE_INTEGER uli{};
    uli.LowPart = ft.dwLowDateTime;
    uli.HighPart = ft.dwHighDateTime;
    constexpr uint64_t kEpochDiff = 116444736000000000ULL;
    if (uli.QuadPart < kEpochDiff) return;
    unix_out = (uli.QuadPart - kEpochDiff) / 10000000ULL;
    std::time_t tt = static_cast<std::time_t>(unix_out);
    std::tm tm_utc{};
    if (gmtime_s(&tm_utc, &tt) == 0) {
        char buf[32];
        std::snprintf(buf, sizeof(buf), "%04d-%02d-%02d %02d:%02dZ",
                      tm_utc.tm_year + 1900, tm_utc.tm_mon + 1, tm_utc.tm_mday,
                      tm_utc.tm_hour, tm_utc.tm_min);
        str_out = buf;
    }
}

std::string get_prop_str(HDEVINFO devs, SP_DEVINFO_DATA* dev, const DEVPROPKEY& key) {
    DEVPROPTYPE t = 0;
    auto raw = get_dev_prop_raw(devs, dev, key, &t);
    if (!raw || raw->size() < 2) return {};
    std::wstring ws(raw->size() / sizeof(wchar_t), L'\0');
    std::memcpy(ws.data(), raw->data(), ws.size() * sizeof(wchar_t));
    while (!ws.empty() && ws.back() == L'\0') ws.pop_back();
    return wide_to_utf8(ws);
}

std::vector<std::string> get_prop_str_list(HDEVINFO devs, SP_DEVINFO_DATA* dev, const DEVPROPKEY& key) {
    DEVPROPTYPE t = 0;
    auto raw = get_dev_prop_raw(devs, dev, key, &t);
    std::vector<std::string> out;
    if (!raw || raw->size() < 2) return out;
    const wchar_t* p = reinterpret_cast<const wchar_t*>(raw->data());
    size_t wlen = raw->size() / sizeof(wchar_t);
    size_t i = 0;
    while (i < wlen) {
        size_t start = i;
        while (i < wlen && p[i] != L'\0') ++i;
        if (i > start) {
            out.push_back(wide_to_utf8(std::wstring(p + start, p + i)));
        }
        ++i;
    }
    return out;
}

std::string get_reg_prop_str(HDEVINFO devs, SP_DEVINFO_DATA* dev, DWORD prop) {
    DWORD type = 0, needed = 0;
    SetupDiGetDeviceRegistryPropertyW(devs, dev, prop, &type, nullptr, 0, &needed);
    if (needed < 2) return {};
    std::vector<wchar_t> buf(needed / sizeof(wchar_t) + 1, L'\0');
    if (!SetupDiGetDeviceRegistryPropertyW(devs, dev, prop, &type, reinterpret_cast<PBYTE>(buf.data()), needed, &needed)) {
        return {};
    }
    return wide_to_utf8(buf.data());
}

bool parse_hex_token(const std::string& s, const char* prefix, size_t digits, uint32_t& out) {
    auto pos = s.find(prefix);
    if (pos == std::string::npos) return false;
    pos += std::strlen(prefix);
    if (pos + digits > s.size()) return false;
    uint32_t val = 0;
    for (size_t i = 0; i < digits; ++i) {
        char c = s[pos + i];
        val <<= 4;
        if (c >= '0' && c <= '9') val |= static_cast<uint32_t>(c - '0');
        else if (c >= 'A' && c <= 'F') val |= static_cast<uint32_t>(c - 'A' + 10);
        else if (c >= 'a' && c <= 'f') val |= static_cast<uint32_t>(c - 'a' + 10);
        else return false;
    }
    out = val;
    return true;
}

void parse_pci_ids(PciDeviceInfo& info) {
    auto parse_one = [&](const std::string& raw) {
        std::string s = to_upper_ascii(raw);
        uint32_t v = 0;
        if (!info.ids_parsed) {
            if (parse_hex_token(s, "VEN_", 4, v)) {
                info.vendor_id = static_cast<uint16_t>(v);
                if (parse_hex_token(s, "DEV_", 4, v)) {
                    info.device_id = static_cast<uint16_t>(v);
                    info.ids_parsed = true;
                }
            }
        }
        if (!info.has_subsys && parse_hex_token(s, "SUBSYS_", 8, v)) {
            info.subsys_did = static_cast<uint16_t>((v >> 16) & 0xFFFF);
            info.subsys_vid = static_cast<uint16_t>(v & 0xFFFF);
            info.has_subsys = true;
        }
        if (info.rev_id == 0 && parse_hex_token(s, "REV_", 2, v)) {
            info.rev_id = static_cast<uint8_t>(v & 0xFF);
        }
        if (!info.base_class.has_value() && parse_hex_token(s, "CC_", 6, v)) {
            info.base_class = static_cast<uint8_t>((v >> 16) & 0xFF);
            info.sub_class  = static_cast<uint8_t>((v >> 8) & 0xFF);
            info.prog_if    = static_cast<uint8_t>(v & 0xFF);
        }
    };

    for (const auto& h : info.hardware_ids) parse_one(h);
    for (const auto& c : info.compatible_ids) parse_one(c);
    if (!info.ids_parsed) parse_one(info.instance_id);
}

void collect_resources(DEVINST devinst, PciDeviceInfo& info) {
    LOG_CONF log_conf = 0;
    CONFIGRET cr = CM_Get_First_Log_Conf(&log_conf, devinst, ALLOC_LOG_CONF);
    if (cr != CR_SUCCESS) {
        cr = CM_Get_First_Log_Conf(&log_conf, devinst, BOOT_LOG_CONF);
        if (cr != CR_SUCCESS) return;
    }

    RES_DES res_des = 0;
    RES_DES cur = static_cast<RES_DES>(log_conf);
    RESOURCEID res_id = 0;

    while (CM_Get_Next_Res_Des(&res_des, cur, ResType_All, &res_id, 0) == CR_SUCCESS) {
        if (cur != static_cast<RES_DES>(log_conf)) CM_Free_Res_Des_Handle(cur);
        cur = res_des;

        ULONG data_size = 0;
        if (CM_Get_Res_Des_Data_Size(&data_size, res_des, 0) != CR_SUCCESS || data_size == 0) continue;
        std::vector<uint8_t> buf(data_size);
        if (CM_Get_Res_Des_Data(res_des, buf.data(), data_size, 0) != CR_SUCCESS) continue;

        if (res_id == ResType_Mem && buf.size() >= sizeof(MEM_DES)) {
            MEM_DES md{};
            std::memcpy(&md, buf.data(), sizeof(md));
            BarResource br;
            br.base = md.MD_Alloc_Base;
            br.end = md.MD_Alloc_End;
            br.size = (br.end >= br.base) ? (br.end - br.base + 1) : 0;
            br.is_prefetchable = (md.MD_Flags & fMD_PrefetchAllowed) != 0;
            br.is_memory_bar = (md.MD_Flags & fMD_MEMORY_BAR) != 0;
            br.is_bridge_window = (md.MD_Flags & fMD_WINDOW_DECODE) != 0;
            br.is_64bit = (br.base > 0xFFFFFFFFULL);
            info.bars.push_back(br);
        } else if (res_id == ResType_MemLarge && buf.size() >= sizeof(MEM_LARGE_DES)) {
            MEM_LARGE_DES mld{};
            std::memcpy(&mld, buf.data(), sizeof(mld));
            BarResource br;
            br.base = mld.MLD_Alloc_Base;
            br.end = mld.MLD_Alloc_End;
            br.size = (br.end >= br.base) ? (br.end - br.base + 1) : 0;
            br.is_prefetchable = (mld.MLD_Flags & fMD_PrefetchAllowed) != 0;
            br.is_memory_bar = (mld.MLD_Flags & fMD_MEMORY_BAR) != 0;
            br.is_bridge_window = (mld.MLD_Flags & fMD_WINDOW_DECODE) != 0;
            br.is_64bit = true;
            info.bars.push_back(br);
        } else if (res_id == ResType_IO && buf.size() >= sizeof(IO_DES)) {
            IO_DES iod{};
            std::memcpy(&iod, buf.data(), sizeof(iod));
            BarResource br;
            br.base = iod.IOD_Alloc_Base;
            br.end = iod.IOD_Alloc_End;
            br.size = (br.end >= br.base) ? (br.end - br.base + 1) : 0;
            br.is_io = true;
            br.is_bridge_window = (iod.IOD_DesFlags & 0x40) != 0;
            info.bars.push_back(br);
        } else if (res_id == ResType_IRQ && buf.size() >= sizeof(IRQ_DES)) {
            IRQ_DES irqd{};
            std::memcpy(&irqd, buf.data(), sizeof(irqd));
            IrqResource ir;
            ir.irq_num = irqd.IRQD_Alloc_Num;
            ir.count = (irqd.IRQD_Count > 0) ? irqd.IRQD_Count : 1;
            ir.flags = static_cast<uint16_t>(irqd.IRQD_Flags);
            ir.is_shared = (irqd.IRQD_Flags & fIRQD_Share) != 0;
            ir.is_edge = (irqd.IRQD_Flags & fIRQD_Edge) != 0;
            ir.is_msi = (irqd.IRQD_Alloc_Num >= 0xFFFF0000u) || ((irqd.IRQD_Flags & 0x0010u) != 0);
            info.irqs.push_back(ir);
        }
    }

    if (cur != static_cast<RES_DES>(log_conf)) CM_Free_Res_Des_Handle(cur);
    CM_Free_Log_Conf_Handle(log_conf);
}

std::wstring resolve_service_image_path(const std::string& svc_name) {
    if (svc_name.empty()) return {};
    std::wstring key_path = L"SYSTEM\\CurrentControlSet\\Services\\" + utf8_to_wide(svc_name);
    HKEY h = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, key_path.c_str(), 0, KEY_READ, &h) != ERROR_SUCCESS) return {};
    DWORD type = 0, size = 0;
    if (RegQueryValueExW(h, L"ImagePath", nullptr, &type, nullptr, &size) != ERROR_SUCCESS || size < 2) {
        RegCloseKey(h);
        return {};
    }
    std::wstring val(size / sizeof(wchar_t), L'\0');
    if (RegQueryValueExW(h, L"ImagePath", nullptr, &type, reinterpret_cast<LPBYTE>(val.data()), &size) != ERROR_SUCCESS) {
        RegCloseKey(h);
        return {};
    }
    RegCloseKey(h);
    while (!val.empty() && val.back() == L'\0') val.pop_back();
    if (val.empty()) return {};

    // Normalize kernel-style paths: \SystemRoot\... or System32\...
    wchar_t win_dir[MAX_PATH] = {};
    GetWindowsDirectoryW(win_dir, MAX_PATH);
    std::wstring wdir(win_dir);

    auto starts_ci = [](const std::wstring& s, const std::wstring& p) {
        if (s.size() < p.size()) return false;
        return _wcsnicmp(s.c_str(), p.c_str(), p.size()) == 0;
    };

    if (starts_ci(val, L"\\SystemRoot\\")) {
        val = wdir + val.substr(11);
    } else if (starts_ci(val, L"\\??\\")) {
        val = val.substr(4);
    } else if (starts_ci(val, L"System32\\")) {
        val = wdir + L"\\" + val;
    } else if (val.find(L'%') != std::wstring::npos) {
        wchar_t exp[MAX_PATH] = {};
        if (ExpandEnvironmentStringsW(val.c_str(), exp, MAX_PATH) > 0) val = exp;
    }
    return val;
}

void verify_driver_signature(const std::wstring& path, DriverSigStatus& status, std::string& detail,
                             std::unordered_map<std::wstring, std::pair<DriverSigStatus, std::string>>& cache) {
    if (path.empty()) {
        status = DriverSigStatus::None;
        return;
    }
    auto it = cache.find(path);
    if (it != cache.end()) {
        status = it->second.first;
        detail = it->second.second;
        return;
    }

    if (GetFileAttributesW(path.c_str()) == INVALID_FILE_ATTRIBUTES) {
        status = DriverSigStatus::Unknown;
        detail = "File not found: " + wide_to_utf8(path);
        cache[path] = {status, detail};
        return;
    }

    WINTRUST_FILE_INFO file_info{};
    file_info.cbStruct = sizeof(file_info);
    file_info.pcwszFilePath = path.c_str();

    WINTRUST_DATA wt{};
    wt.cbStruct = sizeof(wt);
    wt.dwUIChoice = WTD_UI_NONE;
    wt.fdwRevocationChecks = WTD_REVOKE_NONE;
    wt.dwUnionChoice = WTD_CHOICE_FILE;
    wt.pFile = &file_info;
    wt.dwStateAction = WTD_STATEACTION_VERIFY;
    wt.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;

    GUID policy = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    LONG lstat = WinVerifyTrust(nullptr, &policy, &wt);

    wt.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(nullptr, &policy, &wt);

    if (lstat == ERROR_SUCCESS) {
        status = DriverSigStatus::TrustedSigned;
        detail = "Authenticode OK";
    } else if (lstat == static_cast<LONG>(TRUST_E_NOSIGNATURE)) {
        // Fallback: check Windows Driver Catalog (.cat) database via CryptCATAdmin (SHA256 then SHA1)
        bool cat_ok = false;
        const wchar_t* algs[] = {BCRYPT_SHA256_ALGORITHM, nullptr};
        GUID driver_subsys = DRIVER_ACTION_VERIFY;
        for (const wchar_t* alg : algs) {
            if (cat_ok) break;
            HCATADMIN cat_admin = nullptr;
            if (!CryptCATAdminAcquireContext2(&cat_admin, &driver_subsys, alg, nullptr, 0)) continue;
            HANDLE hFile = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE,
                                       nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
            if (hFile != INVALID_HANDLE_VALUE) {
                DWORD hash_sz = 0;
                CryptCATAdminCalcHashFromFileHandle2(cat_admin, hFile, &hash_sz, nullptr, 0);
                if (hash_sz > 0) {
                    std::vector<BYTE> hash_buf(hash_sz);
                    if (CryptCATAdminCalcHashFromFileHandle2(cat_admin, hFile, &hash_sz, hash_buf.data(), 0)) {
                        std::wstring member_tag;
                        for (DWORD hi = 0; hi < hash_sz; ++hi) {
                            wchar_t hb[4];
                            swprintf(hb, 4, L"%02X", hash_buf[hi]);
                            member_tag += hb;
                        }
                        HCATINFO cat_info = CryptCATAdminEnumCatalogFromHash(cat_admin, hash_buf.data(), hash_sz, 0, nullptr);
                        if (cat_info != nullptr) {
                            CATALOG_INFO ci{};
                            ci.cbStruct = sizeof(ci);
                            if (CryptCATCatalogInfoFromContext(cat_info, &ci, 0)) {
                                WINTRUST_CATALOG_INFO wci{};
                                wci.cbStruct = sizeof(wci);
                                wci.pcwszCatalogFilePath = ci.wszCatalogFile;
                                wci.pcwszMemberTag = nullptr;
                                wci.pcwszMemberFilePath = path.c_str();
                                wci.hMemberFile = hFile;
                                wci.pbCalculatedFileHash = hash_buf.data();
                                wci.cbCalculatedFileHash = hash_sz;
                                wci.hCatAdmin = cat_admin;
                                WINTRUST_DATA cat_wt{};
                                cat_wt.cbStruct = sizeof(cat_wt);
                                cat_wt.dwUIChoice = WTD_UI_NONE;
                                cat_wt.fdwRevocationChecks = WTD_REVOKE_NONE;
                                cat_wt.dwUnionChoice = WTD_CHOICE_CATALOG;
                                cat_wt.pCatalog = &wci;
                                cat_wt.dwStateAction = WTD_STATEACTION_VERIFY;
                                cat_wt.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;
                                LONG cat_rc = WinVerifyTrust(nullptr, &policy, &cat_wt);
                                cat_wt.dwStateAction = WTD_STATEACTION_CLOSE;
                                WinVerifyTrust(nullptr, &policy, &cat_wt);
                                if (cat_rc != ERROR_SUCCESS) {
                                    wci.pcwszMemberTag = member_tag.c_str();
                                    cat_wt.dwStateAction = WTD_STATEACTION_VERIFY;
                                    cat_rc = WinVerifyTrust(nullptr, &policy, &cat_wt);
                                    cat_wt.dwStateAction = WTD_STATEACTION_CLOSE;
                                    WinVerifyTrust(nullptr, &policy, &cat_wt);
                                }
                                if (cat_rc == ERROR_SUCCESS) {
                                    cat_ok = true;
                                }
                            }
                            CryptCATAdminReleaseCatalogContext(cat_admin, cat_info, 0);
                        }
                    }
                }
                CloseHandle(hFile);
            }
            CryptCATAdminReleaseContext(cat_admin, 0);
        }
        if (cat_ok) {
            status = DriverSigStatus::TrustedSigned;
            detail = "Catalog Signed OK";
        } else {
            status = DriverSigStatus::UnsignedOrInvalid;
            detail = "No embedded or catalog signature";
        }
    } else if (lstat == static_cast<LONG>(CERT_E_UNTRUSTEDROOT) ||
               lstat == static_cast<LONG>(CERT_E_CHAINING) ||
               lstat == static_cast<LONG>(TRUST_E_EXPLICIT_DISTRUST)) {
        status = DriverSigStatus::UntrustedOrTestSigned;
        detail = "Untrusted/Test root (0x" + hex32(static_cast<uint32_t>(lstat)) + ")";
    } else {
        status = DriverSigStatus::UnsignedOrInvalid;
        detail = "Verify fail 0x" + hex32(static_cast<uint32_t>(lstat));
    }
    cache[path] = {status, detail};
}

std::vector<PciDeviceInfo> enumerate_pci_set(bool present_only, const std::vector<SmbiosSlotInfo>& slots) {
    std::vector<PciDeviceInfo> out;
    DWORD flags = DIGCF_ALLCLASSES | (present_only ? DIGCF_PRESENT : 0);
    HDEVINFO devs = SetupDiGetClassDevsW(nullptr, L"PCI", nullptr, flags);
    if (devs == INVALID_HANDLE_VALUE) return out;

    std::unordered_map<std::wstring, std::pair<DriverSigStatus, std::string>> sig_cache;
    SP_DEVINFO_DATA dev{};
    dev.cbSize = sizeof(dev);

    for (DWORD idx = 0; SetupDiEnumDeviceInfo(devs, idx, &dev); ++idx) {
        wchar_t inst_buf[512] = {};
        if (!SetupDiGetDeviceInstanceIdW(devs, &dev, inst_buf, 512, nullptr)) continue;

        PciDeviceInfo info;
        info.instance_id = wide_to_utf8(inst_buf);

        ULONG status_flags = 0, prob_code = 0;
        if (CM_Get_DevNode_Status(&status_flags, &prob_code, dev.DevInst, 0) == CR_SUCCESS) {
            info.is_present = true;
            info.devnode_status = status_flags;
            info.problem_code = prob_code;
            info.has_problem = ((status_flags & DN_HAS_PROBLEM) != 0) || (prob_code != 0);
        } else {
            info.is_present = false;
        }

        if (!present_only && info.is_present) continue;

        DEVINST parent_inst = 0;
        if (CM_Get_Parent(&parent_inst, dev.DevInst, 0) == CR_SUCCESS) {
            wchar_t pbuf[512] = {};
            if (CM_Get_Device_IDW(parent_inst, pbuf, 512, 0) == CR_SUCCESS) {
                info.parent_instance_id = wide_to_utf8(pbuf);
            }
        }

        info.bus = get_prop_u32(devs, &dev, DEVPKEY_Device_BusNumber);
        if (auto addr = get_prop_u32(devs, &dev, DEVPKEY_Device_Address)) {
            info.device = (*addr >> 16) & 0xFFFF;
            info.function = *addr & 0xFFFF;
        }
        if (info.bus.has_value() && info.device.has_value() && info.function.has_value()) {
            info.bdf_str = hex8(static_cast<uint8_t>(*info.bus)) + ":" +
                           hex8(static_cast<uint8_t>(*info.device)) + "." +
                           std::to_string(*info.function);

            for (const auto& sl : slots) {
                if (sl.has_bdf && sl.bus == *info.bus && sl.device == *info.device && sl.function == *info.function) {
                    info.physical_slot_name = sl.designation;
                    info.physical_slot_usage = sl.usage_str();
                    info.physical_slot_width = sl.width_str();
                    break;
                }
            }
        } else {
            info.bdf_str = "--:--.-";
        }

        info.hardware_ids = get_prop_str_list(devs, &dev, DEVPKEY_Device_HardwareIds);
        info.compatible_ids = get_prop_str_list(devs, &dev, DEVPKEY_Device_CompatibleIds);
        info.location_paths = get_prop_str_list(devs, &dev, DEVPKEY_Device_LocationPaths);

        info.device_desc = get_reg_prop_str(devs, &dev, SPDRP_DEVICEDESC);
        info.friendly_name = get_reg_prop_str(devs, &dev, SPDRP_FRIENDLYNAME);
        info.manufacturer = get_reg_prop_str(devs, &dev, SPDRP_MFG);
        info.device_class = get_reg_prop_str(devs, &dev, SPDRP_CLASS);
        info.service_name = get_reg_prop_str(devs, &dev, SPDRP_SERVICE);
        info.location_info = get_reg_prop_str(devs, &dev, SPDRP_LOCATION_INFORMATION);

        info.driver_desc = get_prop_str(devs, &dev, DEVPKEY_Device_DriverDesc);
        info.driver_provider = get_prop_str(devs, &dev, DEVPKEY_Device_DriverProvider);
        info.driver_version = get_prop_str(devs, &dev, DEVPKEY_Device_DriverVersion);
        info.driver_inf = get_prop_str(devs, &dev, DEVPKEY_Device_DriverInfPath);
        info.matching_device_id = get_prop_str(devs, &dev, DEVPKEY_Device_MatchingDeviceId);

        get_prop_filetime(devs, &dev, DEVPKEY_Device_FirstInstallDate, info.first_install_unix, info.first_install_str);
        get_prop_filetime(devs, &dev, DEVPKEY_Device_InstallDate, info.install_unix, info.install_str);
        get_prop_filetime(devs, &dev, DEVPKEY_Device_LastArrivalDate, info.last_arrival_unix, info.last_arrival_str);
        uint64_t tmp_dd = 0;
        get_prop_filetime(devs, &dev, DEVPKEY_Device_DriverDate, tmp_dd, info.driver_date_str);

        if (auto st = get_prop_i32(devs, &dev, DEVPKEY_Device_ProblemStatus)) info.problem_ntstatus = *st;
        if (auto pcode = get_prop_u32(devs, &dev, DEVPKEY_Device_ProblemCode)) {
            if (*pcode != 0) {
                info.problem_code = *pcode;
                info.has_problem = true;
            }
        }
        if (auto caps = get_prop_u32(devs, &dev, DEVPKEY_Device_Capabilities)) info.cm_capabilities = *caps;

        info.pcie_device_type      = get_prop_u32(devs, &dev, DEVPKEY_PciDevice_DeviceType);
        if (auto bc = get_prop_u32(devs, &dev, DEVPKEY_PciDevice_BaseClass)) info.base_class = static_cast<uint8_t>(*bc);
        if (auto sc = get_prop_u32(devs, &dev, DEVPKEY_PciDevice_SubClass))  info.sub_class = static_cast<uint8_t>(*sc);
        if (auto pi = get_prop_u32(devs, &dev, DEVPKEY_PciDevice_ProgIf))    info.prog_if = static_cast<uint8_t>(*pi);

        info.current_payload_size  = get_prop_u32(devs, &dev, DEVPKEY_PciDevice_CurrentPayloadSize);
        info.max_payload_size      = get_prop_u32(devs, &dev, DEVPKEY_PciDevice_MaxPayloadSize);
        info.max_read_request_size = get_prop_u32(devs, &dev, DEVPKEY_PciDevice_MaxReadRequestSize);
        info.current_link_speed    = get_prop_u32(devs, &dev, DEVPKEY_PciDevice_CurrentLinkSpeed);
        info.current_link_width    = get_prop_u32(devs, &dev, DEVPKEY_PciDevice_CurrentLinkWidth);
        info.max_link_speed        = get_prop_u32(devs, &dev, DEVPKEY_PciDevice_MaxLinkSpeed);
        info.max_link_width        = get_prop_u32(devs, &dev, DEVPKEY_PciDevice_MaxLinkWidth);
        info.express_spec_version  = get_prop_u32(devs, &dev, DEVPKEY_PciDevice_ExpressSpecVersion);
        info.interrupt_support     = get_prop_u32(devs, &dev, DEVPKEY_PciDevice_InterruptSupport);
        info.interrupt_msg_max     = get_prop_u32(devs, &dev, DEVPKEY_PciDevice_InterruptMessageMaximum);
        info.bar_types_raw         = get_prop_u32(devs, &dev, DEVPKEY_PciDevice_BarTypes);
        info.aer_present           = get_prop_bool(devs, &dev, DEVPKEY_PciDevice_AERCapabilityPresent);
        info.aer_uncorr_mask       = get_prop_u32(devs, &dev, DEVPKEY_PciDevice_Uncorrectable_Error_Mask);
        info.aer_uncorr_sev        = get_prop_u32(devs, &dev, DEVPKEY_PciDevice_Uncorrectable_Error_Severity);
        info.aer_corr_mask         = get_prop_u32(devs, &dev, DEVPKEY_PciDevice_Correctable_Error_Mask);
        info.error_reporting       = get_prop_u32(devs, &dev, DEVPKEY_PciDevice_Error_Reporting);
        info.s0_wakeup_supported   = get_prop_bool(devs, &dev, DEVPKEY_PciDevice_S0WakeupSupported);
        info.d3_cold_support       = get_prop_u32(devs, &dev, DEVPKEY_PciDevice_D3ColdSupport);
        info.supported_link_substate = get_prop_u32(devs, &dev, DEVPKEY_PciDevice_SupportedLinkSubState);
        info.acs_support           = get_prop_u32(devs, &dev, DEVPKEY_PciDevice_AcsSupport);
        info.acs_up_hierarchy      = get_prop_u32(devs, &dev, DEVPKEY_PciDevice_AcsCompatibleUpHierarchy);
        info.acs_cap_register      = get_prop_u32(devs, &dev, DEVPKEY_PciDevice_AcsCapabilityRegister);
        info.ari_support           = get_prop_bool(devs, &dev, DEVPKEY_PciDevice_AriSupport);
        info.ats_support           = get_prop_bool(devs, &dev, DEVPKEY_PciDevice_AtsSupport);
        info.requires_rmrr         = get_prop_bool(devs, &dev, DEVPKEY_PciDevice_RequiresReservedMemoryRegion);
        info.atomics_supported     = get_prop_bool(devs, &dev, DEVPKEY_PciDevice_AtomicsSupported);
        info.sriov_support         = get_prop_u32(devs, &dev, DEVPKEY_PciDevice_SriovSupport);
        info.serial_number         = get_prop_u64(devs, &dev, DEVPKEY_PciDevice_SerialNumber);
        info.parent_serial_number  = get_prop_u64(devs, &dev, DEVPKEY_PciDevice_ParentSerialNumber);
        info.on_post_path          = get_prop_bool(devs, &dev, DEVPKEY_PciDevice_OnPostPath);
        info.is_tunneled           = get_prop_bool(devs, &dev, DEVPKEY_PciDevice_IsTunneledDevice);

        DEVPROPTYPE pt = 0;
        if (auto pwr = get_dev_prop_raw(devs, &dev, DEVPKEY_Device_PowerData, &pt)) {
            if (pwr->size() >= sizeof(CM_POWER_DATA)) {
                CM_POWER_DATA pd{};
                std::memcpy(&pd, pwr->data(), sizeof(pd));
                info.has_power_data = true;
                info.pd_most_recent_state = static_cast<uint32_t>(pd.PD_MostRecentPowerState);
                info.pd_capabilities = pd.PD_Capabilities;
            }
        }

        parse_pci_ids(info);

        if (present_only) {
            collect_resources(dev.DevInst, info);
            DEVINST child_inst = 0;
            if (CM_Get_Child(&child_inst, dev.DevInst, 0) == CR_SUCCESS) {
                while (child_inst != 0) {
                    wchar_t cbuf[512] = {};
                    if (CM_Get_Device_IDW(child_inst, cbuf, 512, 0) == CR_SUCCESS) {
                        info.children_instance_ids.push_back(wide_to_utf8(cbuf));
                    }
                    DEVINST next_sib = 0;
                    if (CM_Get_Sibling(&next_sib, child_inst, 0) != CR_SUCCESS) break;
                    child_inst = next_sib;
                }
            }
            if (!info.service_name.empty()) {
                std::wstring sys_w = resolve_service_image_path(info.service_name);
                info.driver_sys_path = wide_to_utf8(sys_w);
                verify_driver_signature(sys_w, info.driver_sig_status, info.driver_sig_detail, sig_cache);
            } else {
                info.driver_sig_status = DriverSigStatus::None;
            }
        }

        out.push_back(std::move(info));
    }

    SetupDiDestroyDeviceInfoList(devs);

    if (present_only) {
        std::sort(out.begin(), out.end(), [](const PciDeviceInfo& a, const PciDeviceInfo& b) {
            return a.bdf_str < b.bdf_str;
        });
    }

    return out;
}

} // namespace

PciInventory collect_pci_devices(const std::vector<SmbiosSlotInfo>& slots) {
    PciInventory inv;
    inv.present_devices = enumerate_pci_set(true, slots);
    inv.ghost_devices = enumerate_pci_set(false, slots);
    return inv;
}

const char* pcie_device_type_name(uint32_t t) {
    switch (t) {
        case DevProp_PciDevice_DeviceType_PciConventional: return "PCI Conventional";
        case DevProp_PciDevice_DeviceType_PciX: return "PCI-X";
        case DevProp_PciDevice_DeviceType_PciExpressEndpoint: return "PCIe Endpoint";
        case DevProp_PciDevice_DeviceType_PciExpressLegacyEndpoint: return "PCIe Legacy Endpoint";
        case DevProp_PciDevice_DeviceType_PciExpressRootComplexIntegratedEndpoint: return "PCIe RCiEP";
        case DevProp_PciDevice_DeviceType_PciExpressTreatedAsPci: return "PCIe Treated-as-PCI";
        case DevProp_PciDevice_BridgeType_PciConventional: return "PCI Bridge";
        case DevProp_PciDevice_BridgeType_PciX: return "PCI-X Bridge";
        case DevProp_PciDevice_BridgeType_PciExpressRootPort: return "PCIe Root Port";
        case DevProp_PciDevice_BridgeType_PciExpressUpstreamSwitchPort: return "PCIe Upstream Switch";
        case DevProp_PciDevice_BridgeType_PciExpressDownstreamSwitchPort: return "PCIe Downstream Switch";
        case DevProp_PciDevice_BridgeType_PciExpressToPciXBridge: return "PCIe-to-PCI-X Bridge";
        case DevProp_PciDevice_BridgeType_PciXToExpressBridge: return "PCI-X-to-PCIe Bridge";
        case DevProp_PciDevice_BridgeType_PciExpressTreatedAsPci: return "PCIe Bridge-as-PCI";
        case DevProp_PciDevice_BridgeType_PciExpressEventCollector: return "PCIe Event Collector";
        default: return "Unknown";
    }
}

const char* link_speed_str(uint32_t spd) {
    switch (spd) {
        case 1: return "Gen1 (2.5 GT/s)";
        case 2: return "Gen2 (5.0 GT/s)";
        case 3: return "Gen3 (8.0 GT/s)";
        case 4: return "Gen4 (16.0 GT/s)";
        case 5: return "Gen5 (32.0 GT/s)";
        case 6: return "Gen6 (64.0 GT/s)";
        default: return "N/A";
    }
}

const char* payload_size_str(uint32_t code) {
    switch (code) {
        case 0: return "128 B";
        case 1: return "256 B";
        case 2: return "512 B";
        case 3: return "1024 B";
        case 4: return "2048 B";
        case 5: return "4096 B";
        default: return "N/A";
    }
}

std::string problem_code_desc(uint32_t code) {
    switch (code) {
        case 0:  return "OK";
        case 1:  return "Code 1 (Not configured)";
        case 10: return "Code 10 (Failed to start - register/BAR init failure)";
        case 12: return "Code 12 (Insufficient free resources)";
        case 14: return "Code 14 (Restart required)";
        case 18: return "Code 18 (Reinstall drivers)";
        case 21: return "Code 21 (Removing device)";
        case 22: return "Code 22 (Disabled)";
        case 24: return "Code 24 (Device not present)";
        case 28: return "Code 28 (Drivers not installed)";
        case 29: return "Code 29 (Disabled by firmware)";
        case 31: return "Code 31 (Device not working properly)";
        case 32: return "Code 32 (Driver service disabled)";
        case 39: return "Code 39 (Driver corrupted/missing)";
        case 43: return "Code 43 (Device reported failure / stopped)";
        case 45: return "Code 45 (Not connected / ghost)";
        case 48: return "Code 48 (Driver blocked)";
        case 52: return "Code 52 (Driver signature invalid)";
        default: return "Code " + std::to_string(code);
    }
}

std::string device_power_state_str(uint32_t state) {
    switch (state) {
        case 1: return "D0";
        case 2: return "D1";
        case 3: return "D2";
        case 4: return "D3";
        default: return "Unspecified";
    }
}

std::string decode_bar_types(uint32_t raw) {
    uint32_t io  = DevProp_PciDevice_IoBarCount(raw);
    uint32_t m32 = DevProp_PciDevice_NonPrefetchable_MemoryBarCount(raw);
    uint32_t p32 = DevProp_PciDevice_32BitPrefetchable_MemoryBarCount(raw);
    uint32_t p64 = DevProp_PciDevice_64BitPrefetchable_MemoryBarCount(raw);
    std::ostringstream oss;
    oss << "IO=" << io << " M32=" << m32 << " M32PF=" << p32 << " M64PF=" << p64;
    return oss.str();
}

std::string decode_link_substates(uint32_t raw) {
    if (raw == 0) return "None";
    std::string s;
    if (raw & 0x01) s += "L0s ";
    if (raw & 0x02) s += "L1 ";
    if (raw & 0x04) s += "L1.1-PM ";
    if (raw & 0x08) s += "L1.2-PM ";
    if (raw & 0x10) s += "L1.1-ASPM ";
    if (raw & 0x20) s += "L1.2-ASPM ";
    if (s.empty()) return "0x" + hex32(raw);
    if (!s.empty() && s.back() == ' ') s.pop_back();
    return s;
}

const char* driver_sig_str(DriverSigStatus s) {
    switch (s) {
        case DriverSigStatus::TrustedSigned: return "Signed";
        case DriverSigStatus::UntrustedOrTestSigned: return "Untrusted/Test";
        case DriverSigStatus::UnsignedOrInvalid: return "Invalid/Unsigned";
        case DriverSigStatus::None: return "None";
        default: return "Catalog/Unverified";
    }
}

} // namespace dma
