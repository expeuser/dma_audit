#include "active_probes.hpp"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <winioctl.h>
#include <setupapi.h>
#include <cfgmgr32.h>
#include <iphlpapi.h>
#include <ntddstor.h>
#include <nvme.h>
#include <ntddndis.h>
#include <usbioctl.h>
#include <usbiodef.h>
#include <wlanapi.h>
#include <dxgi.h>
#include <winevt.h>
#include <ndisguid.h>

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <sstream>

namespace dma {

namespace {

double qpc_ms(LARGE_INTEGER t0, LARGE_INTEGER t1) {
    LARGE_INTEGER freq{};
    QueryPerformanceFrequency(&freq);
    if (freq.QuadPart == 0) return 0.0;
    return static_cast<double>(t1.QuadPart - t0.QuadPart) * 1000.0 / static_cast<double>(freq.QuadPart);
}

std::string trim_ascii(std::string s) {
    while (!s.empty() && (s.back() == ' ' || s.back() == '\0' || s.back() == '\r' || s.back() == '\n')) s.pop_back();
    size_t i = 0;
    while (i < s.size() && s[i] == ' ') ++i;
    return s.substr(i);
}

bool is_ancestor_devinst(DEVINST child, const std::string& target_upper_inst_id) {
    DEVINST cur = child;
    for (int depth = 0; depth < 5; ++depth) {
        wchar_t buf[512] = {};
        if (CM_Get_Device_IDW(cur, buf, 512, 0) == CR_SUCCESS) {
            if (to_upper_ascii(wide_to_utf8(buf)) == target_upper_inst_id) return true;
        }
        DEVINST par = 0;
        if (CM_Get_Parent(&par, cur, 0) != CR_SUCCESS) break;
        cur = par;
    }
    return false;
}

std::vector<std::wstring> find_interfaces_for_pci(const GUID* iface_guid, const std::string& pci_instance_id) {
    std::vector<std::wstring> out;
    std::string target_u = to_upper_ascii(pci_instance_id);
    HDEVINFO devs = SetupDiGetClassDevsW(iface_guid, nullptr, nullptr, DIGCF_PRESENT | DIGCF_DEVICEINTERFACE);
    if (devs == INVALID_HANDLE_VALUE) return out;

    SP_DEVICE_INTERFACE_DATA if_data{};
    if_data.cbSize = sizeof(if_data);
    for (DWORD i = 0; SetupDiEnumDeviceInterfaces(devs, nullptr, iface_guid, i, &if_data); ++i) {
        DWORD needed = 0;
        SetupDiGetDeviceInterfaceDetailW(devs, &if_data, nullptr, 0, &needed, nullptr);
        if (needed < sizeof(SP_DEVICE_INTERFACE_DETAIL_DATA_W)) continue;
        std::vector<uint8_t> buf(needed);
        auto* detail = reinterpret_cast<SP_DEVICE_INTERFACE_DETAIL_DATA_W*>(buf.data());
        detail->cbSize = sizeof(SP_DEVICE_INTERFACE_DETAIL_DATA_W);
        SP_DEVINFO_DATA dev_info{};
        dev_info.cbSize = sizeof(dev_info);
        if (SetupDiGetDeviceInterfaceDetailW(devs, &if_data, detail, needed, nullptr, &dev_info)) {
            if (is_ancestor_devinst(dev_info.DevInst, target_u)) {
                out.emplace_back(detail->DevicePath);
            }
        }
    }
    SetupDiDestroyDeviceInfoList(devs);
    return out;
}

std::string xml_attr_or_data(const std::string& xml, const std::string& key) {
    // Handles <Data Name='VendorID'>0x10EC</Data> or SystemTime='...'
    std::string pat1 = "Name='" + key + "'>";
    std::string pat2 = "Name=\"" + key + "\">";
    size_t pos = xml.find(pat1);
    size_t plen = pat1.size();
    if (pos == std::string::npos) {
        pos = xml.find(pat2);
        plen = pat2.size();
    }
    if (pos != std::string::npos) {
        size_t start = pos + plen;
        size_t end = xml.find('<', start);
        if (end != std::string::npos) return trim_ascii(xml.substr(start, end - start));
    }
    return {};
}

uint32_t parse_u32_auto(const std::string& s) {
    if (s.empty()) return 0;
    try {
        return static_cast<uint32_t>(std::stoul(s, nullptr, 0));
    } catch (...) {
        return 0;
    }
}

ActiveProbeResult probe_nvme(const PciDeviceInfo& dev) {
    ActiveProbeResult r;
    r.probe_kind = "NVMe";
    LARGE_INTEGER t0{}, t1{};
    QueryPerformanceCounter(&t0);

    auto disks = find_interfaces_for_pci(&GUID_DEVINTERFACE_DISK, dev.instance_id);
    if (disks.empty()) {
        QueryPerformanceCounter(&t1);
        r.probed = true;
        r.latency_ms = qpc_ms(t0, t1);
        r.passed = false;
        r.summary = "No Disk interface bound";
        r.anomalies.push_back("NVMe контроллер со Status=OK не экспонировал ни одного GUID_DEVINTERFACE_DISK");
        return r;
    }

    HANDLE h = CreateFileW(disks[0].c_str(), GENERIC_READ | GENERIC_WRITE,
                           FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        h = CreateFileW(disks[0].c_str(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    }
    if (h == INVALID_HANDLE_VALUE) {
        QueryPerformanceCounter(&t1);
        r.probed = true;
        r.latency_ms = qpc_ms(t0, t1);
        r.passed = false;
        r.summary = "CreateFile failed (" + std::to_string(GetLastError()) + ")";
        r.anomalies.push_back("Не удалось открыть диск для отправки NVMe Identify IOCTL");
        return r;
    }

    const size_t total_sz = FIELD_OFFSET(STORAGE_PROPERTY_QUERY, AdditionalParameters) +
                            sizeof(STORAGE_PROTOCOL_SPECIFIC_DATA) + 4096;
    std::vector<uint8_t> buf(total_sz, 0);
    auto* query = reinterpret_cast<STORAGE_PROPERTY_QUERY*>(buf.data());
    query->PropertyId = StorageAdapterProtocolSpecificProperty;
    query->QueryType = PropertyStandardQuery;
    auto* proto = reinterpret_cast<STORAGE_PROTOCOL_SPECIFIC_DATA*>(query->AdditionalParameters);
    proto->ProtocolType = ProtocolTypeNvme;
    proto->DataType = NVMeDataTypeIdentify;
    proto->ProtocolDataRequestValue = NVME_IDENTIFY_CNS_CONTROLLER;
    proto->ProtocolDataRequestSubValue = 0;
    proto->ProtocolDataOffset = sizeof(STORAGE_PROTOCOL_SPECIFIC_DATA);
    proto->ProtocolDataLength = 4096;

    DWORD ret_bytes = 0;
    BOOL ok = DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY,
                              buf.data(), static_cast<DWORD>(buf.size()),
                              buf.data(), static_cast<DWORD>(buf.size()),
                              &ret_bytes, nullptr);
    DWORD err = ok ? 0 : GetLastError();
    CloseHandle(h);
    QueryPerformanceCounter(&t1);

    r.probed = true;
    r.latency_ms = qpc_ms(t0, t1);
    if (!ok || ret_bytes < FIELD_OFFSET(STORAGE_PROTOCOL_DATA_DESCRIPTOR, ProtocolSpecificData) +
                             sizeof(STORAGE_PROTOCOL_SPECIFIC_DATA) + sizeof(NVME_IDENTIFY_CONTROLLER_DATA)) {
        r.passed = false;
        r.summary = "NVMe Identify IOCTL failed (err=" + std::to_string(err) + ")";
        r.anomalies.push_back("Контроллер не ответил на StorageAdapterProtocolSpecificProperty (NVMe Identify)");
        return r;
    }

    auto* desc = reinterpret_cast<STORAGE_PROTOCOL_DATA_DESCRIPTOR*>(buf.data());
    const uint8_t* id_ptr = reinterpret_cast<const uint8_t*>(&desc->ProtocolSpecificData) +
                            desc->ProtocolSpecificData.ProtocolDataOffset;
    NVME_IDENTIFY_CONTROLLER_DATA id{};
    std::memcpy(&id, id_ptr, sizeof(id));

    std::string sn = trim_ascii(std::string(reinterpret_cast<const char*>(id.SN), 20));
    std::string mn = trim_ascii(std::string(reinterpret_cast<const char*>(id.MN), 40));
    std::string fr = trim_ascii(std::string(reinterpret_cast<const char*>(id.FR), 8));

    r.summary = "MN=" + mn + " SN=" + sn + " FW=" + fr + " VID=" + hex16(id.VID);
    r.detail = "Identify VID=0x" + hex16(id.VID) + " SSVID=0x" + hex16(id.SSVID) +
               " IEEE=" + hex8(id.IEEE[0]) + hex8(id.IEEE[1]) + hex8(id.IEEE[2]);

    if (id.VID != dev.vendor_id) {
        r.passed = false;
        r.anomalies.push_back("NVMe Identify VID (0x" + hex16(id.VID) + ") != PCIe VID (0x" + hex16(dev.vendor_id) + ")");
    }
    if (mn.empty() || sn.empty()) {
        r.passed = false;
        r.anomalies.push_back("Пустой ModelNumber или SerialNumber в NVMe Identify");
    }
    return r;
}

std::string format_mac(const uint8_t* m, size_t len) {
    if (len < 6) return "";
    char buf[24];
    std::snprintf(buf, sizeof(buf), "%02X:%02X:%02X:%02X:%02X:%02X",
                  m[0], m[1], m[2], m[3], m[4], m[5]);
    return std::string(buf);
}

ActiveProbeResult probe_ndis(const PciDeviceInfo& dev) {
    ActiveProbeResult r;
    r.probe_kind = "NDIS";
    LARGE_INTEGER t0{}, t1{};
    QueryPerformanceCounter(&t0);

    auto net_ifs = find_interfaces_for_pci(&GUID_DEVINTERFACE_NET, dev.instance_id);
    if (net_ifs.empty()) {
        QueryPerformanceCounter(&t1);
        r.probed = true;
        r.latency_ms = qpc_ms(t0, t1);
        r.passed = false;
        r.summary = "No NDIS interface bound";
        r.anomalies.push_back("Ethernet контроллер не поднял GUID_DEVINTERFACE_NET");
        return r;
    }

    HANDLE h = CreateFileW(net_ifs[0].c_str(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        QueryPerformanceCounter(&t1);
        r.probed = true;
        r.latency_ms = qpc_ms(t0, t1);
        r.passed = false;
        r.summary = "NDIS open failed (" + std::to_string(GetLastError()) + ")";
        r.anomalies.push_back("Miniport-драйвер не отвечает на CreateFile");
        return r;
    }

    auto query_oid = [&](DWORD oid, void* out_buf, DWORD out_sz, DWORD& got) -> bool {
        got = 0;
        return DeviceIoControl(h, IOCTL_NDIS_QUERY_GLOBAL_STATS, &oid, sizeof(oid), out_buf, out_sz, &got, nullptr) != 0;
    };

    uint8_t perm_mac[8] = {};
    uint8_t cur_mac[8] = {};
    DWORD hw_status = 0xFFFFFFFF;
    DWORD link_speed = 0;
    DWORD got = 0;

    bool has_perm = query_oid(OID_802_3_PERMANENT_ADDRESS, perm_mac, sizeof(perm_mac), got) && got >= 6;
    bool has_cur  = query_oid(OID_802_3_CURRENT_ADDRESS, cur_mac, sizeof(cur_mac), got) && got >= 6;
    bool has_hw   = query_oid(OID_GEN_HARDWARE_STATUS, &hw_status, sizeof(hw_status), got) && got >= 4;
    query_oid(OID_GEN_LINK_SPEED, &link_speed, sizeof(link_speed), got);

    CloseHandle(h);
    QueryPerformanceCounter(&t1);
    r.probed = true;
    r.latency_ms = qpc_ms(t0, t1);

    std::string perm_s = has_perm ? format_mac(perm_mac, 6) : "<fail>";
    std::string cur_s  = has_cur ? format_mac(cur_mac, 6) : "<fail>";
    r.summary = "PermMAC=" + perm_s + " HwSt=" + (has_hw ? std::to_string(hw_status) : "?") +
                " Spd=" + std::to_string(link_speed / 10000) + "Mbps";
    r.detail = "CurMAC=" + cur_s;

    if (!has_perm) {
        r.passed = false;
        r.anomalies.push_back("OID_802_3_PERMANENT_ADDRESS не ответил — EEPROM/eFuse MAC недоступен");
    } else {
        bool all0 = true, allf = true;
        for (int i = 0; i < 6; ++i) {
            if (perm_mac[i] != 0x00) all0 = false;
            if (perm_mac[i] != 0xFF) allf = false;
        }
        if (all0 || allf) {
            r.passed = false;
            r.anomalies.push_back("Permanent MAC адаптера нулевой или FF:FF:FF:FF:FF:FF (" + perm_s + ")");
        }
    }
    if (has_hw && hw_status != 0) {
        r.passed = false;
        r.anomalies.push_back("OID_GEN_HARDWARE_STATUS != NdisHardwareStatusReady (" + std::to_string(hw_status) + ")");
    }
    return r;
}

ActiveProbeResult probe_wlan(const PciDeviceInfo& dev) {
    ActiveProbeResult r;
    r.probe_kind = "WLAN";
    LARGE_INTEGER t0{}, t1{};
    QueryPerformanceCounter(&t0);

    auto net_ifs = find_interfaces_for_pci(&GUID_DEVINTERFACE_NET, dev.instance_id);

    HANDLE wlan_h = nullptr;
    DWORD neg_ver = 0;
    DWORD rc = WlanOpenHandle(2, nullptr, &neg_ver, &wlan_h);
    if (rc != ERROR_SUCCESS) {
        QueryPerformanceCounter(&t1);
        r.probed = true;
        r.latency_ms = qpc_ms(t0, t1);
        r.summary = "WlanSvc unavailable (" + std::to_string(rc) + ")";
        return r;
    }

    PWLAN_INTERFACE_INFO_LIST if_list = nullptr;
    rc = WlanEnumInterfaces(wlan_h, nullptr, &if_list);
    bool found_ready = false;
    std::string desc_hit;
    if (rc == ERROR_SUCCESS && if_list) {
        for (DWORD i = 0; i < if_list->dwNumberOfItems; ++i) {
            const auto& ii = if_list->InterfaceInfo[i];
            std::string d = wide_to_utf8(ii.strInterfaceDescription);
            if (!dev.device_desc.empty() &&
                (d.find(dev.device_desc) != std::string::npos || dev.device_desc.find(d) != std::string::npos || !net_ifs.empty())) {
                desc_hit = d + " state=" + std::to_string(static_cast<int>(ii.isState));
                if (ii.isState != wlan_interface_state_not_ready) found_ready = true;
                break;
            }
        }
        WlanFreeMemory(if_list);
    }
    WlanCloseHandle(wlan_h, nullptr);
    QueryPerformanceCounter(&t1);

    r.probed = true;
    r.latency_ms = qpc_ms(t0, t1);
    if (net_ifs.empty() && desc_hit.empty()) {
        r.passed = false;
        r.summary = "No WLAN/NDIS interface";
        r.anomalies.push_back("Wi-Fi контроллер не поднял WLAN-интерфейс (возможен сбой загрузки прошивки радиомодуля)");
    } else {
        r.passed = found_ready || !net_ifs.empty();
        r.summary = desc_hit.empty() ? "NDIS interface active" : desc_hit;
    }
    return r;
}

ActiveProbeResult probe_xhci(const PciDeviceInfo& dev) {
    ActiveProbeResult r;
    r.probe_kind = "xHCI";
    LARGE_INTEGER t0{}, t1{};
    QueryPerformanceCounter(&t0);

    auto hcds = find_interfaces_for_pci(&GUID_DEVINTERFACE_USB_HOST_CONTROLLER, dev.instance_id);
    if (hcds.empty()) {
        QueryPerformanceCounter(&t1);
        r.probed = true;
        r.latency_ms = qpc_ms(t0, t1);
        r.passed = false;
        r.summary = "No HCD interface";
        r.anomalies.push_back("xHCI контроллер не открыл GUID_DEVINTERFACE_USB_HOST_CONTROLLER");
        return r;
    }

    HANDLE hcd = CreateFileW(hcds[0].c_str(), GENERIC_WRITE, FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (hcd == INVALID_HANDLE_VALUE) {
        hcd = CreateFileW(hcds[0].c_str(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    }
    if (hcd == INVALID_HANDLE_VALUE) {
        QueryPerformanceCounter(&t1);
        r.probed = true;
        r.latency_ms = qpc_ms(t0, t1);
        r.passed = false;
        r.summary = "HCD open failed (" + std::to_string(GetLastError()) + ")";
        r.anomalies.push_back("Не удалось открыть HCD для опроса Root Hub");
        return r;
    }

    struct HubNameBuf {
        ULONG ActualLength;
        WCHAR RootHubName[512];
    } hub_buf{};
    DWORD got = 0;
    BOOL ok = DeviceIoControl(hcd, IOCTL_USB_GET_ROOT_HUB_NAME, nullptr, 0, &hub_buf, sizeof(hub_buf), &got, nullptr);
    CloseHandle(hcd);

    if (!ok || hub_buf.RootHubName[0] == L'\0') {
        QueryPerformanceCounter(&t1);
        r.probed = true;
        r.latency_ms = qpc_ms(t0, t1);
        r.passed = false;
        r.summary = "IOCTL_USB_GET_ROOT_HUB_NAME failed";
        r.anomalies.push_back("xHCI контроллер не вернул имя Root Hub на IOCTL_USB_GET_ROOT_HUB_NAME");
        return r;
    }

    std::wstring hub_path = L"\\\\.\\" + std::wstring(hub_buf.RootHubName);
    HANDLE hhub = CreateFileW(hub_path.c_str(), GENERIC_WRITE, FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (hhub == INVALID_HANDLE_VALUE) {
        hhub = CreateFileW(hub_path.c_str(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    }

    ULONG ports = 0;
    bool got_info = false;
    if (hhub != INVALID_HANDLE_VALUE) {
        USB_NODE_INFORMATION node{};
        node.NodeType = UsbHub;
        if (DeviceIoControl(hhub, IOCTL_USB_GET_NODE_INFORMATION, &node, sizeof(node), &node, sizeof(node), &got, nullptr)) {
            ports = node.u.HubInformation.HubDescriptor.bNumberOfPorts;
            got_info = true;
        }
        CloseHandle(hhub);
    }

    QueryPerformanceCounter(&t1);
    r.probed = true;
    r.latency_ms = qpc_ms(t0, t1);

    if (!got_info || ports == 0) {
        r.passed = false;
        r.summary = "RootHub Ports=0 / info fail";
        r.anomalies.push_back("Root Hub xHCI вернул 0 физических портов или отказал в IOCTL_USB_GET_NODE_INFORMATION");
    } else {
        r.passed = true;
        r.summary = "RootHub OK, Ports=" + std::to_string(ports);
    }
    return r;
}

ActiveProbeResult probe_dxgi(const PciDeviceInfo& dev) {
    ActiveProbeResult r;
    r.probe_kind = "DXGI";
    LARGE_INTEGER t0{}, t1{};
    QueryPerformanceCounter(&t0);

    IDXGIFactory1* factory = nullptr;
    if (FAILED(CreateDXGIFactory1(__uuidof(IDXGIFactory1), reinterpret_cast<void**>(&factory))) || !factory) {
        return r;
    }

    bool matched = false;
    IDXGIAdapter1* adapter = nullptr;
    for (UINT idx = 0; factory->EnumAdapters1(idx, &adapter) != DXGI_ERROR_NOT_FOUND; ++idx) {
        DXGI_ADAPTER_DESC1 desc{};
        if (SUCCEEDED(adapter->GetDesc1(&desc))) {
            if (desc.VendorId == dev.vendor_id && desc.DeviceId == dev.device_id) {
                matched = true;
                r.summary = wide_to_utf8(desc.Description) + " VRAM=" + format_bytes(desc.DedicatedVideoMemory);
                adapter->Release();
                break;
            }
        }
        adapter->Release();
    }
    factory->Release();
    QueryPerformanceCounter(&t1);

    r.probed = true;
    r.latency_ms = qpc_ms(t0, t1);
    if (!matched) {
        r.passed = false;
        r.summary = "No DXGI adapter match";
        r.anomalies.push_back("GPU в PCIe не зарегистрирован в DXGI EnumAdapters1");
    }
    return r;
}

} // namespace

std::vector<WheaPciError> parse_whea17_events_from_xmls(const std::vector<std::string>& xml_list) {
    std::vector<WheaPciError> out;
    for (const auto& xml : xml_list) {
        WheaPciError e;
        auto ts_pos = xml.find("SystemTime='");
        if (ts_pos != std::string::npos) {
            ts_pos += 12;
            auto ts_end = xml.find('\'', ts_pos);
            if (ts_end != std::string::npos) e.timestamp = xml.substr(ts_pos, ts_end - ts_pos);
        }
        e.vendor_id = static_cast<uint16_t>(parse_u32_auto(xml_attr_or_data(xml, "VendorID")));
        e.device_id = static_cast<uint16_t>(parse_u32_auto(xml_attr_or_data(xml, "DeviceID")));
        std::string bus_s = xml_attr_or_data(xml, "Bus");
        std::string dev_s = xml_attr_or_data(xml, "Device");
        std::string fn_s  = xml_attr_or_data(xml, "Function");
        if (!bus_s.empty() && !dev_s.empty() && !fn_s.empty()) {
            e.bus = parse_u32_auto(bus_s);
            e.device = parse_u32_auto(dev_s);
            e.function = parse_u32_auto(fn_s);
            e.has_bdf = true;
        }
        e.primary_device_name = xml_attr_or_data(xml, "PrimaryDeviceName");
        e.raw_summary = "VID=" + hex16(e.vendor_id) + ":" + hex16(e.device_id) +
                        (e.has_bdf ? (" BDF=" + hex8(static_cast<uint8_t>(e.bus)) + ":" +
                                      hex8(static_cast<uint8_t>(e.device)) + "." + std::to_string(e.function)) : "");
        if (e.vendor_id != 0 || e.has_bdf) {
            out.push_back(std::move(e));
        }
    }
    return out;
}

HostActiveTelemetry collect_host_active_telemetry() {
    HostActiveTelemetry ht;
    EVT_HANDLE hRes = EvtQuery(
        nullptr,
        L"System",
        L"*[System[Provider[@Name='WHEA-Logger'] and (EventID=17)]]",
        EvtQueryChannelPath | EvtQueryReverseDirection);
    if (!hRes) return ht;

    ht.whea_query_ok = true;
    EVT_HANDLE events[64] = {};
    DWORD returned = 0;
    std::vector<std::string> xmls;
    if (EvtNext(hRes, 64, events, 2000, 0, &returned)) {
        for (DWORD i = 0; i < returned; ++i) {
            DWORD needed = 0, prop_cnt = 0;
            EvtRender(nullptr, events[i], EvtRenderEventXml, 0, nullptr, &needed, &prop_cnt);
            if (needed > 2 && GetLastError() == ERROR_INSUFFICIENT_BUFFER) {
                std::vector<wchar_t> wbuf(needed / sizeof(wchar_t) + 1, L'\0');
                if (EvtRender(nullptr, events[i], EvtRenderEventXml, needed, wbuf.data(), &needed, &prop_cnt)) {
                    xmls.push_back(wide_to_utf8(wbuf.data()));
                }
            }
            EvtClose(events[i]);
        }
    }
    EvtClose(hRes);
    ht.whea_errors = parse_whea17_events_from_xmls(xmls);
    return ht;
}

ActiveProbeResult probe_pci_device_actively(const PciDeviceInfo& dev) {
    if (!dev.base_class.has_value() || dev.has_problem) return {};
    uint8_t bc = *dev.base_class;
    uint8_t sc = dev.sub_class.value_or(0);
    uint8_t pi = dev.prog_if.value_or(0);

    if (bc == 0x01 && sc == 0x08 && pi == 0x02) return probe_nvme(dev);
    if (bc == 0x02 && sc == 0x00) return probe_ndis(dev);
    if (bc == 0x02 && sc == 0x80) return probe_wlan(dev);
    if (bc == 0x0C && sc == 0x03 && pi == 0x30) return probe_xhci(dev);
    if (bc == 0x03 && sc == 0x00) return probe_dxgi(dev);
    return {};
}

} // namespace dma
