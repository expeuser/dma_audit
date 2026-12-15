#include "usb_collector.hpp"

#include <setupapi.h>
#include <cfgmgr32.h>
#include <cstring>

namespace dma {

namespace {

struct KnownUsbSig {
    uint16_t vid;
    uint16_t pid; // 0 = any PID for that VID if flagged, or exact match
    bool exact_pid;
    const char* role;
    Severity sev;
};

const KnownUsbSig kBridgeSigs[] = {
    {0x0403, 0x601F, true,  "FTDI FT601 USB 3.0 FIFO (PCILeech / Screamer / Captain / ZDMA)", Severity::Critical},
    {0x0403, 0x601E, true,  "FTDI FT600 USB 3.0 FIFO (DMA Data Bridge)", Severity::Critical},
    {0x0403, 0x6010, true,  "FTDI FT2232H Dual HS USB-UART/JTAG (Digilent / Vivado / OpenOCD)", Severity::High},
    {0x0403, 0x6011, true,  "FTDI FT4232H Quad HS USB-JTAG", Severity::High},
    {0x0403, 0x6014, true,  "FTDI FT232H Single HS USB-JTAG/FIFO", Severity::High},
    {0x03FD, 0x0000, false, "Xilinx Platform Cable / JTAG Programmer", Severity::Critical},
    {0x1443, 0x0000, false, "Digilent JTAG / FPGA Programmer", Severity::High},
    {0x04B4, 0x00F0, true,  "Cypress FX3 SuperSpeed USB 3.0 Controller", Severity::High},
    {0x04B4, 0x00F1, true,  "Cypress FX3 Streamer / DMA Bridge", Severity::Critical},
    {0x04B4, 0x00F3, true,  "Cypress FX3 BootLoader", Severity::High},
    {0x1D50, 0x6130, true,  "OpenMoko / LambdaConcept Screamer / Glasgow", Severity::Critical},
    {0x1A86, 0x55DD, true,  "WCH CH347 USB-to-JTAG/SPI", Severity::Medium},
};

bool parse_usb_vid_pid(const std::string& id, uint16_t& vid, uint16_t& pid) {
    std::string u = to_upper_ascii(id);
    auto vp = u.find("VID_");
    auto pp = u.find("PID_");
    if (vp == std::string::npos || pp == std::string::npos) return false;
    if (vp + 8 > u.size() || pp + 8 > u.size()) return false;
    auto parse4 = [](const char* p, uint16_t& out) -> bool {
        uint16_t v = 0;
        for (int i = 0; i < 4; ++i) {
            char c = p[i];
            v <<= 4;
            if (c >= '0' && c <= '9') v |= static_cast<uint16_t>(c - '0');
            else if (c >= 'A' && c <= 'F') v |= static_cast<uint16_t>(c - 'A' + 10);
            else return false;
        }
        out = v;
        return true;
    };
    return parse4(u.data() + vp + 4, vid) && parse4(u.data() + pp + 4, pid);
}

std::string get_reg_str(HDEVINFO devs, SP_DEVINFO_DATA* dev, DWORD prop) {
    DWORD type = 0, needed = 0;
    SetupDiGetDeviceRegistryPropertyW(devs, dev, prop, &type, nullptr, 0, &needed);
    if (needed < 2) return {};
    std::vector<wchar_t> buf(needed / sizeof(wchar_t) + 1, L'\0');
    if (!SetupDiGetDeviceRegistryPropertyW(devs, dev, prop, &type, reinterpret_cast<PBYTE>(buf.data()), needed, &needed)) {
        return {};
    }
    return wide_to_utf8(buf.data());
}

bool service_exists(const wchar_t* svc_name) {
    std::wstring path = L"SYSTEM\\CurrentControlSet\\Services\\";
    path += svc_name;
    HKEY h = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, path.c_str(), 0, KEY_READ, &h) == ERROR_SUCCESS) {
        RegCloseKey(h);
        return true;
    }
    return false;
}

} // namespace

UsbScanResult collect_usb_bridges() {
    UsbScanResult res;

    HDEVINFO devs = SetupDiGetClassDevsW(nullptr, L"USB", nullptr, DIGCF_ALLCLASSES);
    if (devs != INVALID_HANDLE_VALUE) {
        SP_DEVINFO_DATA dev{};
        dev.cbSize = sizeof(dev);
        for (DWORD idx = 0; SetupDiEnumDeviceInfo(devs, idx, &dev); ++idx) {
            wchar_t inst[512] = {};
            if (!SetupDiGetDeviceInstanceIdW(devs, &dev, inst, 512, nullptr)) continue;
            std::string inst_s = wide_to_utf8(inst);

            uint16_t vid = 0, pid = 0;
            if (!parse_usb_vid_pid(inst_s, vid, pid)) continue;

            for (const auto& sig : kBridgeSigs) {
                if (sig.vid == vid && (!sig.exact_pid || sig.pid == pid)) {
                    ULONG st = 0, prob = 0;
                    bool present = (CM_Get_DevNode_Status(&st, &prob, dev.DevInst, 0) == CR_SUCCESS);
                    UsbBridgeHit hit;
                    hit.present = present;
                    hit.vid = vid;
                    hit.pid = pid;
                    hit.instance_id = inst_s;
                    hit.description = get_reg_str(devs, &dev, SPDRP_DEVICEDESC);
                    hit.service = get_reg_str(devs, &dev, SPDRP_SERVICE);
                    hit.bridge_role = sig.role;
                    hit.severity = present ? sig.sev : (sig.sev == Severity::Critical ? Severity::High : Severity::Medium);
                    bool dup = false;
                    for (const auto& existing : res.hits) {
                        if (existing.vid == hit.vid && existing.pid == hit.pid && existing.present == hit.present) {
                            dup = true;
                            break;
                        }
                    }
                    if (!dup) res.hits.push_back(std::move(hit));
                    break;
                }
            }
        }
        SetupDiDestroyDeviceInfoList(devs);
    }

    const struct { const wchar_t* key; const char* label; } kWatchSvcs[] = {
        {L"FTD3XX",   "FTD3XX (FTDI FT600/FT601 SuperSpeed Driver)"},
        {L"FTDIBUS",  "FTDIBUS (FTDI USB-Serial/FIFO Driver)"},
        {L"xusb22",   "Xilinx Platform Cable USB Driver"},
        {L"xpc4drvr", "Xilinx JTAG Cable Driver"},
        {L"CYUSB3",   "CYUSB3 (Cypress FX3 SuperSpeed Driver)"},
    };
    for (const auto& w : kWatchSvcs) {
        if (service_exists(w.key)) {
            res.suspicious_drivers.push_back(w.label);
        }
    }

    return res;
}

} // namespace dma
