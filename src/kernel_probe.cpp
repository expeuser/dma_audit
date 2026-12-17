#include "kernel_probe.hpp"
#include "driver_res_ids.h"

#include <algorithm>
#include <cstring>
#include <fstream>
#include <vector>

namespace dma {

namespace {

uint32_t percentile_sorted(const std::vector<uint32_t>& sorted, double pct) {
    if (sorted.empty()) return 0;
    size_t idx = static_cast<size_t>((sorted.size() - 1) * pct);
    return sorted[std::min(idx, sorted.size() - 1)];
}

std::string win32_err_text(DWORD err) {
    switch (err) {
        case ERROR_ACCESS_DENIED: return "Access Denied (нужны права Администратора)";
        case ERROR_INVALID_IMAGE_HASH: return "Blocked by DSE (Error 577: нужна тестовая подпись testsigning on или WHQL/EV сертификат)";
        case ERROR_DRIVER_BLOCKED: return "Driver Blocked (1275: HVCI / Blocklist)";
        default: return "Win32 Error " + std::to_string(err);
    }
}

bool write_embedded_sys_to_file(const std::wstring& path, std::string& err_msg) {
    HRSRC res = FindResourceW(nullptr, MAKEINTRESOURCEW(IDR_DMA_AUDIT_SYS), RT_RCDATA);
    if (!res) {
        err_msg = "Embedded dma_audit_drv.sys resource not compiled into exe (WDK missing at build time)";
        return false;
    }
    DWORD sz = SizeofResource(nullptr, res);
    HGLOBAL hg = LoadResource(nullptr, res);
    const void* ptr = hg ? LockResource(hg) : nullptr;
    if (!ptr || sz < 512) {
        err_msg = "Invalid embedded driver resource";
        return false;
    }
    std::ofstream ofs(path.c_str(), std::ios::binary | std::ios::trunc);
    if (!ofs) {
        err_msg = "Failed to write temp driver file";
        return false;
    }
    ofs.write(reinterpret_cast<const char*>(ptr), static_cast<std::streamsize>(sz));
    if (!ofs) {
        err_msg = "Write failed";
        return false;
    }
    return true;
}

} // namespace

bool has_embedded_driver_resource() {
    return FindResourceW(nullptr, MAKEINTRESOURCEW(IDR_DMA_AUDIT_SYS), RT_RCDATA) != nullptr;
}

bool extract_embedded_driver(const std::string& out_path, std::string& err_msg) {
    return write_embedded_sys_to_file(utf8_to_wide(out_path), err_msg);
}

RdtscProfile analyze_rdtsc_profile(const uint32_t* cycles, size_t count) {
    RdtscProfile p{};
    if (!cycles || count == 0) return p;

    std::vector<uint32_t> all(cycles, cycles + count);
    std::sort(all.begin(), all.end());
    p.min_cycles = all.front();
    p.p50_cycles = percentile_sorted(all, 0.50);
    p.p95_cycles = percentile_sorted(all, 0.95);
    p.p99_cycles = percentile_sorted(all, 0.99);
    p.max_cycles = all.back();

    if (count >= 64) {
        std::vector<uint32_t> std_part(cycles, cycles + 64);
        std::sort(std_part.begin(), std_part.end());
        p.std_p50_cycles = percentile_sorted(std_part, 0.50);
    }
    if (count > 64) {
        std::vector<uint32_t> ext_part(cycles + 64, cycles + count);
        std::sort(ext_part.begin(), ext_part.end());
        p.ext_p50_cycles = percentile_sorted(ext_part, 0.50);
    }

    uint32_t thresh = std::max(p.p50_cycles * 4u, p.p50_cycles + 2500u);
    for (size_t i = 0; i < count; ++i) {
        if (cycles[i] > thresh) ++p.outlier_count;
    }
    return p;
}

KernelProbeSession::~KernelProbeSession() {
    close();
}

void KernelProbeSession::close() {
    if (h_dev_ != INVALID_HANDLE_VALUE) {
        CloseHandle(h_dev_);
        h_dev_ = INVALID_HANDLE_VALUE;
    }
    if (we_created_service_ && !keep_driver_) {
        SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
        if (scm) {
            SC_HANDLE svc = OpenServiceW(scm, DMA_AUDIT_SERVICE_NAME, SERVICE_STOP | DELETE);
            if (svc) {
                SERVICE_STATUS ss{};
                ControlService(svc, SERVICE_CONTROL_STOP, &ss);
                DeleteService(svc);
                CloseServiceHandle(svc);
            }
            CloseServiceHandle(scm);
        }
        if (!temp_sys_path_.empty()) {
            DeleteFileW(temp_sys_path_.c_str());
        }
    }
    we_created_service_ = false;
}

bool KernelProbeSession::open_or_load(bool try_load_embedded, bool keep_driver) {
    keep_driver_ = keep_driver;
    status_.embedded_present = has_embedded_driver_resource();

    h_dev_ = CreateFileW(DMA_AUDIT_USER_PATH, GENERIC_READ | GENERIC_WRITE,
                         FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h_dev_ == INVALID_HANDLE_VALUE && try_load_embedded && status_.embedded_present) {
        wchar_t tmp_dir[MAX_PATH] = {};
        GetTempPathW(MAX_PATH, tmp_dir);
        temp_sys_path_ = std::wstring(tmp_dir) + L"dma_audit_drv.sys";

        std::string werr;
        if (!write_embedded_sys_to_file(temp_sys_path_, werr)) {
            status_.message = werr;
            return false;
        }

        SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CREATE_SERVICE | SC_MANAGER_CONNECT);
        if (!scm) {
            DWORD e = GetLastError();
            DeleteFileW(temp_sys_path_.c_str());
            status_.message = "OpenSCManager: " + win32_err_text(e);
            return false;
        }

        SC_HANDLE svc = CreateServiceW(
            scm, DMA_AUDIT_SERVICE_NAME, L"DMA Audit Read-Only Probe Driver",
            SERVICE_START | SERVICE_STOP | DELETE, SERVICE_KERNEL_DRIVER, SERVICE_DEMAND_START,
            SERVICE_ERROR_NORMAL, temp_sys_path_.c_str(), nullptr, nullptr, nullptr, nullptr, nullptr);
        if (!svc && GetLastError() == ERROR_SERVICE_EXISTS) {
            svc = OpenServiceW(scm, DMA_AUDIT_SERVICE_NAME, SERVICE_START | SERVICE_STOP | DELETE);
        }
        if (!svc) {
            DWORD e = GetLastError();
            CloseServiceHandle(scm);
            DeleteFileW(temp_sys_path_.c_str());
            status_.message = "CreateService: " + win32_err_text(e);
            return false;
        }

        we_created_service_ = true;
        BOOL started = StartServiceW(svc, 0, nullptr);
        DWORD start_err = started ? ERROR_SUCCESS : GetLastError();
        if (!started && start_err != ERROR_SERVICE_ALREADY_RUNNING) {
            DeleteService(svc);
            CloseServiceHandle(svc);
            CloseServiceHandle(scm);
            DeleteFileW(temp_sys_path_.c_str());
            we_created_service_ = false;
            status_.message = "StartService: " + win32_err_text(start_err);
            return false;
        }
        CloseServiceHandle(svc);
        CloseServiceHandle(scm);

        h_dev_ = CreateFileW(DMA_AUDIT_USER_PATH, GENERIC_READ | GENERIC_WRITE,
                             FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h_dev_ == INVALID_HANDLE_VALUE) {
            DWORD e = GetLastError();
            close();
            status_.message = "Device open after load: " + win32_err_text(e);
            return false;
        }
        status_.loaded_by_us = true;
    }

    if (h_dev_ == INVALID_HANDLE_VALUE) {
        if (status_.message.empty()) {
            status_.message = status_.embedded_present
                ? "Ring-0 driver inactive (pass --ring0 as Admin with TestSigning/signed .sys)"
                : "Ring-0 driver not embedded";
        }
        return false;
    }

    DMA_DRV_VERSION_OUT vo{};
    DWORD got = 0;
    if (!DeviceIoControl(h_dev_, IOCTL_DMA_GET_VERSION, nullptr, 0, &vo, sizeof(vo), &got, nullptr) ||
        got < sizeof(vo)) {
        close();
        status_.message = "IOCTL_DMA_GET_VERSION failed";
        return false;
    }

    status_.available = true;
    status_.drv_version = vo.version;
    status_.qpc_freq_hz = vo.qpc_freq_hz;
    status_.message = status_.loaded_by_us ? "Ring-0 loaded (embedded)" : "Ring-0 connected";
    return true;
}

std::vector<DMA_ECAM_DEV_ENTRY> KernelProbeSession::scan_ecam(uint16_t segment, uint64_t ecam_base, uint8_t start_bus, uint8_t end_bus) {
    std::vector<DMA_ECAM_DEV_ENTRY> out;
    if (!is_open() || ecam_base == 0) return out;
    DMA_ECAM_SCAN_IN in{ecam_base, segment, start_bus, end_bus, 0};
    DMA_ECAM_SCAN_OUT res{};
    DWORD got = 0;
    if (DeviceIoControl(h_dev_, IOCTL_DMA_SCAN_ECAM, &in, sizeof(in), &res, sizeof(res), &got, nullptr) &&
        got >= sizeof(uint32_t) * 2) {
        uint32_t n = std::min<uint32_t>(res.count, DMA_MAX_ECAM_ENTRIES);
        out.assign(res.entries, res.entries + n);
    }
    return out;
}

Ring0CfgRead KernelProbeSession::read_cfg_timed(uint64_t ecam_base, uint8_t start_bus, uint8_t bus, uint8_t dev, uint8_t fn) {
    Ring0CfgRead r;
    if (!is_open() || ecam_base == 0) return r;
    DMA_CFG_READ_IN in{ecam_base, start_bus, bus, dev, fn};
    std::vector<uint8_t> out_buf(sizeof(DMA_CFG_READ_OUT));
    DWORD got = 0;
    if (DeviceIoControl(h_dev_, IOCTL_DMA_READ_CFG_TIMED, &in, sizeof(in),
                        out_buf.data(), static_cast<DWORD>(out_buf.size()), &got, nullptr) &&
        got >= sizeof(DMA_CFG_READ_OUT)) {
        const auto* raw_out = reinterpret_cast<const DMA_CFG_READ_OUT*>(out_buf.data());
        r.ok = true;
        r.raw_4k.assign(raw_out->data, raw_out->data + 4096);
        r.timing = analyze_rdtsc_profile(raw_out->cycles, 1024);
    }
    return r;
}

Ring0BarPeek KernelProbeSession::peek_bar_timed(uint64_t phys_addr, uint32_t byte_len) {
    Ring0BarPeek r;
    if (!is_open() || phys_addr == 0 || byte_len == 0) return r;
    uint32_t clen = std::min<uint32_t>(256, (byte_len + 3u) & ~3u);
    DMA_BAR_PEEK_IN in{phys_addr, clen, 0};
    DMA_BAR_PEEK_OUT out{};
    DWORD got = 0;
    if (DeviceIoControl(h_dev_, IOCTL_DMA_PEEK_BAR_TIMED, &in, sizeof(in), &out, sizeof(out), &got, nullptr) &&
        got >= sizeof(out)) {
        r.ok = true;
        r.data.assign(out.data, out.data + out.byte_len);
        auto prof = analyze_rdtsc_profile(out.cycles, out.byte_len / 4);
        r.p50_cycles = prof.p50_cycles;
        r.max_cycles = prof.max_cycles;
        r.all_ff = true;
        r.all_zero = true;
        for (uint8_t b : r.data) {
            if (b != 0xFF) r.all_ff = false;
            if (b != 0x00) r.all_zero = false;
        }
    }
    return r;
}

Ring0IommuHw KernelProbeSession::read_iommu_mmio(uint64_t phys_base, bool is_intel) {
    Ring0IommuHw r;
    if (!is_open() || phys_base == 0) return r;
    DMA_IOMMU_MMIO_IN in{phys_base, is_intel ? 1u : 0u, 0};
    DMA_IOMMU_MMIO_OUT out{};
    DWORD got = 0;
    if (DeviceIoControl(h_dev_, IOCTL_DMA_READ_IOMMU_MMIO, &in, sizeof(in), &out, sizeof(out), &got, nullptr) &&
        got >= sizeof(out)) {
        r.ok = true;
        r.hw_enabled = out.hw_enabled != 0;
        r.cap = out.cap_or_info;
        r.ctrl_or_ecap = out.ecap_or_ctrl;
        r.status_reg = out.gsts_or_stat;
    }
    return r;
}

} // namespace dma
