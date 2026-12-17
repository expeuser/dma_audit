#include "tui.hpp"
#include "known_ids.hpp"

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <fstream>
#include <iostream>
#include <set>
#include <sstream>
#include <thread>
#include <unordered_map>
#include <unordered_set>

namespace dma {

namespace {

struct Palette {
    bool color = true;
    const char* reset()  const { return color ? "\x1b[0m" : ""; }
    const char* bold()   const { return color ? "\x1b[1m" : ""; }
    const char* dim()    const { return color ? "\x1b[38;5;242m" : ""; }
    const char* border() const { return color ? "\x1b[38;5;240m" : ""; }
    const char* accent() const { return color ? "\x1b[38;5;39m" : ""; }
    const char* white()  const { return color ? "\x1b[38;5;255m" : ""; }
    const char* crit()   const { return color ? "\x1b[38;5;196m" : ""; }
    const char* high()   const { return color ? "\x1b[38;5;208m" : ""; }
    const char* med()    const { return color ? "\x1b[38;5;220m" : ""; }
    const char* low()    const { return color ? "\x1b[38;5;117m" : ""; }
    const char* ok()     const { return color ? "\x1b[38;5;42m" : ""; }
    const char* sel_bg() const { return color ? "\x1b[48;5;236m" : ""; }
    const char* diff_bg()const { return color ? "\x1b[48;5;52;38;5;255m" : ""; }
};

const char* sev_color(const Palette& p, Severity s) {
    switch (s) {
        case Severity::Critical: return p.crit();
        case Severity::High:     return p.high();
        case Severity::Medium:   return p.med();
        case Severity::Low:      return p.low();
        default:                 return p.dim();
    }
}

const char* verdict_color(const Palette& p, const std::string& v) {
    if (v == "DETECTED")   return p.crit();
    if (v == "SUSPICIOUS") return p.high();
    if (v == "WATCH")      return p.med();
    return p.ok();
}

std::string repeat_str(const char* s, int count) {
    std::string out;
    for (int i = 0; i < count; ++i) out += s;
    return out;
}

std::string format_link(const PciDeviceInfo& d) {
    if (!d.current_link_speed.has_value() && !d.max_link_speed.has_value()) return "-";
    uint32_t cs = d.current_link_speed.value_or(0);
    uint32_t cw = d.current_link_width.value_or(0);
    uint32_t ms = d.max_link_speed.value_or(0);
    uint32_t mw = d.max_link_width.value_or(0);
    std::ostringstream oss;
    oss << "G" << cs << "x" << cw;
    if (ms != cs || mw != cw) oss << "/G" << ms << "x" << mw;
    return oss.str();
}

std::string format_irq_summary(const PciDeviceInfo& d) {
    if (!d.interrupt_support.has_value()) return "-";
    uint32_t sup = *d.interrupt_support;
    std::string s;
    if (sup & 4) s += "MSI-X";
    else if (sup & 2) s += "MSI";
    else if (sup & 1) s += "INTx";
    else s += "None";
    if (d.interrupt_msg_max.has_value() && *d.interrupt_msg_max > 0) {
        s += "(" + std::to_string(*d.interrupt_msg_max) + ")";
    }
    return s;
}

std::string format_bars_summary(const PciDeviceInfo& d) {
    int cnt = 0;
    uint64_t total = 0;
    for (const auto& b : d.bars) {
        if (b.is_bridge_window) continue;
        ++cnt;
        if (!b.is_io) total += b.size;
    }
    if (cnt == 0) return "0 BAR";
    return std::to_string(cnt) + " (" + format_bytes(total) + ")";
}

void get_console_size(int& cols, int& rows) {
    CONSOLE_SCREEN_BUFFER_INFO csbi{};
    if (GetConsoleScreenBufferInfo(GetStdHandle(STD_OUTPUT_HANDLE), &csbi)) {
        cols = csbi.srWindow.Right - csbi.srWindow.Left + 1;
        rows = csbi.srWindow.Bottom - csbi.srWindow.Top + 1;
    }
    if (cols < 80) cols = 80;
    if (rows < 24) rows = 24;
}

AuditParams to_audit_params(const CliOptions& opts) {
    AuditParams ap;
    ap.no_probes = opts.no_probes;
    ap.try_ring0 = opts.try_ring0;
    ap.keep_driver = opts.keep_driver;
    if (!opts.cfg_path.empty()) ap.cfg_file = opts.cfg_path;
    if (!opts.cfg_dir.empty())  ap.cfg_dir = opts.cfg_dir;
    if (!opts.diff_donor.empty()) ap.diff_donor = opts.diff_donor;
    if (!opts.diff_card.empty())  ap.diff_card = opts.diff_card;
    return ap;
}

enum class FilterMode {
    EndpointsOnly = 0,
    FlaggedOnly = 1,
    AllDevices = 2
};

enum class TabMode {
    Devices = 0,
    Tree = 1,
    SystemAcpi = 2,
    UsbGhosts = 3,
    CfgSpace = 4
};

std::vector<size_t> build_filtered_indices(const SystemAuditReport& rep, FilterMode fm) {
    std::vector<size_t> idx;
    for (size_t i = 0; i < rep.devices.size(); ++i) {
        const auto& ad = rep.devices[i];
        if (fm == FilterMode::FlaggedOnly && ad.risk_score == 0 && !ad.dev.has_problem) continue;
        if (fm == FilterMode::EndpointsOnly && ad.is_bridge && ad.risk_score == 0) continue;
        idx.push_back(i);
    }
    return idx;
}

void append_device_detail_lines(const AuditedDevice& ad, const Palette& p, int width, std::vector<std::string>& lines) {
    const auto& d = ad.dev;
    int w = std::max(40, width);

    std::string title = d.bdf_str + "  " + hex16(d.vendor_id) + ":" + hex16(d.device_id) +
                        "  [" + hex16(d.subsys_vid) + ":" + hex16(d.subsys_did) + "]  Rev " + hex8(d.rev_id);
    if (!d.physical_slot_name.empty()) {
        title += "  Slot=" + d.physical_slot_name;
    }
    std::string name = !d.friendly_name.empty() ? d.friendly_name :
                       (!d.device_desc.empty() ? d.device_desc : lookup_vendor_name(d.vendor_id));

    lines.push_back(std::string(p.bold()) + p.white() + fit_utf8(title, w - 18) + p.reset() +
                    "  " + verdict_color(p, ad.verdict) + p.bold() + "[" + ad.verdict + " " +
                    std::to_string(ad.risk_score) + "/100]" + p.reset());
    lines.push_back(std::string(p.dim()) + "Name: " + p.reset() + fit_utf8(name, w - 8) +
                    p.dim() + "  (" + lookup_vendor_name(d.vendor_id) + ")" + p.reset());

    std::string cls_str = d.base_class.has_value()
        ? (hex8(*d.base_class) + ":" + hex8(d.sub_class.value_or(0)) + ":" + hex8(d.prog_if.value_or(0)) +
           " " + lookup_pci_class_name(*d.base_class, d.sub_class.value_or(0), d.prog_if.value_or(0)))
        : "Unknown";
    lines.push_back(std::string(p.dim()) + "Class: " + p.reset() + cls_str +
                    p.dim() + "  Type: " + p.reset() +
                    (d.pcie_device_type.has_value() ? pcie_device_type_name(*d.pcie_device_type) : "-"));

    lines.push_back(std::string(p.dim()) + "Driver: " + p.reset() +
                    (d.service_name.empty() ? "<none>" : d.service_name) +
                    "  " + (d.driver_provider.empty() ? "-" : d.driver_provider) +
                    "  v" + (d.driver_version.empty() ? "-" : d.driver_version) +
                    "  Sig=" + driver_sig_str(d.driver_sig_status) +
                    "  " + (d.has_problem ? (std::string(p.crit()) + problem_code_desc(d.problem_code) + p.reset())
                                          : (std::string(p.ok()) + "Status=OK" + p.reset())));

    if (!d.first_install_str.empty() || !d.last_arrival_str.empty()) {
        lines.push_back(std::string(p.dim()) + "Time: " + p.reset() +
                        "FirstInstall=" + (d.first_install_str.empty() ? "-" : d.first_install_str) +
                        "  LastArrival=" + (d.last_arrival_str.empty() ? "-" : d.last_arrival_str) +
                        "  Match=" + (d.matching_device_id.empty() ? "-" : fit_utf8(d.matching_device_id, 38)));
    }

    std::string link_s = "Cur=" + (d.current_link_speed ? std::string(link_speed_str(*d.current_link_speed)) + " x" + std::to_string(d.current_link_width.value_or(0)) : "-") +
                         "  Max=" + (d.max_link_speed ? std::string(link_speed_str(*d.max_link_speed)) + " x" + std::to_string(d.max_link_width.value_or(0)) : "-") +
                         "  MPS=" + (d.current_payload_size ? payload_size_str(*d.current_payload_size) : "-") +
                         "/" + (d.max_payload_size ? payload_size_str(*d.max_payload_size) : "-") +
                         "  MRRS=" + (d.max_read_request_size ? payload_size_str(*d.max_read_request_size) : "-");
    lines.push_back(std::string(p.dim()) + "PCIe: " + p.reset() + fit_utf8(link_s, w - 7));

    std::string dsn_s = d.serial_number.has_value() ? ("0x" + hex64(*d.serial_number)) : "<absent>";
    std::string caps_s = "DSN=" + dsn_s +
                         "  IRQ=" + format_irq_summary(d) +
                         "  AER=" + (d.aer_present.has_value() ? (*d.aer_present ? "Yes" : "No") : "-") +
                         "  ASPM=" + (d.supported_link_substate.has_value() ? decode_link_substates(*d.supported_link_substate) : "-") +
                         "  D3=" + (d.has_power_data ? (device_power_state_str(d.pd_most_recent_state) + "(0x" + hex8(static_cast<uint8_t>(d.pd_capabilities)) + ")") : "-");
    lines.push_back(std::string(p.dim()) + "Caps: " + p.reset() + fit_utf8(caps_s, w - 7));

    if (!ad.parent_bdf.empty() || d.bar_types_raw.has_value() || d.aer_uncorr_mask.has_value()) {
        std::string extra = "";
        if (!ad.parent_bdf.empty()) extra += "Parent=" + ad.parent_bdf + "  ";
        if (d.bar_types_raw.has_value()) extra += "BarTypes=[" + decode_bar_types(*d.bar_types_raw) + "]  ";
        if (d.aer_uncorr_mask.has_value()) extra += "AER_UncMsk=0x" + hex32(*d.aer_uncorr_mask) + " ";
        if (!d.children_instance_ids.empty()) extra += "Children=" + std::to_string(d.children_instance_ids.size());
        lines.push_back(std::string(p.dim()) + "Tree: " + p.reset() + fit_utf8(extra, w - 7));
    }

    if (ad.active_probe.probed || !ad.whea_errors.empty() || ad.ring0_cfg_timing.has_value()) {
        std::ostringstream ps;
        if (ad.active_probe.probed) {
            ps << (ad.active_probe.passed ? p.ok() : p.crit()) << "[" << ad.active_probe.probe_kind
               << (ad.active_probe.passed ? " OK" : " FAIL") << " "
               << std::fixed << std::setprecision(1) << ad.active_probe.latency_ms << "ms] " << p.reset()
               << ad.active_probe.summary << "  ";
        }
        if (!ad.whea_errors.empty()) {
            ps << p.crit() << "WHEA-17=" << ad.whea_errors.size() << " " << p.reset();
        }
        if (ad.ring0_cfg_timing.has_value()) {
            const auto& rt = *ad.ring0_cfg_timing;
            ps << p.accent() << "R0_CFG(p50=" << rt.p50_cycles << "c,p99=" << rt.p99_cycles << "c,out=" << rt.outlier_count << ") " << p.reset();
        }
        if (ad.ring0_bar0_peek.has_value() && ad.ring0_bar0_peek->ok) {
            ps << "R0_BAR0(" << ad.ring0_bar0_peek->p50_cycles << "c"
               << (ad.ring0_bar0_peek->all_ff ? ",FF" : (ad.ring0_bar0_peek->all_zero ? ",ZERO" : ",OK")) << ")";
        }
        lines.push_back(std::string(p.dim()) + "Probe:" + p.reset() + " " + ps.str());
    }

    if (!d.bars.empty()) {
        std::ostringstream bs;
        int idx = 0;
        for (const auto& b : d.bars) {
            if (b.is_bridge_window) continue;
            if (idx++ > 0) bs << " | ";
            bs << (b.is_io ? "IO " : (b.is_64bit ? "M64 " : "M32 "))
               << "0x" << hex64(b.base) << " (" << format_bytes(b.size)
               << (b.is_prefetchable ? ",PF" : "") << ")";
        }
        if (idx > 0) {
            lines.push_back(std::string(p.dim()) + "BARs: " + p.reset() + fit_utf8(bs.str(), w - 7));
        }
    }

    lines.push_back(std::string(p.border()) + repeat_str("─", std::min(w, 120)) + p.reset());

    if (ad.findings.empty()) {
        lines.push_back(std::string(p.ok()) + "  [PASS] Аномалий по эвристикам античита не обнаружено." + p.reset());
    } else {
        for (const auto& f : ad.findings) {
            lines.push_back(std::string(sev_color(p, f.severity)) + p.bold() + "[" + severity_tag(f.severity) + "] " +
                            f.code + " " + p.white() + fit_utf8(f.title, w - 18) + p.reset());
            lines.push_back(std::string(p.dim()) + "       Факт: " + p.reset() + fit_utf8(f.evidence, w - 14));
            lines.push_back(std::string(p.dim()) + "       Риск: " + p.reset() + fit_utf8(f.why, w - 14));
            if (!f.fix.empty()) {
                lines.push_back(std::string(p.accent()) + "       Фикс: " + p.reset() + fit_utf8(f.fix, w - 14));
            }
        }
    }
}

const char* region_color(const Palette& p, CfgRegionKind k) {
    switch (k) {
        case CfgRegionKind::Header:     return p.accent();
        case CfgRegionKind::StdCap:     return p.ok();
        case CfgRegionKind::ExtCap:     return p.low();
        case CfgRegionKind::DsnCap:     return p.med();
        case CfgRegionKind::MsixCap:    return p.high();
        case CfgRegionKind::VsecDanger: return p.crit();
        default:                        return p.dim();
    }
}

void append_hex_dump_lines(const CfgAuditResult& ca, const std::unordered_set<size_t>* diff_set,
                           const Palette& p, std::vector<std::string>& lines) {
    lines.push_back(std::string(p.bold()) + p.accent() + "Hex + ASCII Map (" + std::to_string(ca.raw.size()) + " B):" + p.reset() +
                    "  " + p.accent() + "[Hdr]" + p.reset() + " " + p.ok() + "[StdCap]" + p.reset() +
                    " " + p.low() + "[ExtCap]" + p.reset() + " " + p.med() + "[DSN]" + p.reset() +
                    " " + p.high() + "[MSI-X]" + p.reset() + " " + p.crit() + "[VSEC/Diff]" + p.reset());

    for (size_t base = 0; base < ca.raw.size(); base += 16) {
        // Collapse consecutive completely-zero lines inside 0x100..0xFFF to keep view readable unless diff hits them
        bool all_zero = true;
        for (size_t j = 0; j < 16 && base + j < ca.raw.size(); ++j) {
            if (ca.raw[base + j] != 0 || (diff_set && diff_set->count(base + j))) {
                all_zero = false;
                break;
            }
        }
        if (all_zero && base >= 0x100 && base + 16 < ca.raw.size()) {
            // Check if previous line was already skipped marker
            if (!lines.empty() && lines.back().find("... [00]") != std::string::npos) continue;
            if (base > 0x100) {
                lines.push_back(std::string(p.dim()) + "  0x" + hex16(static_cast<uint16_t>(base)) + ":  ... [00] ..." + p.reset());
                continue;
            }
        }

        std::ostringstream ls;
        ls << p.dim() << "  0x" << hex16(static_cast<uint16_t>(base)) << ": " << p.reset();
        for (size_t j = 0; j < 16; ++j) {
            if (j == 8) ls << " ";
            size_t idx = base + j;
            if (idx < ca.raw.size()) {
                bool is_diff = diff_set && (diff_set->count(idx) > 0);
                CfgRegionKind rk = (idx < ca.region_map.size()) ? ca.region_map[idx] : CfgRegionKind::ZeroOrEmpty;
                const char* col = is_diff ? p.diff_bg() : (ca.raw[idx] == 0 && rk == CfgRegionKind::ZeroOrEmpty ? p.dim() : region_color(p, rk));
                ls << col << hex8(ca.raw[idx]) << p.reset() << " ";
            } else {
                ls << "   ";
            }
        }
        ls << " " << p.dim() << "|" << p.reset();
        for (size_t j = 0; j < 16 && base + j < ca.raw.size(); ++j) {
            uint8_t c = ca.raw[base + j];
            ls << ((c >= 0x20 && c < 0x7F) ? static_cast<char>(c) : '.');
        }
        ls << p.dim() << "|" << p.reset();
        lines.push_back(ls.str());
    }
}

void append_cfg_audit_lines(const CfgAuditResult& ca, const Palette& p, int w, std::vector<std::string>& lines, bool with_hex) {
    if (!ca.loaded) {
        lines.push_back(std::string(p.dim()) + "Config space файл не загружен. Запусти с: dma_audit --cfg <dump.bin|lspci.txt>" + p.reset());
        for (const auto& f : ca.findings) {
            lines.push_back(std::string(p.crit()) + f.title + ": " + f.evidence + p.reset());
        }
        return;
    }

    lines.push_back(std::string(p.bold()) + p.white() + "Файл: " + ca.path + " (" + std::to_string(ca.byte_size) + " B, " + ca.input_format + ")" + p.reset());
    lines.push_back("VID:DID=" + hex16(ca.vendor_id) + ":" + hex16(ca.device_id) +
                    "  Subsys=" + hex16(ca.subsys_vid) + ":" + hex16(ca.subsys_did) +
                    "  Rev=" + hex8(ca.rev_id) +
                    "  CC=" + hex8(ca.base_class) + ":" + hex8(ca.sub_class) + ":" + hex8(ca.prog_if) +
                    "  Cmd=0x" + hex16(ca.command) + " Sta=0x" + hex16(ca.status));

    if (ca.has_dsn) lines.push_back("DSN (0x0003): 0x" + hex64(ca.dsn));
    if (ca.has_msix) {
        lines.push_back("MSI-X: Vectors=" + std::to_string(ca.msix_table_size) +
                        " Table=BAR" + std::to_string(ca.msix_table_bir) + "+0x" + hex32(ca.msix_table_offset) +
                        " PBA=BAR" + std::to_string(ca.msix_pba_bir) + "+0x" + hex32(ca.msix_pba_offset));
    }

    lines.push_back("");
    lines.push_back(std::string(p.accent()) + "Standard Capabilities (" + std::to_string(ca.std_caps.size()) + "):" + p.reset());
    for (const auto& sc : ca.std_caps) {
        lines.push_back("  @0x" + hex8(sc.offset) + " ID=0x" + hex8(sc.id) + " " + sc.name +
                        (sc.details.empty() ? "" : ("  [" + sc.details + "]")));
    }

    lines.push_back(std::string(p.accent()) + "Extended Capabilities (" + std::to_string(ca.ext_caps.size()) + "):" + p.reset());
    for (const auto& ec : ca.ext_caps) {
        lines.push_back("  @0x" + hex16(ec.offset) + " ID=0x" + hex16(ec.id) + " v" + std::to_string(ec.version) + " " +
                        ec.name + (ec.details.empty() ? "" : ("  [" + ec.details + "]")));
    }

    lines.push_back("");
    lines.push_back(std::string(p.accent()) + "Аудит Config Space (" + std::to_string(ca.findings.size()) + "):" + p.reset());
    if (ca.findings.empty()) {
        lines.push_back(std::string(p.ok()) + "  [PASS] Структурных ошибок в Config Space не найдено." + p.reset());
    } else {
        for (const auto& f : ca.findings) {
            lines.push_back(std::string(sev_color(p, f.severity)) + "[" + severity_tag(f.severity) + "] " + f.code + " " +
                            p.white() + fit_utf8(f.title, w - 16) + p.reset());
            lines.push_back(std::string(p.dim()) + "  Факт: " + p.reset() + f.evidence +
                            p.dim() + " | " + p.reset() + f.why);
            if (!f.fix.empty()) lines.push_back(std::string(p.accent()) + "  Фикс: " + p.reset() + f.fix);
        }
    }

    if (with_hex) {
        lines.push_back("");
        append_hex_dump_lines(ca, nullptr, p, lines);
    }
}

void append_diff_lines(const CfgDiffResult& dr, const Palette& p, std::vector<std::string>& lines, bool with_hex) {
    if (!dr.valid) {
        lines.push_back(std::string(p.crit()) + "Не удалось загрузить оба дампа для --diff (проверь пути к donor и card)" + p.reset());
        return;
    }
    lines.push_back(std::string(p.bold()) + p.accent() + "DONOR vs CARD DIFF" + p.reset() +
                    "  Donor=" + dr.donor.path + " (" + hex16(dr.donor.vendor_id) + ":" + hex16(dr.donor.device_id) + ")" +
                    "  Card=" + dr.card.path + " (" + hex16(dr.card.vendor_id) + ":" + hex16(dr.card.device_id) + ")" +
                    "  DiffBytes=" + std::to_string(dr.differing_bytes));
    lines.push_back("");

    if (dr.entries.empty()) {
        lines.push_back(std::string(p.ok()) + "  [PASS] Ключевые PCIe заголовки и цепочки Capabilities совпадают с донором." + p.reset());
    } else {
        for (const auto& e : dr.entries) {
            lines.push_back(std::string(sev_color(p, e.severity)) + "[" + severity_tag(e.severity) + "] " +
                            p.white() + e.field + p.dim() + " (" + e.offset_str + ")" + p.reset());
            lines.push_back("  Donor: " + std::string(p.ok()) + e.donor_val + p.reset() +
                            "  |  Card: " + std::string(p.crit()) + e.card_val + p.reset());
            lines.push_back(std::string(p.dim()) + "  Note:  " + p.reset() + e.note);
        }
    }

    if (with_hex) {
        lines.push_back("");
        std::unordered_set<size_t> diff_set(dr.diff_offsets.begin(), dr.diff_offsets.end());
        append_hex_dump_lines(dr.card, &diff_set, p, lines);
    }
}

void append_dfs_tree_lines(const SystemAuditReport& rep, const Palette& p, int cols, std::vector<std::string>& lines) {
    lines.push_back(std::string(p.bold()) + p.accent() + "Recursive PCIe Topology (ACPI Root -> Bridges -> Endpoints -> Children)" + p.reset());

    std::unordered_map<std::string, size_t> id_to_idx;
    std::unordered_map<std::string, std::vector<size_t>> parent_to_children;
    for (size_t i = 0; i < rep.devices.size(); ++i) {
        id_to_idx[to_upper_ascii(rep.devices[i].dev.instance_id)] = i;
    }

    std::vector<size_t> roots;
    for (size_t i = 0; i < rep.devices.size(); ++i) {
        std::string par = to_upper_ascii(rep.devices[i].dev.parent_instance_id);
        if (id_to_idx.find(par) != id_to_idx.end()) {
            parent_to_children[par].push_back(i);
        } else {
            roots.push_back(i);
        }
    }

    auto walk = [&](auto& self, size_t idx, const std::string& prefix, bool is_last) -> void {
        const auto& ad = rep.devices[idx];
        const auto& d = ad.dev;
        std::string branch = prefix + (is_last ? "└─ " : "├─ ");
        std::string next_prefix = prefix + (is_last ? "   " : "│  ");

        std::ostringstream ls;
        ls << branch << d.bdf_str << " " << hex16(d.vendor_id) << ":" << hex16(d.device_id)
           << " [" << ad.verdict << " " << ad.risk_score << "] ";
        if (!d.physical_slot_name.empty()) ls << "{" << d.physical_slot_name << "} ";
        ls << (d.friendly_name.empty() ? d.device_desc : d.friendly_name)
           << " (" << format_link(d) << ")";
        lines.push_back(std::string(verdict_color(p, ad.verdict)) + fit_utf8(ls.str(), cols - 2) + p.reset());

        const auto& pci_kids = parent_to_children[to_upper_ascii(d.instance_id)];
        // Collect non-PCI children (like USB\ROOT_HUB30, SCSI\DISK)
        std::vector<std::string> leaf_kids;
        for (const auto& cid : d.children_instance_ids) {
            if (id_to_idx.find(to_upper_ascii(cid)) == id_to_idx.end()) {
                leaf_kids.push_back(cid);
            }
        }

        size_t total_kids = pci_kids.size() + leaf_kids.size();
        for (size_t k = 0; k < pci_kids.size(); ++k) {
            self(self, pci_kids[k], next_prefix, (k + 1 == total_kids));
        }
        for (size_t k = 0; k < leaf_kids.size(); ++k) {
            bool last_leaf = (pci_kids.size() + k + 1 == total_kids);
            lines.push_back(std::string(p.dim()) + next_prefix + (last_leaf ? "└─ " : "├─ ") +
                            fit_utf8(leaf_kids[k], cols - 2 - static_cast<int>(next_prefix.size()) - 3) + p.reset());
        }
    };

    for (size_t r = 0; r < roots.size(); ++r) {
        walk(walk, roots[r], "", (r + 1 == roots.size()));
    }
}

void draw_tui_frame(const SystemAuditReport& rep, const Palette& p,
                    TabMode tab, FilterMode fm,
                    const std::vector<size_t>& filtered,
                    size_t selected_idx, int detail_scroll,
                    bool watch_on, const std::string& status_msg) {
    int cols = 120, rows = 36;
    get_console_size(cols, rows);

    std::ostringstream out;
    out << "\x1b[H";

    const auto& sp = rep.posture;
    std::string iommu_str = "None";
    if (sp.dmar.present) iommu_str = "DMAR(VT-d)";
    else if (sp.ivrs.present) iommu_str = "IVRS(AMD-Vi)";

    std::string top_l = std::string(" DMA-AUDIT v3 // ") +
                        (rep.ring0_status.available ? "Ring-0 + Active Probes" : "User-Mode Active Probes") +
                        (watch_on ? " [WATCH]" : "");
    std::string top_r = "CPU:" + sp.cpu_vendor + " | IOMMU:" + iommu_str +
                        " | WHEA17:" + std::to_string(rep.host_telemetry.whea_errors.size()) +
                        " | CRIT:" + std::to_string(rep.critical_count) +
                        " HIGH:" + std::to_string(rep.high_count) + " ";

    out << p.bold() << p.accent() << fit_utf8(top_l, cols / 2) << p.reset();
    int gap = cols - static_cast<int>(utf8_cols(top_l)) - static_cast<int>(utf8_cols(top_r));
    if (gap > 0) out << std::string(static_cast<size_t>(gap), ' ');
    out << p.dim() << fit_utf8(top_r, cols - static_cast<int>(utf8_cols(top_l))) << p.reset() << "\x1b[K\n";

    auto tab_item = [&](TabMode m, const char* key, const char* label) {
        if (tab == m) out << p.sel_bg() << p.bold() << p.accent() << " [" << key << "] " << label << " " << p.reset() << " ";
        else out << p.dim() << " [" << key << "] " << label << " " << p.reset() << " ";
    };
    tab_item(TabMode::Devices, "1", "PCIe Devices");
    tab_item(TabMode::Tree, "2", "DFS Topology");
    tab_item(TabMode::SystemAcpi, "3", "System & SMBIOS");
    tab_item(TabMode::UsbGhosts, "4", ("USB/Ghosts (" + std::to_string(rep.usb.hits.size() + rep.ghost_devices.size()) + ")").c_str());
    tab_item(TabMode::CfgSpace, "5", rep.cfg_diff.has_value() ? "4KB Diff & Hex" : "4KB Hex & Cfg");
    out << "\x1b[K\n";
    out << p.border() << repeat_str("─", cols) << p.reset() << "\x1b[K\n";

    int body_rows = std::max(8, rows - 5);
    int printed = 0;

    if (tab == TabMode::Devices) {
        int list_rows = std::max(5, (body_rows * 44) / 100);
        int detail_rows = body_rows - list_rows - 1;

        const char* f_label = (fm == FilterMode::FlaggedOnly) ? "FLAGGED" :
                              (fm == FilterMode::EndpointsOnly) ? "ENDPOINTS" : "ALL";
        std::string tbl_hdr = " VERDICT   SCORE  BDF       VID:DID    SUBSYS     LINK       BARs          IRQ         DRIVER / SLOT  [" + std::string(f_label) + "]";
        out << p.bold() << p.dim() << fit_utf8(tbl_hdr, cols) << p.reset() << "\x1b[K\n";
        ++printed;

        size_t max_items = static_cast<size_t>(std::max(1, list_rows - 1));
        size_t start = 0;
        if (selected_idx >= max_items) start = selected_idx - max_items + 1;

        for (size_t row_i = 0; row_i < max_items; ++row_i) {
            size_t idx = start + row_i;
            if (idx < filtered.size()) {
                const auto& ad = rep.devices[filtered[idx]];
                const auto& d = ad.dev;
                bool sel = (idx == selected_idx);

                std::ostringstream line;
                line << (sel ? ">" : " ")
                     << pad_utf8(ad.verdict, 10)
                     << pad_utf8(std::to_string(ad.risk_score), 6)
                     << pad_utf8(d.bdf_str, 10)
                     << hex16(d.vendor_id) << ":" << hex16(d.device_id) << "  "
                     << hex16(d.subsys_vid) << ":" << hex16(d.subsys_did) << "  "
                     << pad_utf8(format_link(d), 11)
                     << pad_utf8(format_bars_summary(d), 14)
                     << pad_utf8(format_irq_summary(d), 12)
                     << (d.service_name.empty() ? "-" : d.service_name)
                     << (d.physical_slot_name.empty() ? "" : (" {" + d.physical_slot_name + "}"))
                     << " [" << (d.has_problem ? problem_code_desc(d.problem_code) : "OK") << "]";

                if (sel) out << p.sel_bg() << p.bold();
                out << verdict_color(p, ad.verdict) << fit_utf8(line.str(), cols) << p.reset() << "\x1b[K\n";
            } else if (filtered.empty() && row_i == 0) {
                out << p.ok() << "  Нет устройств под текущим фильтром (нажми [F] для переключения)." << p.reset() << "\x1b[K\n";
            } else {
                out << "\x1b[K\n";
            }
            ++printed;
        }

        out << p.border() << repeat_str("─", cols) << p.reset() << "\x1b[K\n";
        ++printed;

        std::vector<std::string> dlines;
        if (!filtered.empty() && selected_idx < filtered.size()) {
            append_device_detail_lines(rep.devices[filtered[selected_idx]], p, cols - 2, dlines);
        }
        int dstart = std::clamp(detail_scroll, 0, std::max(0, static_cast<int>(dlines.size()) - 1));
        for (int r = 0; r < detail_rows; ++r) {
            int li = dstart + r;
            if (li < static_cast<int>(dlines.size())) out << " " << dlines[static_cast<size_t>(li)] << "\x1b[K\n";
            else out << "\x1b[K\n";
            ++printed;
        }
    } else {
        std::vector<std::string> view_lines;
        if (tab == TabMode::Tree) {
            append_dfs_tree_lines(rep, p, cols, view_lines);
        } else if (tab == TabMode::SystemAcpi) {
            view_lines.push_back(std::string(p.bold()) + p.accent() + "OS Security & DMA Protection Posture" + p.reset());
            view_lines.push_back("OS: " + sp.os_build + "  |  Install: " + (sp.os_install_str.empty() ? "-" : sp.os_install_str) +
                                 "  |  FW: " + sp.firmware_type + "  |  Elevated: " + (sp.is_elevated ? "Yes" : "No"));
            view_lines.push_back("CodeIntegrity=0x" + hex32(sp.ci_options) +
                                 "  TestSign=" + (sp.test_signing ? "ON" : "OFF") +
                                 "  HVCI=" + (sp.hvci_kmci ? "ON" : "OFF") +
                                 "  KDBG=" + (sp.kdbg_enabled ? "ON" : "OFF") +
                                 "  VBS=" + (sp.vbs_running.has_value() ? (*sp.vbs_running ? "ON" : "OFF") : "?"));
            if (!sp.root_buses.empty()) {
                view_lines.push_back("");
                view_lines.push_back(std::string(p.bold()) + p.accent() + "PCIe Root Buses (DEVPKEY_PciRootBus_*)" + p.reset());
                for (const auto& rb : sp.root_buses) {
                    view_lines.push_back("  " + rb.instance_id +
                                         " ExtCfg=" + (rb.ext_config_available ? (*rb.ext_config_available ? "1" : "0") : "?") +
                                         " ASPM=" + (rb.aspm_support ? (*rb.aspm_support ? "1" : "0") : "?") +
                                         " MSI=" + (rb.msi_support ? (*rb.msi_support ? "1" : "0") : "?") +
                                         " NativePCIe=" + (rb.native_pcie_control ? (*rb.native_pcie_control ? "1" : "0") : "?") +
                                         " AER=" + (rb.aer_control ? (*rb.aer_control ? "1" : "0") : "?"));
                }
            }
            if (!sp.smbios_slots.empty()) {
                view_lines.push_back("");
                view_lines.push_back(std::string(p.bold()) + p.accent() + "SMBIOS Type 9 Physical Slots (" + std::to_string(sp.smbios_slots.size()) + ")" + p.reset());
                for (const auto& sl : sp.smbios_slots) {
                    std::string bdf = sl.has_bdf ? (hex8(sl.bus) + ":" + hex8(sl.device) + "." + std::to_string(sl.function)) : "--:--.-";
                    view_lines.push_back("  " + pad_utf8(sl.designation, 16) + " " + pad_utf8(sl.width_str(), 5) +
                                         " " + pad_utf8(sl.usage_str(), 12) + " BDF=" + bdf);
                }
            }
            view_lines.push_back("");
            view_lines.push_back(std::string(p.bold()) + p.accent() + "ACPI MCFG / DMAR / IVRS" + p.reset());
            for (const auto& m : sp.mcfg_entries) {
                view_lines.push_back("  MCFG Seg=" + std::to_string(m.segment_group) +
                                     " Bus=" + std::to_string(m.start_bus) + ".." + std::to_string(m.end_bus) +
                                     " ECAM=0x" + hex64(m.base_address));
            }
            if (sp.dmar.present) {
                view_lines.push_back("  DMAR Flags=0x" + hex8(sp.dmar.flags) + " DRHDs=" + std::to_string(sp.dmar.drhds.size()) + " RMRRs=" + std::to_string(sp.dmar.rmrrs.size()));
            }
            if (sp.ivrs.present) {
                view_lines.push_back("  IVRS IVinfo=0x" + hex32(sp.ivrs.iv_info) + " IVHDs=" + std::to_string(sp.ivrs.ivhds.size()));
            }
            if (!rep.global_findings.empty()) {
                view_lines.push_back("");
                view_lines.push_back(std::string(p.bold()) + p.accent() + "Global Findings" + p.reset());
                for (const auto& gf : rep.global_findings) {
                    view_lines.push_back(std::string(sev_color(p, gf.severity)) + "[" + severity_tag(gf.severity) + "] " +
                                         gf.code + " " + gf.title + " (" + gf.evidence + ")" + p.reset());
                }
            }
        } else if (tab == TabMode::UsbGhosts) {
            view_lines.push_back(std::string(p.bold()) + p.accent() + "USB / FTDI / JTAG Bridges (" + std::to_string(rep.usb.hits.size()) + ")" + p.reset());
            if (rep.usb.hits.empty()) {
                view_lines.push_back(std::string(p.ok()) + "  [PASS] Следов FT601/FT2232/FX3/Xilinx JTAG не обнаружено." + p.reset());
            } else {
                for (const auto& h : rep.usb.hits) {
                    view_lines.push_back(std::string(sev_color(p, h.severity)) + "[" + severity_tag(h.severity) + "] " +
                                         (h.present ? "[LIVE] " : "[HIST] ") + h.bridge_role + " (" + h.instance_id + ")" + p.reset());
                }
            }
            view_lines.push_back("");
            view_lines.push_back(std::string(p.bold()) + p.accent() + "Disconnected / Ghost PCI Devices (" + std::to_string(rep.ghost_devices.size()) + ")" + p.reset());
            for (const auto& g : rep.ghost_devices) {
                std::string gcol = is_fpga_vendor(g.vendor_id) ? p.crit() : p.dim();
                view_lines.push_back(gcol + "  " + hex16(g.vendor_id) + ":" + hex16(g.device_id) +
                                     "  " + g.instance_id + "  " + g.device_desc + p.reset());
            }
        } else if (tab == TabMode::CfgSpace) {
            if (rep.cfg_diff.has_value()) {
                append_diff_lines(*rep.cfg_diff, p, view_lines, true);
            } else if (rep.cfg_audit.has_value()) {
                append_cfg_audit_lines(*rep.cfg_audit, p, cols - 2, view_lines, true);
            } else if (!filtered.empty() && selected_idx < filtered.size() && rep.devices[filtered[selected_idx]].matched_cfg.has_value()) {
                append_cfg_audit_lines(*rep.devices[filtered[selected_idx]].matched_cfg, p, cols - 2, view_lines, true);
            } else {
                view_lines.push_back(std::string(p.dim()) + "Дамп Config Space не загружен." + p.reset());
                view_lines.push_back("Доступные режимы:");
                view_lines.push_back("  dma_audit --cfg <dump.bin|lspci.txt>          (разбор + Hex-карта)");
                view_lines.push_back("  dma_audit --cfg-dir <dir>                     (автопривязка <BDF>.bin/.txt к устройствам)");
                view_lines.push_back("  dma_audit --diff <donor.bin> <card.bin>       (порегистровое и побайтовое сравнение с донором)");
            }
        }

        int vstart = std::clamp(detail_scroll, 0, std::max(0, static_cast<int>(view_lines.size()) - 1));
        for (int r = 0; r < body_rows; ++r) {
            int li = vstart + r;
            if (li < static_cast<int>(view_lines.size())) out << " " << view_lines[static_cast<size_t>(li)] << "\x1b[K\n";
            else out << "\x1b[K\n";
            ++printed;
        }
    }

    while (printed < body_rows) { out << "\x1b[K\n"; ++printed; }

    out << p.border() << repeat_str("─", cols) << p.reset() << "\x1b[K\n";
    std::string foot = " [↑/↓] Select  [PgUp/PgDn] Scroll  [F] Filter  [1-5/Tab] Views  [W] Watch  [R] Rescan  [E] JSON  [Q] Quit";
    if (!status_msg.empty()) foot += " | " + status_msg;
    out << p.dim() << fit_utf8(foot, cols) << p.reset() << "\x1b[K";

    std::cout << out.str() << std::flush;
}

} // namespace

void init_console(bool enable_vt) {
    SetConsoleOutputCP(CP_UTF8);
    SetConsoleCP(CP_UTF8);
    if (enable_vt) {
        HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
        if (hOut != INVALID_HANDLE_VALUE) {
            DWORD mode = 0;
            if (GetConsoleMode(hOut, &mode)) {
                SetConsoleMode(hOut, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
            }
        }
    }
}

int run_interactive_tui(SystemAuditReport& report, const CliOptions& opts) {
    Palette p{!opts.no_color};
    HANDLE hIn = GetStdHandle(STD_INPUT_HANDLE);
    DWORD orig_in_mode = 0;
    GetConsoleMode(hIn, &orig_in_mode);
    SetConsoleMode(hIn, ENABLE_WINDOW_INPUT | ENABLE_EXTENDED_FLAGS);

    std::cout << "\x1b[?1049h\x1b[?25l" << std::flush;

    TabMode tab = (report.cfg_audit.has_value() || report.cfg_diff.has_value()) ? TabMode::CfgSpace : TabMode::Devices;
    FilterMode fm = FilterMode::EndpointsOnly;
    auto filtered = build_filtered_indices(report, fm);
    if (filtered.empty()) {
        fm = FilterMode::AllDevices;
        filtered = build_filtered_indices(report, fm);
    }

    size_t sel = 0;
    int scroll = 0;
    bool watch_on = opts.watch;
    auto last_poll = std::chrono::steady_clock::now();
    std::string status_msg;

    bool running = true;
    while (running) {
        draw_tui_frame(report, p, tab, fm, filtered, sel, scroll, watch_on, status_msg);

        // Wait up to 250ms for console input so --watch ticks cleanly
        DWORD wait_rc = WaitForSingleObject(hIn, watch_on ? 250 : INFINITE);
        if (wait_rc == WAIT_TIMEOUT && watch_on) {
            auto now = std::chrono::steady_clock::now();
            if (now - last_poll >= std::chrono::seconds(2)) {
                last_poll = now;
                size_t old_cnt = report.devices.size();
                size_t old_usb = report.usb.hits.size();
                report = run_full_audit(to_audit_params(opts));
                filtered = build_filtered_indices(report, fm);
                if (sel >= filtered.size() && !filtered.empty()) sel = filtered.size() - 1;
                if (report.devices.size() != old_cnt || report.usb.hits.size() != old_usb) {
                    status_msg = "HOTPLUG CHANGE: PCI=" + std::to_string(report.devices.size()) + " USB=" + std::to_string(report.usb.hits.size());
                } else {
                    status_msg = "Watch tick OK";
                }
            }
            continue;
        }

        INPUT_RECORD rec{};
        DWORD read_cnt = 0;
        if (!ReadConsoleInputW(hIn, &rec, 1, &read_cnt)) break;
        if (rec.EventType == WINDOW_BUFFER_SIZE_EVENT) continue;
        if (rec.EventType != KEY_EVENT || !rec.Event.KeyEvent.bKeyDown) continue;

        WORD vk = rec.Event.KeyEvent.wVirtualKeyCode;
        wchar_t ch = rec.Event.KeyEvent.uChar.UnicodeChar;
        status_msg.clear();

        if (vk == VK_ESCAPE || ch == L'q' || ch == L'Q' || ch == L'й' || ch == L'Й') {
            running = false;
        } else if (ch == L'1') {
            tab = TabMode::Devices; scroll = 0;
        } else if (ch == L'2') {
            tab = TabMode::Tree; scroll = 0;
        } else if (ch == L'3') {
            tab = TabMode::SystemAcpi; scroll = 0;
        } else if (ch == L'4') {
            tab = TabMode::UsbGhosts; scroll = 0;
        } else if (ch == L'5') {
            tab = TabMode::CfgSpace; scroll = 0;
        } else if (vk == VK_TAB) {
            tab = static_cast<TabMode>((static_cast<int>(tab) + 1) % 5);
            scroll = 0;
        } else if (ch == L'f' || ch == L'F' || ch == L'а' || ch == L'А') {
            fm = static_cast<FilterMode>((static_cast<int>(fm) + 1) % 3);
            filtered = build_filtered_indices(report, fm);
            sel = 0; scroll = 0;
        } else if (ch == L'w' || ch == L'W' || ch == L'ц' || ch == L'Ц') {
            watch_on = !watch_on;
            last_poll = std::chrono::steady_clock::now();
            status_msg = watch_on ? "Watch ON (2s)" : "Watch OFF";
        } else if (ch == L'r' || ch == L'R' || ch == L'к' || ch == L'К') {
            report = run_full_audit(to_audit_params(opts));
            filtered = build_filtered_indices(report, fm);
            sel = 0; scroll = 0;
            status_msg = "Rescanned live hardware";
        } else if (ch == L'e' || ch == L'E' || ch == L'у' || ch == L'У') {
            std::string out_name = opts.json_out.empty() ? "dma_audit_report.json" : opts.json_out;
            status_msg = export_json_report(report, out_name) ? ("Saved " + out_name) : ("Failed to save " + out_name);
        } else if (vk == VK_UP) {
            if (tab == TabMode::Devices) {
                if (sel > 0) { --sel; scroll = 0; }
            } else {
                if (scroll > 0) --scroll;
            }
        } else if (vk == VK_DOWN) {
            if (tab == TabMode::Devices) {
                if (sel + 1 < filtered.size()) { ++sel; scroll = 0; }
            } else {
                ++scroll;
            }
        } else if (vk == VK_PRIOR) {
            scroll = std::max(0, scroll - 8);
        } else if (vk == VK_NEXT) {
            scroll += 8;
        }
    }

    std::cout << "\x1b[?25h\x1b[?1049l" << std::flush;
    SetConsoleMode(hIn, orig_in_mode);
    return 0;
}

void print_cli_report(const SystemAuditReport& rep, const CliOptions& opts) {
    Palette p{!opts.no_color};
    const auto& sp = rep.posture;

    std::cout << p.bold() << p.accent() << "=== DMA-AUDIT v3 // Active Anti-Cheat & Ring-0 Verifier ===" << p.reset() << "\n";
    std::cout << "OS: " << sp.os_build << " (Install: " << (sp.os_install_str.empty() ? "-" : sp.os_install_str)
              << ") | CPU: " << sp.cpu_vendor << " | FW: " << sp.firmware_type
              << " | Elevated: " << (sp.is_elevated ? "Yes" : "No") << "\n";
    std::cout << "SecureBoot=" << (sp.secure_boot_enabled.has_value() ? (*sp.secure_boot_enabled ? "ON" : "OFF") : "?")
              << " | HVCI=" << (sp.hvci_kmci ? "ON" : "OFF")
              << " | TestSign=" << (sp.test_signing ? "ON" : "OFF")
              << " | IOMMU=" << (sp.dmar.present ? "DMAR(VT-d)" : (sp.ivrs.present ? "IVRS(AMD-Vi)" : "OFF"))
              << " | Ring0=" << (rep.ring0_status.available ? "ACTIVE" : rep.ring0_status.message)
              << " | WHEA17=" << rep.host_telemetry.whea_errors.size() << "\n\n";

    if (!rep.global_findings.empty()) {
        std::cout << p.bold() << "--- Global / IOMMU / USB / PnP Findings (" << rep.global_findings.size() << ") ---" << p.reset() << "\n";
        for (const auto& gf : rep.global_findings) {
            std::cout << sev_color(p, gf.severity) << "[" << severity_tag(gf.severity) << "] " << gf.code << " "
                      << p.white() << gf.title << p.reset() << "\n"
                      << "  Факт: " << gf.evidence << "\n"
                      << "  Риск: " << gf.why << "\n";
            if (!gf.fix.empty()) std::cout << p.accent() << "  Фикс: " << gf.fix << p.reset() << "\n";
        }
        std::cout << "\n";
    }

    if (rep.cfg_diff.has_value()) {
        std::cout << p.bold() << "--- Donor vs Card Config Space Diff ---" << p.reset() << "\n";
        std::vector<std::string> dlines;
        append_diff_lines(*rep.cfg_diff, p, dlines, false);
        for (const auto& l : dlines) std::cout << l << "\n";
        std::cout << "\n";
    }

    if (rep.cfg_audit.has_value()) {
        std::cout << p.bold() << "--- 4KB Config Space Audit ---" << p.reset() << "\n";
        std::vector<std::string> lines;
        append_cfg_audit_lines(*rep.cfg_audit, p, 4096, lines, false);
        for (const auto& l : lines) std::cout << l << "\n";
        std::cout << "\n";
    }

    std::string target_u = to_upper_ascii(opts.target_device);
    std::cout << p.bold() << "--- PCIe Devices (" << rep.devices.size() << " total, "
              << rep.flagged_devices << " flagged) ---" << p.reset() << "\n";

    for (const auto& ad : rep.devices) {
        const auto& d = ad.dev;
        if (!target_u.empty()) {
            std::string vid_did = hex16(d.vendor_id) + ":" + hex16(d.device_id);
            if (to_upper_ascii(d.bdf_str) != target_u && vid_did != target_u) continue;
        } else if (!opts.show_all) {
            if (ad.risk_score < 20 && !d.has_problem) continue;
        }

        std::vector<std::string> dlines;
        append_device_detail_lines(ad, p, 4096, dlines);
        for (const auto& l : dlines) std::cout << l << "\n";
        std::cout << "\n";
    }

    if (!opts.show_all && target_u.empty() && rep.flagged_devices == 0) {
        std::cout << p.ok() << "[PASS] Подозрительных PCIe-устройств (Score >= 20) не обнаружено. Используй --all для полного списка." << p.reset() << "\n";
    }
}

int run_cli_watch(const CliOptions& opts) {
    Palette p{!opts.no_color};
    AuditParams ap = to_audit_params(opts);
    SystemAuditReport prev = run_full_audit(ap);
    std::cout << p.bold() << p.accent() << "[WATCH] Мониторинг hotplug PCIe/USB каждые 2 сек (Ctrl+C для выхода)..." << p.reset() << "\n";

    auto make_key = [](const AuditedDevice& ad) {
        return ad.dev.instance_id + "|" + std::to_string(ad.dev.problem_code) + "|" + std::to_string(ad.risk_score);
    };

    for (;;) {
        std::this_thread::sleep_for(std::chrono::seconds(2));
        SystemAuditReport cur = run_full_audit(ap);

        std::unordered_map<std::string, const AuditedDevice*> prev_map, cur_map;
        for (const auto& a : prev.devices) prev_map[a.dev.instance_id] = &a;
        for (const auto& a : cur.devices)  cur_map[a.dev.instance_id] = &a;

        for (const auto& a : cur.devices) {
            auto it = prev_map.find(a.dev.instance_id);
            if (it == prev_map.end()) {
                std::cout << p.high() << "[+ PCIe ADDED] " << a.dev.bdf_str << " "
                          << hex16(a.dev.vendor_id) << ":" << hex16(a.dev.device_id)
                          << " [" << a.verdict << " " << a.risk_score << "] " << a.dev.device_desc << p.reset() << "\n";
            } else if (make_key(*it->second) != make_key(a)) {
                std::cout << p.med() << "[! PCIe CHANGED] " << a.dev.bdf_str << " "
                          << hex16(a.dev.vendor_id) << ":" << hex16(a.dev.device_id)
                          << " Score " << it->second->risk_score << " -> " << a.risk_score
                          << " Prob=" << a.dev.problem_code << p.reset() << "\n";
            }
        }
        for (const auto& a : prev.devices) {
            if (cur_map.find(a.dev.instance_id) == cur_map.end()) {
                std::cout << p.dim() << "[- PCIe REMOVED] " << a.dev.bdf_str << " "
                          << hex16(a.dev.vendor_id) << ":" << hex16(a.dev.device_id) << p.reset() << "\n";
            }
        }
        prev = std::move(cur);
    }
    return 0;
}

bool export_json_report(const SystemAuditReport& rep, const std::string& path) {
    std::ofstream ofs(path, std::ios::binary);
    if (!ofs) return false;

    ofs << "{\n";
    ofs << "  \"system\": {\n";
    ofs << "    \"os\": \"" << json_escape(rep.posture.os_build) << "\",\n";
    ofs << "    \"os_install\": \"" << json_escape(rep.posture.os_install_str) << "\",\n";
    ofs << "    \"cpu_vendor\": \"" << json_escape(rep.posture.cpu_vendor) << "\",\n";
    ofs << "    \"firmware\": \"" << json_escape(rep.posture.firmware_type) << "\",\n";
    ofs << "    \"elevated\": " << (rep.posture.is_elevated ? "true" : "false") << ",\n";
    ofs << "    \"hvci\": " << (rep.posture.hvci_kmci ? "true" : "false") << ",\n";
    ofs << "    \"test_signing\": " << (rep.posture.test_signing ? "true" : "false") << ",\n";
    ofs << "    \"dmar_present\": " << (rep.posture.dmar.present ? "true" : "false") << ",\n";
    ofs << "    \"ivrs_present\": " << (rep.posture.ivrs.present ? "true" : "false") << ",\n";
    ofs << "    \"smbios_slots_count\": " << rep.posture.smbios_slots.size() << "\n";
    ofs << "  },\n";

    ofs << "  \"global_findings\": [\n";
    for (size_t i = 0; i < rep.global_findings.size(); ++i) {
        const auto& f = rep.global_findings[i];
        ofs << "    {\"severity\": \"" << severity_tag(f.severity) << "\", \"code\": \"" << json_escape(f.code)
            << "\", \"title\": \"" << json_escape(f.title) << "\", \"evidence\": \"" << json_escape(f.evidence) << "\"}"
            << (i + 1 < rep.global_findings.size() ? "," : "") << "\n";
    }
    ofs << "  ],\n";

    ofs << "  \"devices\": [\n";
    for (size_t i = 0; i < rep.devices.size(); ++i) {
        const auto& ad = rep.devices[i];
        const auto& d = ad.dev;
        ofs << "    {\n";
        ofs << "      \"bdf\": \"" << json_escape(d.bdf_str) << "\",\n";
        ofs << "      \"slot\": \"" << json_escape(d.physical_slot_name) << "\",\n";
        ofs << "      \"vid\": \"" << hex16(d.vendor_id) << "\",\n";
        ofs << "      \"did\": \"" << hex16(d.device_id) << "\",\n";
        ofs << "      \"subsys_vid\": \"" << hex16(d.subsys_vid) << "\",\n";
        ofs << "      \"subsys_did\": \"" << hex16(d.subsys_did) << "\",\n";
        ofs << "      \"verdict\": \"" << ad.verdict << "\",\n";
        ofs << "      \"risk_score\": " << ad.risk_score << ",\n";
        ofs << "      \"service\": \"" << json_escape(d.service_name) << "\",\n";
        ofs << "      \"driver_sig\": \"" << driver_sig_str(d.driver_sig_status) << "\",\n";
        ofs << "      \"first_install\": \"" << json_escape(d.first_install_str) << "\",\n";
        ofs << "      \"problem_code\": " << d.problem_code << ",\n";
        ofs << "      \"dsn\": \"" << (d.serial_number.has_value() ? ("0x" + hex64(*d.serial_number)) : "") << "\",\n";
        ofs << "      \"findings\": [\n";
        for (size_t j = 0; j < ad.findings.size(); ++j) {
            const auto& f = ad.findings[j];
            ofs << "        {\"severity\": \"" << severity_tag(f.severity) << "\", \"code\": \"" << json_escape(f.code)
                << "\", \"title\": \"" << json_escape(f.title) << "\", \"evidence\": \"" << json_escape(f.evidence) << "\"}"
                << (j + 1 < ad.findings.size() ? "," : "") << "\n";
        }
        ofs << "      ]\n";
        ofs << "    }" << (i + 1 < rep.devices.size() ? "," : "") << "\n";
    }
    ofs << "  ],\n";

    ofs << "  \"usb_bridges\": [\n";
    for (size_t i = 0; i < rep.usb.hits.size(); ++i) {
        const auto& u = rep.usb.hits[i];
        ofs << "    {\"present\": " << (u.present ? "true" : "false")
            << ", \"vid\": \"" << hex16(u.vid) << "\", \"pid\": \"" << hex16(u.pid)
            << "\", \"role\": \"" << json_escape(u.bridge_role)
            << "\", \"service\": \"" << json_escape(u.service) << "\"}"
            << (i + 1 < rep.usb.hits.size() ? "," : "") << "\n";
    }
    ofs << "  ],\n";

    ofs << "  \"cfg_audit\": ";
    if (rep.cfg_audit.has_value() && rep.cfg_audit->loaded) {
        const auto& ca = *rep.cfg_audit;
        ofs << "{\"path\": \"" << json_escape(ca.path) << "\", \"bytes\": " << ca.byte_size
            << ", \"vid\": \"" << hex16(ca.vendor_id) << "\", \"did\": \"" << hex16(ca.device_id)
            << "\", \"findings_count\": " << ca.findings.size() << "},\n";
    } else {
        ofs << "null,\n";
    }

    ofs << "  \"cfg_diff\": ";
    if (rep.cfg_diff.has_value() && rep.cfg_diff->valid) {
        const auto& df = *rep.cfg_diff;
        ofs << "{\n";
        ofs << "    \"differing_bytes\": " << df.differing_bytes << ",\n";
        ofs << "    \"entries\": [\n";
        for (size_t i = 0; i < df.entries.size(); ++i) {
            const auto& e = df.entries[i];
            ofs << "      {\"severity\": \"" << severity_tag(e.severity) << "\", \"field\": \"" << json_escape(e.field)
                << "\", \"offset\": \"" << json_escape(e.offset_str)
                << "\", \"donor\": \"" << json_escape(e.donor_val)
                << "\", \"card\": \"" << json_escape(e.card_val) << "\"}"
                << (i + 1 < df.entries.size() ? "," : "") << "\n";
        }
        ofs << "    ]\n";
        ofs << "  },\n";
    } else {
        ofs << "null,\n";
    }

    ofs << "  \"ghost_pci_devices\": [\n";
    for (size_t i = 0; i < rep.ghost_devices.size(); ++i) {
        const auto& g = rep.ghost_devices[i];
        ofs << "    {\"vid\": \"" << hex16(g.vendor_id) << "\", \"did\": \"" << hex16(g.device_id)
            << "\", \"instance_id\": \"" << json_escape(g.instance_id) << "\"}"
            << (i + 1 < rep.ghost_devices.size() ? "," : "") << "\n";
    }
    ofs << "  ]\n";
    ofs << "}\n";
    return true;
}

} // namespace dma
