#include "cfg_parser.hpp"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <fstream>
#include <set>
#include <sstream>
#include <unordered_map>

namespace dma {

namespace {

inline uint16_t rd16(const std::vector<uint8_t>& b, size_t off) {
    return static_cast<uint16_t>(b[off]) | (static_cast<uint16_t>(b[off + 1]) << 8);
}

inline uint32_t rd32(const std::vector<uint8_t>& b, size_t off) {
    return static_cast<uint32_t>(b[off]) |
           (static_cast<uint32_t>(b[off + 1]) << 8) |
           (static_cast<uint32_t>(b[off + 2]) << 16) |
           (static_cast<uint32_t>(b[off + 3]) << 24);
}

const char* std_cap_name(uint8_t id) {
    switch (id) {
        case 0x01: return "Power Management (PM)";
        case 0x02: return "AGP";
        case 0x03: return "VPD";
        case 0x04: return "Slot ID";
        case 0x05: return "MSI";
        case 0x06: return "CompactPCI HotSwap";
        case 0x07: return "PCI-X";
        case 0x08: return "HyperTransport";
        case 0x09: return "Vendor Specific";
        case 0x0A: return "Debug Port";
        case 0x0C: return "HotPlug";
        case 0x0D: return "Subsystem ID";
        case 0x10: return "PCI Express";
        case 0x11: return "MSI-X";
        case 0x12: return "SATA";
        case 0x13: return "PCIe AF";
        case 0x14: return "Enhanced Allocation";
        default:   return "Unknown Std Cap";
    }
}

const char* ext_cap_name(uint16_t id) {
    switch (id) {
        case 0x0001: return "AER (Advanced Error Reporting)";
        case 0x0002: return "Virtual Channel (VC)";
        case 0x0003: return "Device Serial Number (DSN)";
        case 0x0004: return "Power Budgeting";
        case 0x000B: return "Vendor-Specific Ext Cap (VSEC)";
        case 0x000D: return "Access Control Services (ACS)";
        case 0x000E: return "ARI";
        case 0x000F: return "ATS";
        case 0x0010: return "SR-IOV";
        case 0x0012: return "Multicast";
        case 0x0015: return "Resizable BAR";
        case 0x0016: return "DPA";
        case 0x0017: return "TPH Requester";
        case 0x0018: return "Latency Tolerance Reporting (LTR)";
        case 0x0019: return "Secondary PCI Express";
        case 0x001B: return "PASID";
        case 0x001E: return "L1 PM Substates (L1SS)";
        case 0x001F: return "PTM (Precision Time Measurement)";
        case 0x0023: return "Designated VSEC (DVSEC)";
        case 0x0025: return "Data Link Feature";
        case 0x0026: return "Physical Layer 16.0 GT/s";
        case 0x0027: return "Lane Margining";
        default:     return "Unknown Ext Cap";
    }
}

void tag_range(std::vector<CfgRegionKind>& map, size_t start, size_t len, CfgRegionKind kind) {
    size_t end = std::min(map.size(), start + len);
    for (size_t i = start; i < end; ++i) {
        map[i] = kind;
    }
}

bool is_hex_token(const std::string& tok) {
    if (tok.empty()) return false;
    for (char c : tok) {
        if (!std::isxdigit(static_cast<unsigned char>(c))) return false;
    }
    return true;
}

uint32_t parse_hex_u32(const std::string& tok) {
    return static_cast<uint32_t>(std::stoul(tok, nullptr, 16));
}

} // namespace

bool try_parse_hex_text_cfg(const std::string& text, std::vector<uint8_t>& out_bytes) {
    // Handles lspci -xxxx ("00: ec 10 68 81 ..."), RWEverything ("0000: 816810EC ..."), or raw hex byte streams
    out_bytes.clear();
    std::istringstream iss(text);
    std::string line;
    std::vector<uint8_t> buf(4096, 0);
    size_t max_written = 0;
    size_t seq_cursor = 0;
    int parsed_lines = 0;

    while (std::getline(iss, line)) {
        // Strip ASCII sidebar if line has '|' or multiple spaces before printable dump
        // Tokenize whitespace
        std::istringstream lss(line);
        std::string tok;
        std::vector<std::string> tokens;
        while (lss >> tok) tokens.push_back(tok);
        if (tokens.empty()) continue;

        size_t start_tok = 0;
        size_t line_off = seq_cursor;

        // Check if first token is an address prefix like "00:" / "0100:" / "0x00:"
        std::string t0 = tokens[0];
        if (!t0.empty() && t0.back() == ':') {
            t0.pop_back();
            if (t0.rfind("0x", 0) == 0 || t0.rfind("0X", 0) == 0) t0 = t0.substr(2);
            if (is_hex_token(t0)) {
                size_t addr = parse_hex_u32(t0);
                if (addr < 4096) {
                    line_off = addr;
                    start_tok = 1;
                }
            }
        }

        size_t wrote_on_line = 0;
        for (size_t i = start_tok; i < tokens.size(); ++i) {
            const std::string& t = tokens[i];
            if (t.size() == 2 && is_hex_token(t)) {
                if (line_off < 4096) {
                    buf[line_off++] = static_cast<uint8_t>(parse_hex_u32(t));
                    ++wrote_on_line;
                }
            } else if (t.size() == 8 && is_hex_token(t)) {
                // 32-bit LE dword (e.g. RWEverything / windbg !pci)
                uint32_t dw = parse_hex_u32(t);
                if (line_off + 4 <= 4096) {
                    buf[line_off++] = static_cast<uint8_t>(dw & 0xFF);
                    buf[line_off++] = static_cast<uint8_t>((dw >> 8) & 0xFF);
                    buf[line_off++] = static_cast<uint8_t>((dw >> 16) & 0xFF);
                    buf[line_off++] = static_cast<uint8_t>((dw >> 24) & 0xFF);
                    wrote_on_line += 4;
                }
            } else {
                // Likely reached ASCII column or comment
                if (wrote_on_line > 0) break;
            }
        }

        if (wrote_on_line > 0) {
            ++parsed_lines;
            seq_cursor = line_off;
            if (line_off > max_written) max_written = line_off;
        }
    }

    if (parsed_lines == 0 || max_written < 64) return false;
    size_t final_sz = (max_written <= 256) ? 256 : 4096;
    if (max_written > final_sz) final_sz = max_written;
    buf.resize(final_sz);
    out_bytes = std::move(buf);
    return true;
}

CfgAuditResult parse_and_audit_cfg_file(const std::string& path) {
    std::ifstream ifs(path, std::ios::binary);
    if (!ifs) {
        CfgAuditResult err;
        err.path = path;
        err.findings.push_back({Severity::Critical, "BIN-IO", "Не удалось открыть файл config space", path, "Проверь путь и права чтения", ""});
        return err;
    }
    std::vector<uint8_t> bytes((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());

    // Heuristic: if file contains printable ASCII hex lines (e.g. lspci -xxxx or RWEverything), parse as hex text!
    bool looks_text = !bytes.empty() && bytes.size() <= 65536;
    if (looks_text) {
        for (uint8_t c : bytes) {
            if (c == 0 || (c < 0x09) || (c > 0x0D && c < 0x20)) {
                looks_text = false;
                break;
            }
        }
        if (looks_text) {
            std::string txt(bytes.begin(), bytes.end());
            std::vector<uint8_t> parsed;
            if (try_parse_hex_text_cfg(txt, parsed)) {
                return parse_and_audit_cfg_bytes(parsed, path, "hex-text");
            }
        }
    }

    return parse_and_audit_cfg_bytes(bytes, path, "raw-bin");
}

CfgAuditResult parse_and_audit_cfg_bytes(const std::vector<uint8_t>& bytes, const std::string& label, const std::string& fmt) {
    CfgAuditResult r;
    r.path = label;
    r.input_format = fmt;
    r.byte_size = bytes.size();
    r.raw = bytes;
    r.region_map.assign(bytes.size(), CfgRegionKind::ZeroOrEmpty);

    if (bytes.size() < 64) {
        r.findings.push_back({Severity::Critical, "BIN-SZ", "Файл config space меньше 64 байт", std::to_string(bytes.size()) + " B", "Неполный заголовок Type 0/1", "Пересними 256B или 4096B PCIe config space"});
        return r;
    }
    r.loaded = true;
    tag_range(r.region_map, 0, 64, CfgRegionKind::Header);

    r.vendor_id = rd16(bytes, 0x00);
    r.device_id = rd16(bytes, 0x02);
    r.command   = rd16(bytes, 0x04);
    r.status    = rd16(bytes, 0x06);
    r.rev_id    = bytes[0x08];
    r.prog_if   = bytes[0x09];
    r.sub_class = bytes[0x0A];
    r.base_class = bytes[0x0B];
    r.cache_line = bytes[0x0C];
    r.latency_timer = bytes[0x0D];
    r.header_type = bytes[0x0E];
    r.bist        = bytes[0x0F];

    uint8_t hdr_layout = r.header_type & 0x7F;
    if (hdr_layout == 0x00) {
        r.subsys_vid = rd16(bytes, 0x2C);
        r.subsys_did = rd16(bytes, 0x2E);
        r.cap_ptr    = bytes[0x34] & 0xFC;
        r.int_line   = bytes[0x3C];
        r.int_pin    = bytes[0x3D];

        for (int i = 0; i < 6; ++i) {
            uint32_t v = rd32(bytes, 0x10 + static_cast<size_t>(i) * 4);
            if (v == 0) continue;
            CfgBarRaw bar;
            bar.index = i;
            bar.raw_low = v;
            if (v & 0x1) {
                bar.is_io = true;
                bar.addr = v & ~0x3ULL;
                r.bars.push_back(bar);
            } else {
                uint8_t mem_type = (v >> 1) & 0x3;
                bar.is_prefetch = (v & 0x8) != 0;
                if (mem_type == 0x2 && i + 1 < 6) {
                    bar.is_64bit = true;
                    bar.raw_high = rd32(bytes, 0x10 + static_cast<size_t>(i + 1) * 4);
                    bar.addr = (static_cast<uint64_t>(bar.raw_high) << 32) | (v & ~0xFULL);
                    r.bars.push_back(bar);
                    ++i;
                } else {
                    bar.addr = v & ~0xFULL;
                    r.bars.push_back(bar);
                }
            }
        }
    } else if (hdr_layout == 0x01) {
        r.cap_ptr = bytes[0x34] & 0xFC;
        r.int_line = bytes[0x3C];
        r.int_pin  = bytes[0x3D];
    }

    if (r.vendor_id == 0xFFFF || r.vendor_id == 0x0000) {
        r.findings.push_back({Severity::Critical, "BIN-VID", "Невалидный Vendor ID в 0x00", "0x" + hex16(r.vendor_id), "Device не отвечает или дамп битый", "Проверь BAR/ConfigSpace адрес"});
    }
    if (r.vendor_id == 0x10EE || r.vendor_id == 0x1172 || r.vendor_id == 0x1204) {
        r.findings.push_back({Severity::Critical, "BIN-FPGA", "В config space зашит голый FPGA Vendor ID", hex16(r.vendor_id) + ":" + hex16(r.device_id), "Античит палит 10EE/1172/1204 мгновенно", "Перебей VID/DID/Subsys на реальный донор"});
    }
    if (hdr_layout == 0x00) {
        if (r.subsys_vid == 0x10EE || r.subsys_vid == 0x1172 || r.subsys_vid == 0x1204) {
            r.findings.push_back({Severity::Critical, "BIN-SUBSYSFPGA", "Subsystem VID в config space принадлежит FPGA", "Subsys=" + hex16(r.subsys_vid) + ":" + hex16(r.subsys_did), "Частичный спуф: VID донорский, а SubsysVID остался от FPGA", "Перебей offset 0x2C..0x2F на Subsys донора"});
        } else if (r.subsys_vid == 0x0000 || r.subsys_did == 0x0000 || r.subsys_vid == 0xFFFF) {
            r.findings.push_back({Severity::High, "BIN-SUBSYS0", "Нулевой или невалидный Subsystem ID (0x2C)", "Subsys=" + hex16(r.subsys_vid) + ":" + hex16(r.subsys_did), "У реальных PCIe Endpoint заполнены SubsysVID:SubsysDID", "Пропиши Subsys донора в offset 0x2C..0x2F"});
        }
    }
    if ((r.status & 0x0010) == 0) {
        r.findings.push_back({Severity::High, "BIN-CAPLIST", "Status.CapList (bit 4) = 0", "Status=0x" + hex16(r.status), "PCIe-устройство обязано иметь Capability List", "Выстави Status[4]=1 и корректный CapPtr (0x34)"});
    }
    if (r.latency_timer != 0) {
        r.findings.push_back({Severity::Low, "BIN-LAT", "Ненулевой Latency Timer на PCIe-устройстве", "0x" + hex8(r.latency_timer), "По PCIe spec Latency Timer (0x0D) должен быть 0x00", "Обнули offset 0x0D"});
    }
    if ((r.command & 0x0004) == 0) {
        r.findings.push_back({Severity::Medium, "BIN-BME", "Command.BusMasterEnable (bit 2) = 0", "Command=0x" + hex16(r.command), "Либо карта не стартовала в ОС, либо дамп снят до инициализации", "Проверь Device Manager и BME"});
    }

    // Standard Capabilities
    std::set<uint8_t> seen_std;
    uint8_t cur = bytes[0x34];
    if ((r.status & 0x0010) != 0 && cur != 0) {
        while (cur >= 0x40 && static_cast<size_t>(cur) + 2 <= bytes.size() && cur < 0x100) {
            if ((cur & 0x3) != 0) {
                r.findings.push_back({Severity::High, "BIN-CAPALIGN", "Невыровненный указатель Standard Cap", "0x" + hex8(cur), "PCI Cap pointer обязан быть кратен 4 байтам", "Выровняй указатели в capability chain"});
                break;
            }
            if (!seen_std.insert(cur).second) {
                r.findings.push_back({Severity::Critical, "BIN-CAPLOOP", "Цикл в списке Standard Capabilities", "Повтор на 0x" + hex8(cur), "Зацикленный CapList вешает PCIe scan или детектится античитом", "Почини NextPtr в BRAM"});
                break;
            }
            uint8_t cid = bytes[cur];
            uint8_t nxt = bytes[cur + 1];
            CfgStandardCap sc;
            sc.offset = cur;
            sc.id = cid;
            sc.next = nxt;
            sc.name = std_cap_name(cid);

            CfgRegionKind tag_k = CfgRegionKind::StdCap;
            if (cid == 0x01 && static_cast<size_t>(cur) + 8 <= bytes.size()) {
                sc.byte_len = 8;
                r.has_pm = true;
                r.pm_pmc = rd16(bytes, cur + 2);
                r.pm_pmcsr = rd16(bytes, cur + 4);
                sc.details = "PMC=0x" + hex16(r.pm_pmc) + " PMCSR=0x" + hex16(r.pm_pmcsr) +
                             ((r.pm_pmcsr & 0x0008) ? " NoSoftRst=1" : " NoSoftRst=0");
                uint8_t pm_ver = r.pm_pmc & 0x7;
                if (pm_ver < 3) {
                    r.findings.push_back({Severity::Low, "BIN-PMVER", "Старая версия PM Capability (< 1.2)", "PMC=0x" + hex16(r.pm_pmc), "Современные PCIe-доноры используют PM spec v3 (1.2)", "Выстави PMC[2:0] = 3"});
                }
            } else if (cid == 0x05 && static_cast<size_t>(cur) + 12 <= bytes.size()) {
                uint16_t mctl = rd16(bytes, cur + 2);
                int mmc = 1 << ((mctl >> 1) & 0x7);
                sc.byte_len = (mctl & 0x80) ? 14 : 10;
                sc.details = "MsgCtrl=0x" + hex16(mctl) + " MaxVec=" + std::to_string(mmc) + ((mctl & 0x80) ? " 64-bit" : " 32-bit");
            } else if (cid == 0x10 && static_cast<size_t>(cur) + 0x14 <= bytes.size()) {
                r.has_pcie_cap = true;
                uint16_t pcap = rd16(bytes, cur + 2);
                r.pcie_cap_ver = pcap & 0xF;
                r.pcie_dev_type = (pcap >> 4) & 0xF;
                r.pcie_dev_cap = rd32(bytes, cur + 4);
                r.pcie_dev_ctl = rd16(bytes, cur + 8);
                r.pcie_link_cap = rd32(bytes, cur + 0x0C);
                r.pcie_link_sta = rd16(bytes, cur + 0x12);
                sc.byte_len = (r.pcie_cap_ver >= 2 && static_cast<size_t>(cur) + 0x3C <= bytes.size()) ? 0x3C : 0x14;
                if (r.pcie_cap_ver >= 2 && static_cast<size_t>(cur) + 0x30 <= bytes.size()) {
                    r.pcie_dev_cap2 = rd32(bytes, cur + 0x24);
                    r.pcie_link_cap2 = rd32(bytes, cur + 0x2C);
                }
                uint32_t max_spd = r.pcie_link_cap & 0xF;
                uint32_t max_w = (r.pcie_link_cap >> 4) & 0x3F;
                uint32_t cur_spd = r.pcie_link_sta & 0xF;
                uint32_t cur_w = (r.pcie_link_sta >> 4) & 0x3F;
                uint32_t mps_sup = 128u << (r.pcie_dev_cap & 0x7);
                uint32_t mps_cur = 128u << ((r.pcie_dev_ctl >> 5) & 0x7);
                uint32_t mrrs = 128u << ((r.pcie_dev_ctl >> 12) & 0x7);
                sc.details = "Ver=" + std::to_string(r.pcie_cap_ver) +
                             " Type=" + std::to_string(r.pcie_dev_type) +
                             " Link=Gen" + std::to_string(cur_spd) + "x" + std::to_string(cur_w) +
                             "/Gen" + std::to_string(max_spd) + "x" + std::to_string(max_w) +
                             " MPS=" + std::to_string(mps_cur) + "/" + std::to_string(mps_sup) +
                             " MRRS=" + std::to_string(mrrs);
                if (r.pcie_cap_ver < 2) {
                    r.findings.push_back({Severity::Medium, "BIN-PCIEVER", "PCIe Capability Version = " + std::to_string(r.pcie_cap_ver) + " (ожидается 2)", "PCIeCap=0x" + hex16(pcap), "PCIe 2.0+ устройства обязаны иметь Capability Version = 2 с DevCap2/LinkCap2", "Обнови PCIe Cap до v2"});
                }
            } else if (cid == 0x11 && static_cast<size_t>(cur) + 12 <= bytes.size()) {
                sc.byte_len = 12;
                tag_k = CfgRegionKind::MsixCap;
                r.has_msix = true;
                uint16_t mctl = rd16(bytes, cur + 2);
                uint32_t tbl  = rd32(bytes, cur + 4);
                uint32_t pba  = rd32(bytes, cur + 8);
                r.msix_table_size = (mctl & 0x7FF) + 1;
                r.msix_table_bir  = static_cast<uint8_t>(tbl & 0x7);
                r.msix_table_offset = tbl & ~0x7u;
                r.msix_pba_bir    = static_cast<uint8_t>(pba & 0x7);
                r.msix_pba_offset = pba & ~0x7u;
                sc.details = "Vectors=" + std::to_string(r.msix_table_size) +
                             " Tbl=BAR" + std::to_string(r.msix_table_bir) + "+0x" + hex32(r.msix_table_offset) +
                             " PBA=BAR" + std::to_string(r.msix_pba_bir) + "+0x" + hex32(r.msix_pba_offset);

                bool tbl_bar_exists = false;
                for (const auto& b : r.bars) {
                    if (b.index == r.msix_table_bir && !b.is_io) tbl_bar_exists = true;
                }
                if (!tbl_bar_exists) {
                    r.findings.push_back({Severity::Critical, "BIN-MSIXBAR", "MSI-X Table BIR указывает на пустой или IO BAR", "BIR=BAR" + std::to_string(r.msix_table_bir), "Типичный баг кривой DMA-прошивки: MSI-X включён, но BAR под таблицу не выделен -> BSOD / Code 10 / детект", "Согласуй MSI-X BIR/Offset с реальным Memory BAR"});
                }
            }

            tag_range(r.region_map, cur, sc.byte_len, tag_k);
            r.std_caps.push_back(std::move(sc));
            if (nxt != 0 && (nxt < 0x40 || nxt >= bytes.size())) {
                r.findings.push_back({Severity::High, "BIN-CAPPTR", "Указатель Standard Cap ведёт за пределы 0x40..0xFF", "Next=0x" + hex8(nxt), "Сломанный NextPtr в цепочке Standard Capabilities", "Исправь NextPtr в capability chain"});
                break;
            }
            cur = nxt;
        }
    }

    if (!r.has_pcie_cap) {
        r.findings.push_back({Severity::High, "BIN-NOPCIE", "Отсутствует PCI Express Capability (0x10)", "StdCaps=" + std::to_string(r.std_caps.size()), "Устройство выглядит как legacy PCI, а не PCIe", "Проверь цепочку 0x34"});
    }

    // Extended Capabilities (0x100..0xFFF)
    if (bytes.size() >= 0x104) {
        std::set<uint16_t> seen_ext;
        uint16_t ecur = 0x100;
        while (ecur >= 0x100 && static_cast<size_t>(ecur) + 4 <= bytes.size()) {
            uint32_t hdr = rd32(bytes, ecur);
            if (hdr == 0 || hdr == 0xFFFFFFFFu) {
                if (ecur == 0x100) {
                    r.findings.push_back({Severity::High, "BIN-NOEXT", "Extended Config Space (0x100) пустой", "0x100=0x" + hex32(hdr), "Нет DSN/AER/LTR/L1SS — для PCIe-донора это красный флаг", "Добавь Extended Capabilities (DSN + AER)"});
                }
                break;
            }
            if ((ecur & 0x3) != 0) {
                r.findings.push_back({Severity::High, "BIN-EXTALIGN", "Невыровненный ExtCap offset", "0x" + hex16(ecur), "ExtCap offset обязан быть кратен 4", "Выровняй NextOffset"});
                break;
            }
            if (!seen_ext.insert(ecur).second) {
                r.findings.push_back({Severity::Critical, "BIN-EXTLOOP", "Цикл в Extended Capabilities", "Повтор на 0x" + hex16(ecur), "Бесконечный цикл в ExtCap chain", "Почини NextOffset"});
                break;
            }
            uint16_t eid = static_cast<uint16_t>(hdr & 0xFFFF);
            uint8_t ever = static_cast<uint8_t>((hdr >> 16) & 0xF);
            uint16_t enxt = static_cast<uint16_t>((hdr >> 20) & 0xFFF);

            CfgExtCap ec;
            ec.offset = ecur;
            ec.id = eid;
            ec.version = ever;
            ec.next = enxt;
            ec.name = ext_cap_name(eid);
            CfgRegionKind ek = CfgRegionKind::ExtCap;

            if (eid == 0x0001 && static_cast<size_t>(ecur) + 0x2C <= bytes.size()) {
                ec.byte_len = 0x2C;
                r.has_aer = true;
                r.aer_uncorr_sta  = rd32(bytes, ecur + 0x04);
                r.aer_uncorr_mask = rd32(bytes, ecur + 0x08);
                r.aer_uncorr_sev  = rd32(bytes, ecur + 0x0C);
                r.aer_corr_sta    = rd32(bytes, ecur + 0x10);
                r.aer_corr_mask   = rd32(bytes, ecur + 0x14);
                ec.details = "UncSta=0x" + hex32(r.aer_uncorr_sta) + " CorSta=0x" + hex32(r.aer_corr_sta) +
                             " UncMsk=0x" + hex32(r.aer_uncorr_mask);
                if (r.aer_uncorr_sta != 0 || r.aer_corr_sta != 0) {
                    r.findings.push_back({Severity::Medium, "BIN-AERERR", "В AER зафиксированы ошибки шины PCIe", ec.details, "Bad TLP/DLLP/UR указывают на битый райзер или сбойный ответ gateware", "Проверь физический слот и логику Completion"});
                }
            } else if (eid == 0x0003 && static_cast<size_t>(ecur) + 12 <= bytes.size()) {
                ec.byte_len = 12;
                ek = CfgRegionKind::DsnCap;
                r.has_dsn = true;
                uint32_t lo = rd32(bytes, ecur + 4);
                uint32_t hi = rd32(bytes, ecur + 8);
                r.dsn = (static_cast<uint64_t>(hi) << 32) | lo;
                ec.details = "DSN=0x" + hex64(r.dsn);
                if (r.dsn == 0 || r.dsn == 0xFFFFFFFFFFFFFFFFULL) {
                    r.findings.push_back({Severity::Critical, "BIN-DSN0", "DSN Capability есть, но серийник нулевой/FF", "DSN=0x" + hex64(r.dsn), "Очевидный маркер незаполненного шаблона", "Пропиши валидный 64-bit IEEE EUI-64/DSN"});
                }
            } else if (eid == 0x0018 && static_cast<size_t>(ecur) + 8 <= bytes.size()) {
                ec.byte_len = 8;
                r.has_ltr = true;
                uint16_t max_s = rd16(bytes, ecur + 4);
                uint16_t max_ns = rd16(bytes, ecur + 6);
                ec.details = "MaxSnoop=0x" + hex16(max_s) + " MaxNoSnoop=0x" + hex16(max_ns);
            } else if (eid == 0x001E && static_cast<size_t>(ecur) + 16 <= bytes.size()) {
                ec.byte_len = 16;
                r.has_l1ss = true;
                r.l1ss_cap = rd32(bytes, ecur + 4);
                uint32_t ctl1 = rd32(bytes, ecur + 8);
                ec.details = "L1SSCap=0x" + hex32(r.l1ss_cap) + " Ctl1=0x" + hex32(ctl1);
            } else if (eid == 0x000B && static_cast<size_t>(ecur) + 8 <= bytes.size()) {
                uint32_t vsec_hdr = rd32(bytes, ecur + 4);
                uint16_t vsec_id = static_cast<uint16_t>(vsec_hdr & 0xFFFF);
                uint16_t vsec_rev = static_cast<uint16_t>((vsec_hdr >> 16) & 0xF);
                uint16_t vsec_len = static_cast<uint16_t>((vsec_hdr >> 20) & 0xFFF);
                ec.byte_len = std::max<uint16_t>(8, vsec_len);
                ec.details = "VSEC_ID=0x" + hex16(vsec_id) + " Rev=" + std::to_string(vsec_rev) + " Len=0x" + hex16(vsec_len);
                if (vsec_id == 0x0001 && r.vendor_id != 0x10EE) {
                    ek = CfgRegionKind::VsecDanger;
                    r.findings.push_back({Severity::Critical, "BIN-XILVSEC", "Найден Xilinx MCAP/JTAG VSEC (0x000B ID=0x0001) под чужим VID", ec.details + " VID=0x" + hex16(r.vendor_id), "Античиты сканируют 0x100..0xFFF на скрытые Xilinx MCAP/JTAG VSEC", "Вырежи или перекрой Xilinx VSEC из ExtCap chain"});
                }
            }

            tag_range(r.region_map, ecur, ec.byte_len, ek);
            r.ext_caps.push_back(std::move(ec));
            if (enxt == 0) break;
            if (enxt < 0x100 || static_cast<size_t>(enxt) + 4 > bytes.size()) {
                r.findings.push_back({Severity::High, "BIN-EXTPTR", "NextOffset в Extended Cap указывает вне 0x100..0xFFF", "Next=0x" + hex16(enxt), "Обрыв цепочки Extended Capabilities", "Исправь NextOffset"});
                break;
            }
            ecur = enxt;
        }
    } else {
        r.findings.push_back({Severity::Medium, "BIN-256ONLY", "Дамп только 256 байт (без 0x100..0xFFF)", std::to_string(bytes.size()) + " B", "Extended Capabilities (DSN, AER, Xilinx VSEC) не проверены", "Сними полный 4096B дамп (lspci -xxxx / pcileech)"});
    }

    if (r.has_pcie_cap && !r.has_dsn && bytes.size() >= 0x100 && r.base_class == 0x02) {
        r.findings.push_back({Severity::Low, "BIN-NODSN", "Нет Extended Cap DSN (0x0003) на сетевом устройстве", "ExtCaps=" + std::to_string(r.ext_caps.size()), "Большинство современных NIC/Wi-Fi доноров имеют DSN", "Добавь ExtCap 0x0003 с корректным DSN донора"});
    }

    return r;
}

CfgDiffResult diff_cfg(const CfgAuditResult& donor, const CfgAuditResult& card) {
    CfgDiffResult res;
    res.donor = donor;
    res.card = card;
    if (!donor.loaded || !card.loaded) return res;
    res.valid = true;

    size_t min_sz = std::min(donor.raw.size(), card.raw.size());
    for (size_t i = 0; i < min_sz; ++i) {
        if (donor.raw[i] != card.raw[i]) {
            ++res.differing_bytes;
            res.diff_offsets.push_back(i);
        }
    }

    auto cmp = [&](Severity sev, const char* field, const char* off,
                   const std::string& dv, const std::string& cv, const std::string& note) {
        if (dv != cv) res.entries.push_back({sev, field, off, dv, cv, note});
    };

    cmp(Severity::Critical, "VID:DID", "0x00..0x03",
        hex16(donor.vendor_id) + ":" + hex16(donor.device_id),
        hex16(card.vendor_id) + ":" + hex16(card.device_id),
        "Основной идентификатор карты не совпадает с донором");

    cmp(Severity::Critical, "Subsystem VID:DID", "0x2C..0x2F",
        hex16(donor.subsys_vid) + ":" + hex16(donor.subsys_did),
        hex16(card.subsys_vid) + ":" + hex16(card.subsys_did),
        "Subsystem ID должен совпадать с донором");

    cmp(Severity::High, "Class:Sub:ProgIF", "0x09..0x0B",
        hex8(donor.base_class) + ":" + hex8(donor.sub_class) + ":" + hex8(donor.prog_if),
        hex8(card.base_class) + ":" + hex8(card.sub_class) + ":" + hex8(card.prog_if),
        "Класс устройства влияет на выбор драйвера и детект");

    cmp(Severity::Low, "Revision ID", "0x08", hex8(donor.rev_id), hex8(card.rev_id), "Ревизия кремния отличается от эталона");
    cmp(Severity::Low, "Interrupt Pin", "0x3D", hex8(donor.int_pin), hex8(card.int_pin), "INTx Pin не совпадает с донором");
    cmp(Severity::Medium, "BAR Count", "0x10..0x27",
        std::to_string(donor.bars.size()), std::to_string(card.bars.size()),
        "Число активных BAR не совпадает с эталонным донором");

    if (donor.has_pcie_cap && card.has_pcie_cap) {
        cmp(Severity::Medium, "PCIe Cap Version", "PCIe+0x02",
            std::to_string(donor.pcie_cap_ver), std::to_string(card.pcie_cap_ver),
            "Версия PCIe Capability отличается");
        uint32_t d_spd = donor.pcie_link_cap & 0xF, d_w = (donor.pcie_link_cap >> 4) & 0x3F;
        uint32_t c_spd = card.pcie_link_cap & 0xF, c_w = (card.pcie_link_cap >> 4) & 0x3F;
        cmp(Severity::High, "LinkCap MaxSpeed/Width", "PCIe+0x0C",
            "Gen" + std::to_string(d_spd) + " x" + std::to_string(d_w),
            "Gen" + std::to_string(c_spd) + " x" + std::to_string(c_w),
            "Заявленная шина LinkCap отличается от донора");
        uint32_t d_mps = 128u << (donor.pcie_dev_cap & 0x7);
        uint32_t c_mps = 128u << (card.pcie_dev_cap & 0x7);
        cmp(Severity::Medium, "DevCap MaxPayload", "PCIe+0x04",
            std::to_string(d_mps) + " B", std::to_string(c_mps) + " B",
            "MaxPayloadSizeSupported отличается от донора");
    }

    if (donor.has_msix != card.has_msix) {
        res.entries.push_back({Severity::High, "MSI-X Presence", "StdCap 0x11",
            donor.has_msix ? "Present" : "Absent", card.has_msix ? "Present" : "Absent",
            "Наличие MSI-X отличается от донора"});
    } else if (donor.has_msix && card.has_msix) {
        cmp(Severity::High, "MSI-X Vectors / BIR", "MSIX+0x02",
            std::to_string(donor.msix_table_size) + " @BAR" + std::to_string(donor.msix_table_bir),
            std::to_string(card.msix_table_size) + " @BAR" + std::to_string(card.msix_table_bir),
            "Количество векторов или BIR MSI-X таблицы не совпадает");
    }

    // Missing / Extra Standard Capabilities
    std::unordered_map<uint8_t, std::string> d_std, c_std;
    for (const auto& s : donor.std_caps) d_std[s.id] = s.name;
    for (const auto& s : card.std_caps) c_std[s.id] = s.name;
    for (const auto& [id, nm] : d_std) {
        if (c_std.find(id) == c_std.end()) {
            res.entries.push_back({Severity::High, "Missing StdCap", "0x" + hex8(id), nm, "<absent>", "В карте отсутствует Standard Cap донора"});
        }
    }
    for (const auto& [id, nm] : c_std) {
        if (d_std.find(id) == d_std.end()) {
            res.entries.push_back({Severity::Medium, "Extra StdCap", "0x" + hex8(id), "<absent>", nm, "Лишний Standard Cap, которого нет у донора"});
        }
    }

    // Missing / Extra Extended Capabilities
    std::unordered_map<uint16_t, std::string> d_ext, c_ext;
    for (const auto& e : donor.ext_caps) d_ext[e.id] = e.name;
    for (const auto& e : card.ext_caps) c_ext[e.id] = e.name;
    for (const auto& [id, nm] : d_ext) {
        if (c_ext.find(id) == c_ext.end()) {
            res.entries.push_back({Severity::High, "Missing ExtCap", "0x" + hex16(id), nm, "<absent>", "В карте отсутствует Extended Cap донора (DSN/AER/L1SS/LTR)"});
        }
    }
    for (const auto& [id, nm] : c_ext) {
        if (d_ext.find(id) == d_ext.end()) {
            Severity sev = (id == 0x000B) ? Severity::Critical : Severity::Medium;
            res.entries.push_back({sev, "Extra ExtCap", "0x" + hex16(id), "<absent>", nm, "Лишний Extended Cap (особенно опасно для VSEC 0x000B)"});
        }
    }

    return res;
}

} // namespace dma
