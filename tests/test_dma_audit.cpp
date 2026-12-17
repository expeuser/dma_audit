#include "cfg_parser.hpp"
#include "known_ids.hpp"
#include "ac_engine.hpp"
#include "active_probes.hpp"
#include "kernel_probe.hpp"

#include <cassert>
#include <cstdint>
#include <iostream>
#include <string>
#include <vector>

using namespace dma;

namespace {

std::vector<uint8_t> make_clean_donor_4k() {
    std::vector<uint8_t> b(4096, 0);
    // Realtek 10EC:8125 Subsys 1458:E000 Rev 05, Class 02:00:00
    b[0x00] = 0xEC; b[0x01] = 0x10;
    b[0x02] = 0x25; b[0x03] = 0x81;
    b[0x04] = 0x07; b[0x05] = 0x00; // Cmd: IO+Mem+BME
    b[0x06] = 0x10; b[0x07] = 0x00; // Sta: CapList=1
    b[0x08] = 0x05;
    b[0x09] = 0x00; b[0x0A] = 0x00; b[0x0B] = 0x02;
    // BAR0 IO, BAR2 MMIO64
    b[0x10] = 0x01; b[0x11] = 0xF0;
    b[0x18] = 0x04; b[0x1C] = 0x00; b[0x1D] = 0x70; b[0x1E] = 0xFC;
    b[0x2C] = 0x58; b[0x2D] = 0x14; b[0x2E] = 0x00; b[0x2F] = 0xE0;
    b[0x34] = 0x40;
    b[0x3D] = 0x01;

    // 0x40: PM Cap v3 -> next 0x50
    b[0x40] = 0x01; b[0x41] = 0x50; b[0x42] = 0x03; b[0x43] = 0xC8;
    // 0x50: PCIe Cap v2 Endpoint -> next 0x90
    b[0x50] = 0x10; b[0x51] = 0x90; b[0x52] = 0x02; b[0x53] = 0x00;
    b[0x5C] = 0x12; // LinkCap: Gen2 x1
    b[0x62] = 0x12; // LinkSta: Gen2 x1
    // 0x90: MSI-X -> next 0x00, 32 vectors @ BAR2
    b[0x90] = 0x11; b[0x91] = 0x00; b[0x92] = 0x1F; b[0x93] = 0x00;
    b[0x94] = 0x02; // BIR=2
    b[0x98] = 0x02; // PBA BIR=2

    // 0x100: AER (0x0001) v1 -> next 0x140
    b[0x100] = 0x01; b[0x101] = 0x00; b[0x102] = 0x01; b[0x103] = 0x14;
    // 0x140: DSN (0x0003) v1 -> next 0x000
    b[0x140] = 0x03; b[0x141] = 0x00; b[0x142] = 0x01; b[0x143] = 0x00;
    b[0x144] = 0x11; b[0x145] = 0x22; b[0x146] = 0x33; b[0x147] = 0x44;
    b[0x148] = 0x55; b[0x149] = 0x66; b[0x14A] = 0x77; b[0x14B] = 0x88;
    return b;
}

bool has_code(const CfgAuditResult& r, const std::string& code) {
    for (const auto& f : r.findings) {
        if (f.code == code) return true;
    }
    return false;
}

void test_clean_donor_and_lspci_parser() {
    auto donor = make_clean_donor_4k();
    auto res = parse_and_audit_cfg_bytes(donor, "clean_donor.bin");
    assert(res.loaded);
    assert(res.vendor_id == 0x10EC && res.device_id == 0x8125);
    assert(res.subsys_vid == 0x1458 && res.subsys_did == 0xE000);
    assert(res.has_pcie_cap && res.pcie_cap_ver == 2);
    assert(res.has_msix && res.msix_table_size == 32 && res.msix_table_bir == 2);
    assert(res.has_aer);
    assert(res.has_dsn && res.dsn == 0x8877665544332211ULL);
    assert(res.findings.empty());

    // lspci -xxxx text parsing test
    std::string lspci_txt =
        "00: ec 10 25 81 07 00 10 00 05 00 00 02 00 00 00 00\n"
        "10: 01 f0 00 00 00 00 00 00 04 00 70 fc 00 00 00 00\n"
        "20: 00 00 00 00 00 00 00 00 00 00 00 00 58 14 00 e0\n"
        "30: 00 00 00 00 40 00 00 00 00 00 00 00 00 01 00 00\n"
        "40: 01 50 03 c8 00 00 00 00 00 00 00 00 00 00 00 00\n"
        "50: 10 90 02 00 00 00 00 00 00 00 00 00 12 00 00 00\n"
        "90: 11 00 1f 00 02 00 00 00 02 00 00 00 00 00 00 00\n"
        "100: 01 00 01 14 00 00 00 00 00 00 00 00 00 00 00 00\n"
        "140: 03 00 01 00 11 22 33 44 55 66 77 88 00 00 00 00\n";
    std::vector<uint8_t> parsed;
    assert(try_parse_hex_text_cfg(lspci_txt, parsed));
    auto res2 = parse_and_audit_cfg_bytes(parsed, "lspci.txt", "hex-text");
    assert(res2.loaded);
    assert(res2.vendor_id == 0x10EC && res2.device_id == 0x8125);
    assert(res2.has_dsn && res2.dsn == 0x8877665544332211ULL);
    assert(res2.findings.empty());
}

void test_broken_card_and_diff() {
    auto donor = make_clean_donor_4k();
    auto card = donor;
    // Inject classic firmware mistakes:
    card[0x2C] = 0xEE; card[0x2D] = 0x10; // partial spoof subsys 10EE
    card[0x52] = 0x01;                   // PCIe Cap v1
    card[0x94] = 0x04;                   // MSI-X BIR points to empty BAR4
    card[0x143] = 0x16;                  // Chain DSN -> 0x160 (Xilinx VSEC)
    card[0x160] = 0x0B; card[0x161] = 0x00; card[0x162] = 0x01; card[0x163] = 0x00;
    card[0x164] = 0x01; card[0x165] = 0x00; // VSEC ID=0x0001
    // Zero DSN
    for (int i = 0x144; i <= 0x14B; ++i) card[i] = 0;

    auto d_res = parse_and_audit_cfg_bytes(donor, "donor.bin");
    auto c_res = parse_and_audit_cfg_bytes(card, "card.bin");

    assert(has_code(c_res, "BIN-SUBSYSFPGA"));
    assert(has_code(c_res, "BIN-PCIEVER"));
    assert(has_code(c_res, "BIN-MSIXBAR"));
    assert(has_code(c_res, "BIN-DSN0"));
    assert(has_code(c_res, "BIN-XILVSEC"));

    auto diff = diff_cfg(d_res, c_res);
    assert(diff.valid);
    assert(diff.differing_bytes > 0);
    bool saw_extra_vsec = false;
    bool saw_subsys_diff = false;
    for (const auto& e : diff.entries) {
        if (e.field == "Extra ExtCap" && e.offset_str == "0x000B") saw_extra_vsec = true;
        if (e.field == "Subsystem VID:DID") saw_subsys_diff = true;
    }
    assert(saw_extra_vsec);
    assert(saw_subsys_diff);
}

void test_known_ids_and_loops() {
    assert(is_fpga_vendor(0x10EE));
    assert(lookup_known_dma_fpga_id(0x10EE, 0x0666) != nullptr);
    assert(is_known_bad_dsn(0));
    assert(is_known_bad_dsn(0xDEADBEEFDEADBEEFULL));
    assert(!is_known_bad_dsn(0x8877665544332211ULL));

    // Cap loop test
    std::vector<uint8_t> loop(256, 0);
    loop[0x00] = 0xEC; loop[0x01] = 0x10; loop[0x02] = 0x68; loop[0x03] = 0x81;
    loop[0x06] = 0x10; loop[0x34] = 0x40;
    loop[0x40] = 0x01; loop[0x41] = 0x40; // points to self!
    auto lres = parse_and_audit_cfg_bytes(loop, "loop.bin");
    assert(has_code(lres, "BIN-CAPLOOP"));

    // Invalid StdCap / ExtCap pointer test + RWEverything 32-bit LE dword format
    std::string rw_txt =
        "0000: 812510EC 00100007 02000005 00000000\n"
        "0010: 0000F001 00000000 FC700004 00000000\n"
        "0020: 00000000 00000000 00000000 E0001458\n"
        "0030: 00000000 00000040 00000000 00000100\n"
        "0040: 00035001 00000000 00000000 00000000\n"
        "0050: 00020010 00000000 00000000 00000012\n"
        "0100: 00410003 44332211 88776655 00000000\n"; // ExtCap next=0x004 (<0x100 invalid!)
    std::vector<uint8_t> rw_bytes;
    assert(try_parse_hex_text_cfg(rw_txt, rw_bytes));
    auto rw_res = parse_and_audit_cfg_bytes(rw_bytes, "rw.txt", "hex-text");
    assert(rw_res.vendor_id == 0x10EC && rw_res.device_id == 0x8125);
    assert(rw_res.subsys_vid == 0x1458 && rw_res.subsys_did == 0xE000);
    assert(has_code(rw_res, "BIN-EXTPTR"));
}

void test_whea_and_rdtsc_analysis() {
    std::vector<std::string> xmls = {
        "<Event><System><TimeCreated SystemTime='2026-12-17T10:00:00Z'/></System>"
        "<EventData><Data Name='VendorID'>0x10EC</Data><Data Name='DeviceID'>0x8125</Data>"
        "<Data Name='Bus'>4</Data><Data Name='Device'>0</Data><Data Name='Function'>0</Data>"
        "<Data Name='PrimaryDeviceName'>PCI\\VEN_10EC</Data></EventData></Event>"
    };
    auto w = parse_whea17_events_from_xmls(xmls);
    assert(w.size() == 1);
    assert(w[0].vendor_id == 0x10EC && w[0].device_id == 0x8125);
    assert(w[0].has_bdf && w[0].bus == 4 && w[0].device == 0 && w[0].function == 0);

    std::vector<uint32_t> cycles(1024, 900);
    for (size_t i = 64; i < 128; ++i) cycles[i] = 9500; // ext config spike
    auto prof = analyze_rdtsc_profile(cycles.data(), cycles.size());
    assert(prof.p50_cycles == 900);
    assert(prof.outlier_count == 64);
}

void test_live_audit_smoke() {
    AuditParams ap;
    auto rep = run_full_audit(ap);
    assert(!rep.devices.empty());
    assert(!rep.posture.cpu_vendor.empty());
}

} // namespace

int main() {
    test_clean_donor_and_lspci_parser();
    test_broken_card_and_diff();
    test_known_ids_and_loops();
    test_whea_and_rdtsc_analysis();
    test_live_audit_smoke();
    std::cout << "All dma_audit unit tests passed.\n";
    return 0;
}
