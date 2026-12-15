#include "known_ids.hpp"
#include "common.hpp"

namespace dma {

const char* lookup_vendor_name(uint16_t vid) {
    switch (vid) {
        case 0x8086: return "Intel";
        case 0x1022: return "AMD";
        case 0x1002: return "AMD/ATI";
        case 0x10DE: return "NVIDIA";
        case 0x10EC: return "Realtek";
        case 0x14E4: return "Broadcom";
        case 0x168C: return "Qualcomm Atheros";
        case 0x17CB: return "Qualcomm";
        case 0x14C3: return "MediaTek";
        case 0x144D: return "Samsung";
        case 0x1987: return "Phison";
        case 0x1344: return "Micron";
        case 0x15B7: return "SanDisk / WD";
        case 0x1C5C: return "SK hynix";
        case 0x2646: return "Kingston";
        case 0x1912: return "Renesas";
        case 0x1B21: return "ASMedia";
        case 0x1B4B: return "Marvell";
        case 0x1D6A: return "Aquantia / Marvell";
        case 0x1102: return "Creative";
        case 0x13F6: return "C-Media";
        case 0x10EE: return "Xilinx (FPGA)";
        case 0x1172: return "Altera / Intel FPGA";
        case 0x1204: return "Lattice (FPGA)";
        case 0x1D0F: return "Amazon FPGA";
        case 0x1556: return "PLDA";
        case 0x10B5: return "PLX / Broadcom Switch";
        case 0x12D8: return "Pericom / Diodes";
        case 0x1106: return "VIA";
        case 0x15AD: return "VMware";
        case 0x1AF4: return "Red Hat (VirtIO)";
        case 0x1B36: return "Red Hat (QEMU)";
        default:     return "Unknown";
    }
}

std::string lookup_pci_class_name(uint8_t base_class, uint8_t sub_class, uint8_t prog_if) {
    switch (base_class) {
        case 0x00: return "Unclassified (Pre-2.0)";
        case 0x01:
            switch (sub_class) {
                case 0x00: return "SCSI Controller";
                case 0x01: return "IDE Controller";
                case 0x04: return "RAID Controller";
                case 0x06: return (prog_if == 0x01) ? "SATA AHCI Controller" : "SATA Controller";
                case 0x08: return (prog_if == 0x02) ? "NVMe Controller" : "NVM Controller";
                default:   return "Mass Storage";
            }
        case 0x02:
            switch (sub_class) {
                case 0x00: return "Ethernet Controller";
                case 0x80: return "Network / Wi-Fi Controller";
                default:   return "Network Controller";
            }
        case 0x03:
            switch (sub_class) {
                case 0x00: return "VGA / GPU Controller";
                case 0x02: return "3D Controller";
                default:   return "Display Controller";
            }
        case 0x04:
            switch (sub_class) {
                case 0x00: return "Multimedia Video";
                case 0x01: return "Multimedia Audio";
                case 0x03: return "HD Audio (HDA)";
                default:   return "Multimedia";
            }
        case 0x05: return "Memory Controller";
        case 0x06:
            switch (sub_class) {
                case 0x00: return "Host Bridge";
                case 0x01: return "ISA Bridge";
                case 0x04: return "PCI-to-PCI Bridge";
                default:   return "Bridge Device";
            }
        case 0x07: return "Simple Comm Controller";
        case 0x08: return "Base System Peripheral";
        case 0x0A: return "Docking Station";
        case 0x0B: return "Processor";
        case 0x0C:
            switch (sub_class) {
                case 0x00: return "FireWire (1394)";
                case 0x03:
                    if (prog_if == 0x30) return "USB 3.x xHCI Controller";
                    if (prog_if == 0x40) return "USB4 Host Router";
                    return "USB Controller";
                case 0x05: return "SMBus Controller";
                default:   return "Serial Bus Controller";
            }
        case 0x0D: return "Wireless Controller";
        case 0x10: return "Encryption Controller";
        case 0x11: return "Signal Processing";
        case 0x13: return "Non-Essential Instrumentation";
        case 0xFF: return "Unassigned / Vendor-Specific";
        default:   return "Class " + hex8(base_class) + ":" + hex8(sub_class);
    }
}

bool is_fpga_vendor(uint16_t vid) {
    return vid == 0x10EE || vid == 0x1172 || vid == 0x1204 || vid == 0x1D0F || vid == 0x10DC;
}

const char* lookup_known_dma_fpga_id(uint16_t vid, uint16_t did) {
    if (vid == 0x10EE) {
        switch (did) {
            case 0x0666: return "PCILeech / Screamer Default Xilinx Device ID (0666)";
            case 0x7011: return "Xilinx 7-Series PCIe IP Default (x1 Gen1)";
            case 0x7012: return "Xilinx 7-Series PCIe IP Default (x2 Gen1)";
            case 0x7014: return "Xilinx 7-Series PCIe IP Default (x4 Gen1)";
            case 0x7021: return "Xilinx 7-Series PCIe IP Default (x1 Gen2)";
            case 0x7022: return "Xilinx 7-Series PCIe IP Default (x2 Gen2)";
            case 0x7024: return "Xilinx 7-Series PCIe IP Default (x4 Gen2)";
            case 0x7028: return "Xilinx 7-Series PCIe IP Default (x8 Gen2)";
            case 0x7038: return "Xilinx 7-Series PCIe IP Default (x8 Gen3)";
            case 0x8024: return "Xilinx UltraScale PCIe IP Default";
            case 0x9024:
            case 0x9034: return "Xilinx UltraScale+ PCIe IP Default";
            default:     return "Raw Xilinx FPGA PCIe Device";
        }
    }
    if (vid == 0x1172) return "Raw Altera / Intel FPGA PCIe Device";
    if (vid == 0x1204) return "Raw Lattice FPGA PCIe Device";
    if (vid == 0x1D0F && (did & 0xF000) == 0xF000) return "Amazon / Open FPGA PCIe ID";
    return nullptr;
}

const DonorSig* lookup_overused_donor(uint16_t vid, uint16_t did) {
    static const DonorSig kPool[] = {
        {0x10EC, 0x8168, "Realtek RTL8111/8168 GbE", "Самый массовый публичный донор из слитых прошивок"},
        {0x10EC, 0x8136, "Realtek RTL810xE Fast Ethernet", "Частый дефолтный шаблон DMA-прошивок"},
        {0x10EC, 0x8125, "Realtek RTL8125 2.5GbE", "Популярный донор для кастомных 35T/75T сборок"},
        {0x8086, 0x1533, "Intel I210 GbE", "Частый донор из-за открытой документации Intel"},
        {0x8086, 0x2723, "Intel Wi-Fi 6 AX200", "Массовый публичный шаблон Wi-Fi донора"},
        {0x8086, 0x2725, "Intel Wi-Fi 6E AX210", "Массовый шаблон Wi-Fi 6E донора"},
        {0x14E4, 0x16BC, "Broadcom BCM57765 SDXC Card Reader", "Классический публичный донор PCILeech/Squirrel"},
        {0x14E4, 0x43A0, "Broadcom BCM4360 802.11ac", "Частый публичный шаблон"},
        {0x168C, 0x003C, "Qualcomm Atheros QCA6174/AR9462", "Частый публичный шаблон Wi-Fi"},
        {0x168C, 0x003E, "Qualcomm Atheros QCA6174 802.11ac", "Частый публичный шаблон Wi-Fi"},
        {0x1B21, 0x1142, "ASMedia ASM1042A USB 3.0", "Популярный xHCI донор для DMA-прошивок"},
        {0x1B21, 0x2142, "ASMedia ASM2142 USB 3.1", "Популярный xHCI донор"},
        {0x1912, 0x0014, "Renesas uPD720201 USB 3.0", "Популярный xHCI донор"},
        {0x1102, 0x0012, "Creative Sound Blaster Recon3D/Z", "Старый публичный аудио-донор"},
    };
    for (const auto& d : kPool) {
        if (d.vid == vid && d.did == did) return &d;
    }
    return nullptr;
}

bool is_known_bad_dsn(uint64_t dsn) {
    if (dsn == 0 || dsn == 0xFFFFFFFFFFFFFFFFULL) return true;
    if (dsn == 0x0101010101010101ULL || dsn == 0x1111111111111111ULL ||
        dsn == 0xAAAAAAAAAAAAAAAAULL || dsn == 0x5555555555555555ULL ||
        dsn == 0xDEADBEEFDEADBEEFULL || dsn == 0x0123456789ABCDEFULL ||
        dsn == 0x00000000DEADBEEFULL || dsn == 0x0000000100000001ULL) {
        return true;
    }
    // Check if all 8 bytes are identical
    uint8_t b0 = static_cast<uint8_t>(dsn & 0xFF);
    bool all_same = true;
    for (int i = 1; i < 8; ++i) {
        if (((dsn >> (i * 8)) & 0xFF) != b0) {
            all_same = false;
            break;
        }
    }
    return all_same;
}

} // namespace dma
