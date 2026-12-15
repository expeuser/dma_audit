#pragma once

#include <cstdint>
#include <string>

namespace dma {

struct DonorSig {
    uint16_t vid;
    uint16_t did;
    const char* name;
    const char* note;
};

const char* lookup_vendor_name(uint16_t vid);
std::string lookup_pci_class_name(uint8_t base_class, uint8_t sub_class, uint8_t prog_if);
bool is_fpga_vendor(uint16_t vid);
const char* lookup_known_dma_fpga_id(uint16_t vid, uint16_t did);
const DonorSig* lookup_overused_donor(uint16_t vid, uint16_t did);
bool is_known_bad_dsn(uint64_t dsn);

} // namespace dma
