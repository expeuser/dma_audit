#pragma once

#ifdef _KERNEL_MODE
#include <ntddk.h>
typedef unsigned char      uint8_t;
typedef unsigned short     uint16_t;
typedef unsigned int       uint32_t;
typedef unsigned long long uint64_t;
#else
#include <windows.h>
#include <winioctl.h>
#include <cstdint>
#endif

#define DMA_AUDIT_DEVICE_NAME     L"\\Device\\DmaAuditProbe"
#define DMA_AUDIT_SYMLINK_NAME    L"\\DosDevices\\DmaAuditProbe"
#define DMA_AUDIT_USER_PATH       L"\\\\.\\DmaAuditProbe"
#define DMA_AUDIT_SERVICE_NAME    L"DmaAuditProbe"

#define DMA_AUDIT_DRV_VERSION     0x00010000u

#define FILE_DEVICE_DMA_AUDIT     0x8000u

#define IOCTL_DMA_GET_VERSION     CTL_CODE(FILE_DEVICE_DMA_AUDIT, 0x800, METHOD_BUFFERED, FILE_READ_ACCESS)
#define IOCTL_DMA_SCAN_ECAM       CTL_CODE(FILE_DEVICE_DMA_AUDIT, 0x801, METHOD_BUFFERED, FILE_READ_ACCESS)
#define IOCTL_DMA_READ_CFG_TIMED  CTL_CODE(FILE_DEVICE_DMA_AUDIT, 0x802, METHOD_BUFFERED, FILE_READ_ACCESS)
#define IOCTL_DMA_PEEK_BAR_TIMED  CTL_CODE(FILE_DEVICE_DMA_AUDIT, 0x803, METHOD_BUFFERED, FILE_READ_ACCESS)
#define IOCTL_DMA_READ_IOMMU_MMIO CTL_CODE(FILE_DEVICE_DMA_AUDIT, 0x804, METHOD_BUFFERED, FILE_READ_ACCESS)

#pragma pack(push, 1)

typedef struct _DMA_DRV_VERSION_OUT {
    uint32_t version;
    uint32_t build_flags;
    uint64_t qpc_freq_hz;
} DMA_DRV_VERSION_OUT;

typedef struct _DMA_ECAM_SCAN_IN {
    uint64_t ecam_base;
    uint16_t segment;
    uint8_t  start_bus;
    uint8_t  end_bus;
    uint32_t reserved;
} DMA_ECAM_SCAN_IN;

typedef struct _DMA_ECAM_DEV_ENTRY {
    uint16_t segment;
    uint8_t  bus;
    uint8_t  device;
    uint8_t  function;
    uint8_t  base_class;
    uint8_t  sub_class;
    uint8_t  prog_if;
    uint16_t vendor_id;
    uint16_t device_id;
    uint16_t subsys_vid;
    uint16_t subsys_did;
} DMA_ECAM_DEV_ENTRY;

#define DMA_MAX_ECAM_ENTRIES 256

typedef struct _DMA_ECAM_SCAN_OUT {
    uint32_t count;
    uint32_t truncated;
    DMA_ECAM_DEV_ENTRY entries[DMA_MAX_ECAM_ENTRIES];
} DMA_ECAM_SCAN_OUT;

typedef struct _DMA_CFG_READ_IN {
    uint64_t ecam_base;
    uint8_t  start_bus;
    uint8_t  bus;
    uint8_t  device;
    uint8_t  function;
} DMA_CFG_READ_IN;

typedef struct _DMA_CFG_READ_OUT {
    uint8_t  data[4096];
    uint32_t cycles[1024]; // __rdtsc() delta per dword 0x000..0xFFC
} DMA_CFG_READ_OUT;

typedef struct _DMA_BAR_PEEK_IN {
    uint64_t phys_addr;
    uint32_t byte_len; // multiple of 4, max 256
    uint32_t reserved;
} DMA_BAR_PEEK_IN;

typedef struct _DMA_BAR_PEEK_OUT {
    uint32_t byte_len;
    uint32_t reserved;
    uint8_t  data[256];
    uint32_t cycles[64];
} DMA_BAR_PEEK_OUT;

typedef struct _DMA_IOMMU_MMIO_IN {
    uint64_t phys_base;
    uint32_t is_intel; // 1 = Intel VT-d DRHD, 0 = AMD-Vi IVHD
    uint32_t reserved;
} DMA_IOMMU_MMIO_IN;

typedef struct _DMA_IOMMU_MMIO_OUT {
    uint64_t cap_or_info;   // Intel CAP_REG (+0x08), AMD Extended Feature (+0x30)
    uint64_t ecap_or_ctrl;  // Intel ECAP_REG (+0x10), AMD Control (+0x18)
    uint32_t gsts_or_stat;  // Intel GSTS_REG (+0x1C), AMD Status (+0x2020)
    uint32_t hw_enabled;    // 1 if hardware translation enable bit is set
} DMA_IOMMU_MMIO_OUT;

#pragma pack(pop)
