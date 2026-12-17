#include "dma_audit_drv.h"
#include <wdmsec.h>
#include <intrin.h>

// {9B3E2B61-5D12-4A84-9F1A-2B74D1128C01}
static const GUID GUID_DEVCLASS_DMA_AUDIT =
    { 0x9b3e2b61, 0x5d12, 0x4a84, { 0x9f, 0x1a, 0x2b, 0x74, 0xd1, 0x12, 0x8c, 0x01 } };

DRIVER_INITIALIZE DriverEntry;
static DRIVER_UNLOAD DriverUnload;
static DRIVER_DISPATCH IrpCreateClose;
static DRIVER_DISPATCH IrpDeviceControl;

static PVOID MapRoUncachedPage(uint64_t phys_addr, SIZE_T* out_page_off, SIZE_T map_len) {
    uint64_t page_base = phys_addr & ~0xFFFULL;
    SIZE_T page_off = (SIZE_T)(phys_addr & 0xFFFULL);
    SIZE_T span = page_off + map_len;
    if (out_page_off) *out_page_off = page_off;

    PHYSICAL_ADDRESS pa;
    pa.QuadPart = (LONGLONG)page_base;

#if (NTDDI_VERSION >= NTDDI_WIN8)
    return MmMapIoSpaceEx(pa, span, PAGE_READONLY | PAGE_NOCACHE);
#else
    return MmMapIoSpace(pa, span, MmNonCached);
#endif
}

static uint32_t TimedReadUlong(volatile ULONG* ptr, uint32_t* out_cycles) {
    _mm_lfence();
    unsigned __int64 t0 = __rdtsc();
    _mm_lfence();
    ULONG val = READ_REGISTER_ULONG(ptr);
    _mm_lfence();
    unsigned __int64 t1 = __rdtsc();
    _mm_lfence();
    if (out_cycles) {
        unsigned __int64 delta = (t1 >= t0) ? (t1 - t0) : 0;
        *out_cycles = (delta > 0xFFFFFFFFULL) ? 0xFFFFFFFFu : (uint32_t)delta;
    }
    return (uint32_t)val;
}

static NTSTATUS HandleScanEcam(const DMA_ECAM_SCAN_IN* in, DMA_ECAM_SCAN_OUT* out) {
    if (!in || !out) return STATUS_INVALID_PARAMETER;
    if (in->ecam_base == 0 || in->end_bus < in->start_bus) return STATUS_INVALID_PARAMETER;

    RtlZeroMemory(out, sizeof(*out));

    for (uint32_t bus = in->start_bus; bus <= in->end_bus; ++bus) {
        for (uint32_t dev = 0; dev < 32; ++dev) {
            BOOLEAN multi_func = FALSE;
            for (uint32_t fn = 0; fn < 8; ++fn) {
                uint64_t off = (((uint64_t)(bus - in->start_bus)) << 20) |
                               (((uint64_t)dev) << 15) |
                               (((uint64_t)fn) << 12);
                uint64_t pa = in->ecam_base + off;

                PVOID mapped = MapRoUncachedPage(pa, NULL, 64);
                if (!mapped) {
                    if (fn == 0) break;
                    continue;
                }

                volatile ULONG* regs = (volatile ULONG*)mapped;
                uint32_t id = (uint32_t)READ_REGISTER_ULONG(&regs[0]);
                uint16_t vid = (uint16_t)(id & 0xFFFFu);
                uint16_t did = (uint16_t)((id >> 16) & 0xFFFFu);

                if (vid != 0xFFFFu && vid != 0x0000u) {
                    uint32_t bhlc = (uint32_t)READ_REGISTER_ULONG(&regs[3]);
                    if (fn == 0) {
                        uint8_t hdr_type = (uint8_t)((bhlc >> 16) & 0xFFu);
                        multi_func = ((hdr_type & 0x80u) != 0) ? TRUE : FALSE;
                    }
                    if (out->count < DMA_MAX_ECAM_ENTRIES) {
                        uint32_t rev_cc = (uint32_t)READ_REGISTER_ULONG(&regs[2]);
                        uint32_t subsys = (uint32_t)READ_REGISTER_ULONG(&regs[0x2C / 4]);

                        DMA_ECAM_DEV_ENTRY* e = &out->entries[out->count++];
                        e->segment = in->segment;
                        e->bus = (uint8_t)bus;
                        e->device = (uint8_t)dev;
                        e->function = (uint8_t)fn;
                        e->prog_if = (uint8_t)((rev_cc >> 8) & 0xFFu);
                        e->sub_class = (uint8_t)((rev_cc >> 16) & 0xFFu);
                        e->base_class = (uint8_t)((rev_cc >> 24) & 0xFFu);
                        e->vendor_id = vid;
                        e->device_id = did;
                        e->subsys_vid = (uint16_t)(subsys & 0xFFFFu);
                        e->subsys_did = (uint16_t)((subsys >> 16) & 0xFFFFu);
                    } else {
                        out->truncated = 1;
                    }
                }
                MmUnmapIoSpace(mapped, 64);

                if (fn == 0 && (!multi_func || vid == 0xFFFFu || vid == 0x0000u)) {
                    break;
                }
            }
        }
    }
    return STATUS_SUCCESS;
}

static NTSTATUS HandleReadCfgTimed(const DMA_CFG_READ_IN* in, DMA_CFG_READ_OUT* out) {
    if (!in || !out) return STATUS_INVALID_PARAMETER;
    if (in->ecam_base == 0 || in->bus < in->start_bus || in->device >= 32 || in->function >= 8) {
        return STATUS_INVALID_PARAMETER;
    }

    uint64_t off = (((uint64_t)(in->bus - in->start_bus)) << 20) |
                   (((uint64_t)in->device) << 15) |
                   (((uint64_t)in->function) << 12);
    uint64_t pa = in->ecam_base + off;

    PVOID mapped = MapRoUncachedPage(pa, NULL, 4096);
    if (!mapped) return STATUS_INSUFFICIENT_RESOURCES;

    volatile ULONG* regs = (volatile ULONG*)mapped;
    ULONG* out_dw = (ULONG*)out->data;
    for (uint32_t i = 0; i < 1024; ++i) {
        out_dw[i] = TimedReadUlong(&regs[i], &out->cycles[i]);
    }
    MmUnmapIoSpace(mapped, 4096);
    return STATUS_SUCCESS;
}

static NTSTATUS HandlePeekBarTimed(const DMA_BAR_PEEK_IN* in, DMA_BAR_PEEK_OUT* out) {
    if (!in || !out) return STATUS_INVALID_PARAMETER;
    if (in->phys_addr == 0 || in->byte_len == 0 || in->byte_len > 256 || (in->byte_len & 3u) != 0) {
        return STATUS_INVALID_PARAMETER;
    }

    SIZE_T page_off = 0;
    PVOID mapped = MapRoUncachedPage(in->phys_addr, &page_off, in->byte_len);
    if (!mapped) return STATUS_INSUFFICIENT_RESOURCES;

    RtlZeroMemory(out, sizeof(*out));
    out->byte_len = in->byte_len;

    volatile ULONG* regs = (volatile ULONG*)((const uint8_t*)mapped + page_off);
    ULONG* out_dw = (ULONG*)out->data;
    uint32_t cnt = in->byte_len / 4u;
    for (uint32_t i = 0; i < cnt; ++i) {
        out_dw[i] = TimedReadUlong(&regs[i], &out->cycles[i]);
    }
    MmUnmapIoSpace(mapped, page_off + in->byte_len);
    return STATUS_SUCCESS;
}

static NTSTATUS HandleReadIommuMmio(const DMA_IOMMU_MMIO_IN* in, DMA_IOMMU_MMIO_OUT* out) {
    if (!in || !out || in->phys_base == 0) return STATUS_INVALID_PARAMETER;

    PVOID mapped = MapRoUncachedPage(in->phys_base, NULL, 0x100);
    if (!mapped) return STATUS_INSUFFICIENT_RESOURCES;

    RtlZeroMemory(out, sizeof(*out));
    volatile ULONG* r32 = (volatile ULONG*)mapped;
    if (in->is_intel) {
        ULONG cap_lo  = READ_REGISTER_ULONG(&r32[0x08 / 4]);
        ULONG cap_hi  = READ_REGISTER_ULONG(&r32[0x0C / 4]);
        ULONG ecap_lo = READ_REGISTER_ULONG(&r32[0x10 / 4]);
        ULONG ecap_hi = READ_REGISTER_ULONG(&r32[0x14 / 4]);
        ULONG gsts    = READ_REGISTER_ULONG(&r32[0x1C / 4]);
        out->cap_or_info  = ((uint64_t)cap_hi << 32) | cap_lo;
        out->ecap_or_ctrl = ((uint64_t)ecap_hi << 32) | ecap_lo;
        out->gsts_or_stat = gsts;
        out->hw_enabled   = (gsts & (1u << 31)) ? 1u : 0u;
    } else {
        ULONG ctrl_lo = READ_REGISTER_ULONG(&r32[0x18 / 4]);
        ULONG ctrl_hi = READ_REGISTER_ULONG(&r32[0x1C / 4]);
        ULONG efr_lo  = READ_REGISTER_ULONG(&r32[0x30 / 4]);
        ULONG efr_hi  = READ_REGISTER_ULONG(&r32[0x34 / 4]);
        out->cap_or_info  = ((uint64_t)efr_hi << 32) | efr_lo;
        out->ecap_or_ctrl = ((uint64_t)ctrl_hi << 32) | ctrl_lo;
        out->gsts_or_stat = ctrl_lo;
        out->hw_enabled   = (ctrl_lo & 1u) ? 1u : 0u;
    }
    MmUnmapIoSpace(mapped, 0x100);
    return STATUS_SUCCESS;
}

static NTSTATUS IrpCreateClose(PDEVICE_OBJECT DeviceObject, PIRP Irp) {
    UNREFERENCED_PARAMETER(DeviceObject);
    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

static NTSTATUS IrpDeviceControl(PDEVICE_OBJECT DeviceObject, PIRP Irp) {
    UNREFERENCED_PARAMETER(DeviceObject);
    PIO_STACK_LOCATION irpSp = IoGetCurrentIrpStackLocation(Irp);
    ULONG code = irpSp->Parameters.DeviceIoControl.IoControlCode;
    ULONG inLen = irpSp->Parameters.DeviceIoControl.InputBufferLength;
    ULONG outLen = irpSp->Parameters.DeviceIoControl.OutputBufferLength;
    PVOID buf = Irp->AssociatedIrp.SystemBuffer;

    NTSTATUS status = STATUS_INVALID_DEVICE_REQUEST;
    ULONG_PTR info = 0;

    switch (code) {
        case IOCTL_DMA_GET_VERSION: {
            if (outLen < sizeof(DMA_DRV_VERSION_OUT)) {
                status = STATUS_BUFFER_TOO_SMALL;
                break;
            }
            DMA_DRV_VERSION_OUT* vo = (DMA_DRV_VERSION_OUT*)buf;
            LARGE_INTEGER freq;
            KeQueryPerformanceCounter(&freq);
            vo->version = DMA_AUDIT_DRV_VERSION;
            vo->build_flags = 1;
            vo->qpc_freq_hz = (uint64_t)freq.QuadPart;
            info = sizeof(*vo);
            status = STATUS_SUCCESS;
            break;
        }
        case IOCTL_DMA_SCAN_ECAM: {
            if (inLen < sizeof(DMA_ECAM_SCAN_IN) || outLen < sizeof(DMA_ECAM_SCAN_OUT)) {
                status = STATUS_BUFFER_TOO_SMALL;
                break;
            }
            DMA_ECAM_SCAN_IN in_copy;
            RtlCopyMemory(&in_copy, buf, sizeof(in_copy));
            status = HandleScanEcam(&in_copy, (DMA_ECAM_SCAN_OUT*)buf);
            if (NT_SUCCESS(status)) info = sizeof(DMA_ECAM_SCAN_OUT);
            break;
        }
        case IOCTL_DMA_READ_CFG_TIMED: {
            if (inLen < sizeof(DMA_CFG_READ_IN) || outLen < sizeof(DMA_CFG_READ_OUT)) {
                status = STATUS_BUFFER_TOO_SMALL;
                break;
            }
            DMA_CFG_READ_IN in_copy;
            RtlCopyMemory(&in_copy, buf, sizeof(in_copy));
            status = HandleReadCfgTimed(&in_copy, (DMA_CFG_READ_OUT*)buf);
            if (NT_SUCCESS(status)) info = sizeof(DMA_CFG_READ_OUT);
            break;
        }
        case IOCTL_DMA_PEEK_BAR_TIMED: {
            if (inLen < sizeof(DMA_BAR_PEEK_IN) || outLen < sizeof(DMA_BAR_PEEK_OUT)) {
                status = STATUS_BUFFER_TOO_SMALL;
                break;
            }
            DMA_BAR_PEEK_IN in_copy;
            RtlCopyMemory(&in_copy, buf, sizeof(in_copy));
            status = HandlePeekBarTimed(&in_copy, (DMA_BAR_PEEK_OUT*)buf);
            if (NT_SUCCESS(status)) info = sizeof(DMA_BAR_PEEK_OUT);
            break;
        }
        case IOCTL_DMA_READ_IOMMU_MMIO: {
            if (inLen < sizeof(DMA_IOMMU_MMIO_IN) || outLen < sizeof(DMA_IOMMU_MMIO_OUT)) {
                status = STATUS_BUFFER_TOO_SMALL;
                break;
            }
            DMA_IOMMU_MMIO_IN in_copy;
            RtlCopyMemory(&in_copy, buf, sizeof(in_copy));
            status = HandleReadIommuMmio(&in_copy, (DMA_IOMMU_MMIO_OUT*)buf);
            if (NT_SUCCESS(status)) info = sizeof(DMA_IOMMU_MMIO_OUT);
            break;
        }
        default:
            break;
    }

    Irp->IoStatus.Status = status;
    Irp->IoStatus.Information = info;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return status;
}

static VOID DriverUnload(PDRIVER_OBJECT DriverObject) {
    UNICODE_STRING sym;
    RtlInitUnicodeString(&sym, DMA_AUDIT_SYMLINK_NAME);
    IoDeleteSymbolicLink(&sym);
    if (DriverObject->DeviceObject) {
        IoDeleteDevice(DriverObject->DeviceObject);
    }
}

NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath) {
    UNREFERENCED_PARAMETER(RegistryPath);

    UNICODE_STRING devName, symName;
    RtlInitUnicodeString(&devName, DMA_AUDIT_DEVICE_NAME);
    RtlInitUnicodeString(&symName, DMA_AUDIT_SYMLINK_NAME);

    PDEVICE_OBJECT devObj = NULL;
    NTSTATUS status = IoCreateDeviceSecure(
        DriverObject,
        0,
        &devName,
        FILE_DEVICE_DMA_AUDIT,
        FILE_DEVICE_SECURE_OPEN,
        FALSE,
        &SDDL_DEVOBJ_SYS_ALL_ADM_ALL,
        &GUID_DEVCLASS_DMA_AUDIT,
        &devObj);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    status = IoCreateSymbolicLink(&symName, &devName);
    if (!NT_SUCCESS(status)) {
        IoDeleteDevice(devObj);
        return status;
    }

    DriverObject->MajorFunction[IRP_MJ_CREATE] = IrpCreateClose;
    DriverObject->MajorFunction[IRP_MJ_CLOSE] = IrpCreateClose;
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = IrpDeviceControl;
    DriverObject->DriverUnload = DriverUnload;

    return STATUS_SUCCESS;
}
