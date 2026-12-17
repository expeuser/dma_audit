#include "ac_engine.hpp"
#include "known_ids.hpp"

#include <algorithm>
#include <cstdint>
#include <filesystem>
#include <set>
#include <unordered_map>

namespace dma {

namespace {

bool is_bridge_device(const PciDeviceInfo& d) {
    if (d.base_class.has_value() && *d.base_class == 0x06) return true;
    if (d.pcie_device_type.has_value()) {
        uint32_t t = *d.pcie_device_type;
        if (t >= 6 && t <= 14) return true;
    }
    return false;
}

bool is_rciep_or_integrated_amd_intel(const PciDeviceInfo& d) {
    if (d.pcie_device_type.has_value() && *d.pcie_device_type == 4) return true;
    if (d.bus.has_value() && *d.bus == 0 && (d.vendor_id == 0x8086 || d.vendor_id == 0x1022)) {
        return true;
    }
    return false;
}

int severity_weight(Severity s) {
    switch (s) {
        case Severity::Critical: return 45;
        case Severity::High:     return 25;
        case Severity::Medium:   return 12;
        case Severity::Low:      return 4;
        default:                 return 0;
    }
}

std::optional<std::string> find_cfg_for_bdf(const std::string& dir_path, const std::string& bdf) {
    namespace fs = std::filesystem;
    if (dir_path.empty() || bdf.size() < 7 || bdf[0] == '-') return std::nullopt;
    std::error_code ec;
    if (!fs::exists(dir_path, ec) || !fs::is_directory(dir_path, ec)) return std::nullopt;

    std::string b_u = bdf;
    for (char& c : b_u) { if (c == ':' || c == '.') c = '_'; }
    std::string b_d = bdf;
    for (char& c : b_d) { if (c == ':' || c == '.') c = '-'; }
    std::string b_c;
    for (char c : bdf) { if (c != ':' && c != '.') b_c.push_back(c); }

    const std::string stems[] = {b_u, b_d, b_c, to_lower_ascii(b_u), to_lower_ascii(b_d)};
    const std::string exts[] = {".bin", ".txt", ".cfg", ".hex"};
    for (const auto& s : stems) {
        for (const auto& e : exts) {
            fs::path p = fs::path(dir_path) / (s + e);
            if (fs::exists(p, ec) && fs::is_regular_file(p, ec)) {
                return p.string();
            }
        }
    }
    return std::nullopt;
}

const McfgAllocation* find_mcfg_for_bus(const SystemPosture& sp, uint32_t bus) {
    for (const auto& m : sp.mcfg_entries) {
        if (m.segment_group == 0 && bus >= m.start_bus && bus <= m.end_bus) {
            return &m;
        }
    }
    return nullptr;
}

void audit_global_posture(const SystemPosture& sp, const UsbScanResult& usb,
                          const std::vector<PciDeviceInfo>& ghosts,
                          std::vector<AcFinding>& out) {
    if (sp.test_signing) {
        out.push_back({Severity::High, "SYS-TESTSIGN", "OS/Security",
            "Включён Test Signing Mode",
            "CodeIntegrityOptions=0x" + hex32(sp.ci_options),
            "EAC/Vanguard/BattlEye блокируют запуск или помечают сессию при активном TestSigning",
            "bcdedit /set testsigning off"});
    }
    if (sp.debug_mode || sp.kdbg_enabled) {
        out.push_back({Severity::Critical, "SYS-KDBG", "OS/Security",
            "Активен Kernel Debugger / Debug Mode",
            "kdbg=" + std::to_string(sp.kdbg_enabled) + " ci_dbg=" + std::to_string(sp.debug_mode),
            "Ядерная отладка блокируется всеми kernel-level античитами",
            "bcdedit /debug off"});
    }
    if (sp.secure_boot_enabled.has_value() && !*sp.secure_boot_enabled) {
        out.push_back({Severity::Medium, "SYS-SECBOOT", "OS/Security",
            "UEFI Secure Boot выключен",
            "UEFISecureBootEnabled=0",
            "Vanguard/FACEIT требуют включённый Secure Boot",
            "Включи Secure Boot в UEFI"});
    }

    if (sp.cpu_vendor == "GenuineIntel") {
        if (!sp.dmar.present) {
            out.push_back({Severity::Medium, "IOM-NODMAR", "IOMMU/VT-d",
                "Таблица ACPI DMAR отсутствует (VT-d выключен в BIOS)",
                "ACPI DMAR not found",
                "Без VT-d нет аппаратной изоляции DMA; Vanguard/FACEIT всё чаще проверяют наличие DMAR/IOMMU",
                "Включи Intel VT-d / Pre-Boot DMA Protection в BIOS"});
        } else {
            bool opt_in = (sp.dmar.flags & 0x04) != 0;
            bool intr_remap = (sp.dmar.flags & 0x01) != 0;
            if (!opt_in) {
                out.push_back({Severity::Low, "IOM-OPTIN", "IOMMU/VT-d",
                    "DMAR есть, но DMA_CTRL_PLATFORM_OPT_IN_FLAG = 0",
                    "DMAR.Flags=0x" + hex8(sp.dmar.flags) + " IntrRemap=" + std::to_string(intr_remap),
                    "Kernel DMA Protection (Windows DMA Guard) может не активировать полную изоляцию внешних слотов",
                    "Проверь BIOS: Kernel DMA Protection / Pre-boot DMA Protection"});
            }
            if (!sp.dmar.rmrrs.empty()) {
                out.push_back({Severity::Info, "IOM-RMRR", "IOMMU/VT-d",
                    "Найдены RMRR-исключения в DMAR (" + std::to_string(sp.dmar.rmrrs.size()) + ")",
                    "RMRR regions present in DMAR",
                    "Исключения RMRR открывают прямое чтение/запись памяти для указанных BDF",
                    "Проверь список BDF внутри RMRR"});
            }
        }
    } else if (sp.cpu_vendor == "AuthenticAMD") {
        if (!sp.ivrs.present) {
            out.push_back({Severity::Medium, "IOM-NOIVRS", "IOMMU/AMD-Vi",
                "Таблица ACPI IVRS отсутствует (AMD-Vi / IOMMU выключен в BIOS)",
                "ACPI IVRS not found",
                "Без IOMMU DMA-карты видят всю физическую RAM напрямую; современные АЧ проверяют IVRS",
                "Включи AMD IOMMU (NBIO -> IOMMU = Enabled) в BIOS"});
        }
    }

    for (const auto& hit : usb.hits) {
        out.push_back({hit.severity, hit.present ? "USB-LIVE" : "USB-HIST", "Bridge/USB",
            std::string(hit.present ? "Подключён DMA/JTAG USB-мост: " : "Следы DMA/JTAG USB в PnP: ") + hit.bridge_role,
            "VID_" + hex16(hit.vid) + "&PID_" + hex16(hit.pid) + " Svc=" + (hit.service.empty() ? "-" : hit.service),
            hit.present
                ? "Наличие FT601/FT2232/JTAG на том же ПК — прямой маркер отладки или 1-PC/подключённой DMA-платы"
                : "Античиты сканируют реестр USB Enum на следы FT601/Xilinx JTAG/FX3",
            hit.present ? "Отключи USB/JTAG порт от игрового ПК" : "Вычисти ghost-устройство и драйвер из системы"});
    }
    for (const auto& drv : usb.suspicious_drivers) {
        out.push_back({Severity::Medium, "USB-DRV", "Bridge/Driver",
            "Установлен драйвер DMA/FPGA моста: " + drv,
            "HKLM\\SYSTEM\\CurrentControlSet\\Services",
            "Установленные сервисы FTD3XX/xusb22/CYUSB3 индексируются античитами",
            "Удали неиспользуемый драйвер на игровом хосте"});
    }

    for (const auto& g : ghosts) {
        if (is_fpga_vendor(g.vendor_id) || g.problem_code == 10 || g.problem_code == 28 || g.problem_code == 43) {
            out.push_back({Severity::Medium, "PNP-GHOST", "PnP/History",
                "В истории PnP остался отключённый PCIe-девайс: " + hex16(g.vendor_id) + ":" + hex16(g.device_id),
                g.instance_id + " (" + problem_code_desc(g.problem_code) + ")",
                "Следы перешитых/переткнутых PCIe-карт сохраняются в HKLM\\SYSTEM\\CurrentControlSet\\Enum\\PCI",
                "Удали ghost-узел через Device Manager / pnputil"});
        }
    }
}

void audit_single_device(AuditedDevice& ad,
                         const SystemPosture& sp,
                         const std::unordered_map<uint64_t, std::vector<std::string>>& dsn_owners,
                         uint32_t bus_median_rdtsc) {
    const auto& d = ad.dev;
    auto add = [&](Severity sev, const char* code, const char* cat,
                   const std::string& title, const std::string& ev,
                   const std::string& why, const std::string& fix) {
        ad.findings.push_back({sev, code, cat, title, ev, why, fix});
    };

    if (!d.ids_parsed) return;

    // 1. Raw FPGA / Default PCILeech VID:DID
    if (const char* fpga_note = lookup_known_dma_fpga_id(d.vendor_id, d.device_id)) {
        add(Severity::Critical, "ID-001", "Silicon/ID",
            std::string("Открытый FPGA / DMA ID: ") + fpga_note,
            "VID=" + hex16(d.vendor_id) + " DID=" + hex16(d.device_id) + " Sub=" + hex16(d.subsys_vid) + ":" + hex16(d.subsys_did),
            "Любой античит держит 10EE/1172/1204 и 0666/70xx в жёстком чёрном списке",
            "Замени VID/DID/Subsys/Class на реального PCIe-донора с согласованными BAR/Cap/DSN");
        ad.is_suspected_dma = true;
    }

    // 2. Partial spoof: SubsysVID == FPGA
    if (!is_fpga_vendor(d.vendor_id) && d.has_subsys && is_fpga_vendor(d.subsys_vid)) {
        add(Severity::Critical, "ID-002", "Silicon/ID",
            "Частичный спуфинг: Subsystem VID принадлежит FPGA",
            "Main=" + hex16(d.vendor_id) + ":" + hex16(d.device_id) + " SubsysVID=" + hex16(d.subsys_vid),
            "Классический пропуск при прошивке: основной VID поменяли, а SubsysVID остался от FPGA",
            "Пропиши валидный Subsystem Vendor/Device ID от донора");
        ad.is_suspected_dma = true;
    }

    // 3. Subsystem zero/invalid
    if (!ad.is_bridge && !is_rciep_or_integrated_amd_intel(d)) {
        if (!d.has_subsys || d.subsys_vid == 0x0000 || d.subsys_vid == 0xFFFF || d.subsys_did == 0x0000) {
            add(Severity::High, "ID-003", "Silicon/ID",
                "Нулевой или отсутствующий Subsystem ID на Endpoint",
                "Subsys=" + hex16(d.subsys_vid) + ":" + hex16(d.subsys_did),
                "Реальные PCIe-платы имеют OEM SubsysVID:SubsysDID; 0000:0000 часто остаётся в шаблонах",
                "Установи SubsysVID:SubsysDID, совпадающий с INF-файлом драйвера донора");
        }
    }

    // 4. Overused donor pool
    const DonorSig* overused = lookup_overused_donor(d.vendor_id, d.device_id);
    if (overused) {
        add(Severity::Low, "ID-004", "Silicon/ID",
            std::string("Идентификатор из популярного донор-пула: ") + overused->name,
            hex16(d.vendor_id) + ":" + hex16(d.device_id) + " Sub=" + hex16(d.subsys_vid) + ":" + hex16(d.subsys_did),
            std::string(overused->note) + "; сам по себе легитимен, если плата реальная, но АЧ проверяют его особенно жёстко",
            "Убедись, что DSN, BAR, Link, MSI и драйвер полностью соответствуют оригинальному ASIC");
    }

    // 5. Suspicious Class / Subclass / ProgIF
    if (!ad.is_bridge && d.base_class.has_value()) {
        uint8_t bc = *d.base_class;
        uint8_t sc = d.sub_class.value_or(0);
        uint8_t pi = d.prog_if.value_or(0);
        if (bc == 0x00 || bc == 0xFF || bc == 0x05 || bc == 0x07) {
            bool internal_chipset = (d.bus.has_value() && *d.bus == 0 && (d.vendor_id == 0x8086 || d.vendor_id == 0x1022));
            if (!internal_chipset) {
                add(Severity::High, "ID-005", "Silicon/ID",
                    "Подозрительный PCI Class Code (" + lookup_pci_class_name(bc, sc, pi) + ")",
                    "CC=" + hex8(bc) + hex8(sc) + hex8(pi),
                    "Class 00/05/07/FF — стандартный дефолт IP-ядра FPGA без маскировки",
                    "Настрой BaseClass/SubClass/ProgIF под выбранного донора");
                ad.is_suspected_dma = true;
            }
        }
        if (bc == 0x01 && sc == 0x08 && pi != 0x02) {
            add(Severity::High, "ID-006", "Silicon/ID",
                "Некорректный ProgIF для NVMe (ожидается 0x02)",
                "CC=" + hex8(bc) + hex8(sc) + hex8(pi),
                "Драйвер stornvme.sys и АЧ проверяют ProgIF == 0x02",
                "Поставь ProgIF = 0x02 в Config Space");
        }
        if (bc == 0x0C && sc == 0x03 && pi != 0x30 && pi != 0x20 && pi != 0x10 && pi != 0x00 && pi != 0x40) {
            add(Severity::High, "ID-007", "Silicon/ID",
                "Некорректный ProgIF для USB контроллера",
                "CC=" + hex8(bc) + hex8(sc) + hex8(pi),
                "xHCI требует ProgIF=0x30",
                "Поставь ProgIF = 0x30");
        }
    }

    // 6. PnP Problem Code
    if (d.has_problem && d.problem_code != 0) {
        Severity psev = Severity::High;
        if (d.problem_code == 10 || d.problem_code == 28 || d.problem_code == 43 || d.problem_code == 52) {
            psev = Severity::Critical;
        }
        add(psev, "DRV-001", "Driver/PnP",
            "Ошибка запуска/драйвера устройства: " + problem_code_desc(d.problem_code),
            "ProblemCode=" + std::to_string(d.problem_code) + " NTSTATUS=0x" + hex32(static_cast<uint32_t>(d.problem_ntstatus)) +
                " Svc=" + (d.service_name.empty() ? "<none>" : d.service_name),
            "Главный детект кривого спуфа: драйвер донора не нашёл ожидаемые регистры в BAR и упал (Code 10/43) или вообще не стоит (Code 28)",
            "Реализуй эмуляцию init-регистров донора в BAR0 (или смени донора/INF, чтобы драйвер стартовал с Status=OK)");
        ad.is_suspected_dma = true;
    }

    // 7. Missing / Test Driver / INF Force-Install / Driver Signature
    if (!ad.is_bridge && !is_rciep_or_integrated_amd_intel(d)) {
        if (d.service_name.empty() && !d.has_problem) {
            add(Severity::High, "DRV-002", "Driver/PnP",
                "У PCIe Endpoint отсутствует привязанный Service-драйвер",
                "Service=<empty>, Class=" + (d.device_class.empty() ? "?" : d.device_class),
                "Оборудование без функционального драйвера выглядит как заглушка или неинициализированная FPGA",
                "Подбери донора, под которого штатно встаёт и работает драйвер без ошибок");
        }
        std::string svc_l = to_lower_ascii(d.service_name);
        if (svc_l == "winusb" || svc_l == "libusb0" || svc_l == "libusbk" || svc_l == "vjoy" || svc_l.find("pcileech") != std::string::npos) {
            add(Severity::Critical, "DRV-003", "Driver/PnP",
                "К PCIe-устройству привязан тестовый/user-space драйвер: " + d.service_name,
                "Service=" + d.service_name + " Inf=" + d.driver_inf,
                "WinUSB/libusb на PCIe-слоте моментально триггерит проверку нетипичных устройств",
                "Используй нативный донорский драйвер");
            ad.is_suspected_dma = true;
        }

        if (!d.matching_device_id.empty()) {
            std::string m_u = to_upper_ascii(d.matching_device_id);
            if (m_u.rfind("PCI\\VEN_", 0) == 0) {
                std::string expected_ven = "VEN_" + hex16(d.vendor_id);
                if (m_u.find(expected_ven) == std::string::npos) {
                    add(Severity::High, "DRV-INF", "Driver/PnP",
                        "INF MatchingDeviceId не совпадает с Vendor ID устройства (ручная подмена INF)",
                        "Device=" + hex16(d.vendor_id) + ":" + hex16(d.device_id) + " MatchingID=" + d.matching_device_id,
                        "Принудительная установка чужого драйвера через Device Manager сразу палится по реестру Driver\\MatchingDeviceId",
                        "Удали принудительный INF и подбери донора с родным PnP ID");
                }
            }
        }

        if (d.driver_sig_status == DriverSigStatus::UntrustedOrTestSigned ||
            d.driver_sig_status == DriverSigStatus::UnsignedOrInvalid) {
            add(Severity::High, "DRV-SIG", "Driver/Sig",
                std::string("Проблема с подписью драйвера (.sys): ") + driver_sig_str(d.driver_sig_status),
                d.driver_sys_path + " (" + d.driver_sig_detail + ")",
                "Неподписанный или test-signed драйвер на PCIe-устройстве блокируется DSE/античитом",
                "Используй WHQL-подписанный штатный драйвер донора");
        }
    }

    // 8. Device Serial Number (DSN) checks
    if (!ad.is_bridge && !is_rciep_or_integrated_amd_intel(d)) {
        if (!d.serial_number.has_value()) {
            uint8_t bc = d.base_class.value_or(0);
            if (bc == 0x02) {
                add(Severity::Low, "DSN-001", "Capabilities/DSN",
                    "Отсутствует PCIe Device Serial Number (ExtCap 0x0003)",
                    "DEVPKEY_PciDevice_SerialNumber=<not present>",
                    "Сетевые адаптеры (Intel/Realtek/Wi-Fi) обычно отдают 64-bit EUI-64 DSN; отсутствие в паре с другими флагами подозрительно",
                    "Если у оригинального донора есть DSN — добавь ExtCap 0x0003 с корректным EUI-64");
            }
        } else {
            uint64_t dsn = *d.serial_number;
            if (is_known_bad_dsn(dsn)) {
                add(Severity::Critical, "DSN-002", "Capabilities/DSN",
                    "Нулевой или шаблонный PCIe DSN",
                    "DSN=0x" + hex64(dsn),
                    "0000000000000000 / FFFF... / DEADBEEF... — явный маркер незаполненной DMA-прошивки",
                    "Сгенерируй валидный 64-bit DSN с OUI донора");
                ad.is_suspected_dma = true;
            }
            auto it = dsn_owners.find(dsn);
            if (it != dsn_owners.end() && it->second.size() > 1) {
                bool same_bus_dev = true;
                std::string my_bd = d.bdf_str.size() >= 5 ? d.bdf_str.substr(0, 5) : d.bdf_str;
                for (const auto& other_bdf : it->second) {
                    std::string obd = other_bdf.size() >= 5 ? other_bdf.substr(0, 5) : other_bdf;
                    if (obd != my_bd) same_bus_dev = false;
                }
                if (!same_bus_dev) {
                    add(Severity::Critical, "DSN-003", "Capabilities/DSN",
                        "Коллизия DSN между разными PCIe-устройствами!",
                        "DSN=0x" + hex64(dsn) + " найден на " + std::to_string(it->second.size()) + " устройствах",
                        "Клонированный серийник совпадает с другим устройством в той же системе",
                        "Смени DSN так, чтобы он не пересекался ни с одним локальным устройством");
                    ad.is_suspected_dma = true;
                }
            }
        }
    }

    // 9. Link Speed / Width & MaxPayload / MRRS
    if (!ad.is_bridge && d.current_link_speed.has_value() && d.max_link_speed.has_value()) {
        uint32_t cur_s = *d.current_link_speed;
        uint32_t max_s = *d.max_link_speed;
        uint32_t cur_w = d.current_link_width.value_or(0);
        uint32_t max_w = d.max_link_width.value_or(0);

        if (cur_s > 0 && max_s > 0 && cur_s < max_s) {
            add(Severity::Low, "LNK-001", "Link/PCIe",
                "Линк деградировал ниже MaxLinkSpeed устройства",
                std::string("Cur=") + link_speed_str(cur_s) + " x" + std::to_string(cur_w) +
                    " vs Max=" + link_speed_str(max_s) + " x" + std::to_string(max_w),
                "Возможен слабый контакт райзера, ASPM или недотренированный PHY в FPGA",
                "Проверь слот/райзер и LTSSM training");
        }
        if (cur_w > 0 && max_w > 0 && cur_w < max_w) {
            add(Severity::Low, "LNK-002", "Link/PCIe",
                "Ширина линка меньше заявленной MaxLinkWidth",
                "Cur=x" + std::to_string(cur_w) + " vs Max=x" + std::to_string(max_w),
                "Либо карта стоит в x1-слоте/райзере при x4-прошивке, либо линии не разведены",
                "Согласуй LinkCap MaxLinkWidth с физическим слотом");
        }
        if (d.base_class.has_value() && *d.base_class == 0x01 && d.sub_class.value_or(0) == 0x08) {
            if (max_s <= 2 && max_w <= 1) {
                add(Severity::High, "LNK-003", "Link/PCIe",
                    "NVMe-донор с линком всего x1 Gen1/Gen2",
                    std::string(link_speed_str(max_s)) + " x" + std::to_string(max_w),
                    "Реальные NVMe SSD работают минимум на x2/x4 Gen3+; x1 Gen2 выдаёт Artix-7 (35T/75T)",
                    "Для x1 Gen2 бери донора с родным x1 Gen1/Gen2 (NIC, Wi-Fi, xHCI, SATA, Audio)");
            }
        }
    }

    if (!ad.is_bridge && d.current_payload_size.has_value() && ad.parent_max_payload.has_value()) {
        if (*d.current_payload_size > *ad.parent_max_payload) {
            add(Severity::High, "LNK-004", "Link/PCIe",
                "CurrentPayloadSize выше лимита родительского Root Port",
                std::string("Dev=") + payload_size_str(*d.current_payload_size) + " > Parent=" + payload_size_str(*ad.parent_max_payload),
                "Нарушение спецификации PCIe по MPS приводит к Malformed TLP / UR",
                "Понизь MaxPayloadSize до лимита Root Port");
        }
    }

    // 10. BAR & Resource Checks
    if (!ad.is_bridge && !is_rciep_or_integrated_amd_intel(d)) {
        size_t mem_bars = 0, io_bars = 0;
        uint64_t bar0_size = 0;
        for (const auto& b : d.bars) {
            if (b.is_bridge_window) continue;
            if (b.is_io) ++io_bars;
            else {
                if (mem_bars == 0) bar0_size = b.size;
                ++mem_bars;
            }
        }

        uint8_t bc = d.base_class.value_or(0);
        if (mem_bars == 0 && io_bars == 0 && !d.has_problem && bc != 0x13) {
            uint32_t bt = d.bar_types_raw.value_or(0);
            if (bt == 0) {
                add(Severity::High, "BAR-001", "BAR/Resources",
                    "У PCIe Endpoint отсутствуют BAR-ресурсы",
                    "AllocatedBARs=0, BarTypes=0x00000000",
                    "Полноценные контроллеры (NIC/NVMe/Audio/USB) обязаны иметь хотя бы 1 MMIO BAR",
                    "Настрой BAR0 в PCIe IP (размер >= 4KB/16KB под донора)");
            }
        }

        if (!d.has_problem && d.bar_types_raw.has_value() && *d.bar_types_raw != 0) {
            uint32_t expected_io = *d.bar_types_raw & 0xFF;
            uint32_t expected_mem = ((*d.bar_types_raw >> 8) & 0xFF) +
                                    ((*d.bar_types_raw >> 16) & 0xFF) +
                                    ((*d.bar_types_raw >> 24) & 0xFF);
            bool mem_mismatch = (expected_mem != mem_bars);
            bool io_mismatch  = (bc != 0x03) && (expected_io != io_bars);
            if (mem_mismatch || io_mismatch) {
                add(Severity::Medium, "BAR-MISMATCH", "BAR/Resources",
                    "Расхождение BarTypes и реально выделенных ресурсов Windows",
                    "BarTypes=(" + decode_bar_types(*d.bar_types_raw) + ") vs Alloc=(IO=" +
                        std::to_string(io_bars) + " Mem=" + std::to_string(mem_bars) + ")",
                    "Указывает на конфликт адресации BAR или некорректный декодинг BAR в gateware",
                    "Проверь BAR mask и выравнивание в PCIe IP");
            }
        }

        if (bc != 0x03) {
            for (const auto& b : d.bars) {
                if (!b.is_io && !b.is_bridge_window && b.size >= (16ULL * 1024 * 1024)) {
                    add(Severity::High, "BAR-002", "BAR/Resources",
                        "Аномально огромный BAR (" + format_bytes(b.size) + ") для класса " + lookup_pci_class_name(bc, d.sub_class.value_or(0), d.prog_if.value_or(0)),
                        "Base=0x" + hex64(b.base) + " Size=" + format_bytes(b.size),
                        "Сетевые/аудио/USB/NVMe карты не запрашивают MMIO >= 16 MB",
                        "Уменьши BAR до точного размера реального донора");
                }
            }
        }

        uint8_t sc = d.sub_class.value_or(0);
        uint8_t pi = d.prog_if.value_or(0);
        if (bc == 0x01 && sc == 0x08 && pi == 0x02) {
            if (bar0_size > 0 && bar0_size < 16384) {
                add(Severity::High, "BAR-003", "BAR/Resources",
                    "NVMe BAR0 меньше обязательных 16 KB (0x4000)",
                    "BAR0=" + format_bytes(bar0_size),
                    "NVMe spec требует минимум 16 KB для регистров CAP..Doorbells",
                    "Увеличь BAR0 до 16 KB (4000h)");
            }
        } else if (bc == 0x0C && sc == 0x03 && pi == 0x30) {
            if (bar0_size > 0 && bar0_size < 4096) {
                add(Severity::High, "BAR-004", "BAR/Resources",
                    "xHCI BAR0 меньше 4 KB",
                    "BAR0=" + format_bytes(bar0_size),
                    "Контроллер xHCI требует MMIO пространство минимум 4-64 KB",
                    "Увеличь BAR0 до размера донора");
            }
            if (d.children_instance_ids.empty() && !d.has_problem) {
                add(Severity::High, "PNP-XHCI", "Driver/PnP",
                    "USB xHCI контроллер не поднял дочерний USB Root Hub",
                    "Children=0, Service=" + d.service_name,
                    "Если xHCI контроллер не создал USB\\ROOT_HUB30, значит контроллер не прошёл HCRST/инициализацию",
                    "Реализуй ответы регистров CAPLENGTH/HCSPARAMS/USBCMD HCRST/PORTSC в BAR0");
            }
        }
    }

    // 11. Interrupts
    if (!ad.is_bridge && !is_rciep_or_integrated_amd_intel(d) && d.interrupt_support.has_value()) {
        uint32_t isup = *d.interrupt_support;
        bool has_msi  = (isup & 2) != 0;
        bool has_msix = (isup & 4) != 0;
        uint8_t bc = d.base_class.value_or(0);
        uint8_t sc = d.sub_class.value_or(0);

        if (!has_msi && !has_msix && (bc == 0x01 || bc == 0x02 || bc == 0x03 || bc == 0x0C)) {
            add(Severity::Medium, "IRQ-001", "Interrupts",
                "Устройство поддерживает только Legacy INTx (нет MSI/MSI-X)",
                "InterruptSupport=0x" + hex8(static_cast<uint8_t>(isup)),
                "Современные PCIe-доноры обязаны поддерживать MSI или MSI-X",
                "Включи MSI / MSI-X capability в gateware");
        }
        if (bc == 0x01 && sc == 0x08) {
            if (!has_msix || d.interrupt_msg_max.value_or(0) < 2) {
                add(Severity::High, "IRQ-002", "Interrupts",
                    "NVMe без полноценного MSI-X (векторов < 2)",
                    "InterruptSupport=0x" + hex8(static_cast<uint8_t>(isup)) + " MaxMsg=" + std::to_string(d.interrupt_msg_max.value_or(0)),
                    "Настоящие NVMe экспонируют от 8 до 64+ MSI-X векторов",
                    "Настрой MSI-X таблицу на >= 8 векторов (или смени тип донора)");
            }
        }
    }

    // 12. Power Management
    if (!ad.is_bridge && !is_rciep_or_integrated_amd_intel(d) && d.has_power_data) {
        if ((d.pd_capabilities & 0x08) == 0) {
            add(Severity::Medium, "PWR-001", "Power/ASPM",
                "Устройство не декларирует поддержку D3 (PDCAP_D3_SUPPORTED=0)",
                "PD_Capabilities=0x" + hex32(d.pd_capabilities) + " Cur=" + device_power_state_str(d.pd_most_recent_state),
                "По стандарту PCIe Power Management все endpoints обязаны поддерживать D0 и D3hot",
                "Проверь Power Management Capability (0x01) и поддержку D3hot");
        }
    }

    // 13. Express Spec, AER, Tunneling, RMRR
    if (!ad.is_bridge && !is_rciep_or_integrated_amd_intel(d)) {
        if (d.express_spec_version.has_value() && *d.express_spec_version == 1 &&
            d.max_link_speed.value_or(0) >= 2) {
            add(Severity::Low, "CFG-001", "Capabilities",
                "ExpressSpecVersion = 1.0 при линке >= Gen2",
                "ExpressSpec=" + std::to_string(*d.express_spec_version),
                "Указывает на Cap Version = 1 в PCIe Capability (0x10); современные устройства имеют Version = 2",
                "Выстави PCIe Capability Version = 2");
        }
        if (d.aer_present.has_value() && !*d.aer_present && (d.base_class.value_or(0) == 0x01 || d.base_class.value_or(0) == 0x02)) {
            add(Severity::Low, "CFG-002", "Capabilities",
                "Отсутствует AER (Advanced Error Reporting)",
                "AERCapabilityPresent=false",
                "Большинство серверных/десктопных NIC и NVMe имеют AER ExtCap (0x0001)",
                "Добавь AER (0x0001) в Extended Capabilities");
        }
        if (d.is_tunneled.has_value() && *d.is_tunneled) {
            add(Severity::High, "CFG-003", "Topology/TB",
                "Устройство подключено через USB4/Thunderbolt туннель",
                "IsTunneledDevice=true",
                "Внешние TB/USB4 PCIe-боксы с DMA-картами находятся под особым контролем DMA Guard и античитов",
                "Проверь IOMMU / DmaRemapping");
        }
        if (d.requires_rmrr.has_value() && *d.requires_rmrr) {
            add(Severity::Info, "IOM-SCOPE", "IOMMU",
                "Устройство требует RMRR (RequiresReservedMemoryRegion=true)",
                "RequiresReservedMemoryRegion=true",
                "Имеет исключение прямого DMA-доступа в ACPI DMAR",
                "Проверь совместимость с DMA Guard");
        }
    }

    // 14. Active User-Mode Probe Anomalies (Layer A)
    if (ad.active_probe.probed && !ad.active_probe.passed) {
        std::string pcode = "PROBE-" + to_upper_ascii(ad.active_probe.probe_kind);
        for (const auto& anom : ad.active_probe.anomalies) {
            add(Severity::Critical, pcode.c_str(), "ActiveProbe",
                "Провал активного опроса устройства (" + ad.active_probe.probe_kind + ")",
                ad.active_probe.summary + " — " + anom,
                "Устройство выглядит рабочим в PnP, но реальный контроллер/драйвер не отвечает на активные IOCTL-запросы (сильный маркер эмуляции)",
                "Реализуй ответы BAR-регистров, которые требует штатный драйвер для прохождения инициализации");
        }
        ad.is_suspected_dma = true;
    }

    // 15. WHEA-Logger Event ID 17 hardware bus errors
    if (!ad.whea_errors.empty()) {
        Severity wsev = ad.whea_errors.size() >= 3 ? Severity::Critical : Severity::High;
        add(wsev, "WHEA-17", "Hardware/TLP",
            "В журнале ядра зафиксированы ошибки шины PCIe (WHEA Event ID 17): " + std::to_string(ad.whea_errors.size()),
            ad.whea_errors[0].raw_summary + " (" + ad.whea_errors[0].timestamp + ")",
            "Ядро фиксирует Bad TLP / Replay Timeout / Unsupported Request от этой карты — классический признак нестабильной DMA-прошивки или райзера",
            "Проверь тайминги PCIe IP, completion-ответы и физический контакт слота");
    }

    // 16. Ring-0 Hardware Probes (Layer B)
    if (ad.ring0_cfg_timing.has_value() && bus_median_rdtsc > 0) {
        const auto& rt = *ad.ring0_cfg_timing;
        if (rt.p50_cycles > bus_median_rdtsc * 4 ||
            (rt.std_p50_cycles > 0 && rt.ext_p50_cycles > rt.std_p50_cycles * 3) ||
            rt.outlier_count > 24) {
            add(Severity::High, "RING0-LAT", "Ring0/Timing",
                "Аномальная задержка чтения Config Space (__rdtsc)",
                "p50=" + std::to_string(rt.p50_cycles) + "c (bus_med=" + std::to_string(bus_median_rdtsc) +
                    "c) std=" + std::to_string(rt.std_p50_cycles) + " ext=" + std::to_string(rt.ext_p50_cycles) +
                    " outliers=" + std::to_string(rt.outlier_count),
                "Софтовая/USB-обработка Extended Config Space в FPGA даёт всплески __rdtsc относительно нативного кремния",
                "Перенеси обработку 0x000..0xFFF целиком в BRAM/аппаратный TLP responder внутри FPGA");
        }
    }
    if (ad.ring0_bar0_peek.has_value() && ad.ring0_bar0_peek->ok) {
        const auto& bp = *ad.ring0_bar0_peek;
        if (bp.all_ff) {
            add(Severity::Critical, "RING0-BARFF", "Ring0/BAR",
                "Живой BAR0 вернул 0xFF на всех байтах (Completion Timeout / UR)",
                "BAR0[0..64]=0xFF..FF, p50=" + std::to_string(bp.p50_cycles) + " cycles",
                "Устройство не отвечает на прямые MMIO-чтения ядра (Unsupported Request / мёртвая логика BAR)",
                "Проверь маршрутизацию TLP Memory Read -> BAR0 в gateware");
            ad.is_suspected_dma = true;
        } else if (bp.all_zero && !is_rciep_or_integrated_amd_intel(d) && !ad.is_bridge) {
            add(Severity::Medium, "RING0-BAR00", "Ring0/BAR",
                "Первые 64 байта живого BAR0 полностью нулевые",
                "BAR0[0..64]=0x00..00, p50=" + std::to_string(bp.p50_cycles) + " cycles",
                "На реальных контроллерах (NVMe CAP, xHCI CAPLENGTH, NIC MAC/CTRL) первые 64B BAR0 содержат ненулевые регистры",
                "Заполни read-only регистры возможностей в BAR0 под донора");
        }
    }
    if (ad.has_ring0_dev_sta && (ad.ring0_dev_sta & 0x000F) != 0) {
        add(Severity::High, "RING0-DEVSTA", "Ring0/PCIe",
            "В PCIe Device Status (DevSta) активны флаги ошибок шины",
            "DevSta=0x" + hex16(ad.ring0_dev_sta) +
                ((ad.ring0_dev_sta & 0x8) ? " [URD]" : "") +
                ((ad.ring0_dev_sta & 0x4) ? " [FED]" : "") +
                ((ad.ring0_dev_sta & 0x2) ? " [NFED]" : "") +
                ((ad.ring0_dev_sta & 0x1) ? " [CED]" : ""),
            "Устройство ловило Unsupported Request / Fatal / Correctable ошибки на шине",
            "Проверь обработчик Configuration/Memory запросов и AER");
    }

    // 17. Timestamp correlation
    if (!ad.is_bridge && !is_rciep_or_integrated_amd_intel(d) && sp.os_install_unix > 0 && d.first_install_unix > 0) {
        if (d.first_install_unix > sp.os_install_unix + 86400ULL) {
            bool extra = (overused != nullptr || !ad.findings.empty());
            if (extra) {
                add(Severity::Low, "TIME-001", "PnP/Timeline",
                    "Устройство впервые установлено позже установки Windows (> 24 ч)",
                    "FirstInstall=" + d.first_install_str + " vs OSInstall=" + sp.os_install_str,
                    "Если плата маскируется под встроенный в матплату контроллер, свежий FirstInstallDate выдаёт недавнюю установку в слот",
                    "Учитывай дату установки при выборе донора");
            }
        }
    }

    // 18. Merge Config Space findings (from --cfg-dir OR live Ring-0 4KB ECAM read)
    if (ad.matched_cfg.has_value() && ad.matched_cfg->loaded) {
        const auto& mc = *ad.matched_cfg;
        if (mc.vendor_id != d.vendor_id || mc.device_id != d.device_id) {
            add(Severity::High, "CFG-BDFMM", "ConfigSpace",
                "Config Space не совпадает с живым VID:DID на этом BDF",
                "Live=" + hex16(d.vendor_id) + ":" + hex16(d.device_id) +
                    " Cfg=" + hex16(mc.vendor_id) + ":" + hex16(mc.device_id),
                "Дамп не соответствует живому устройству на BDF",
                "Пересними дамп для актуального BDF");
        }
        for (const auto& cf : mc.findings) {
            add(cf.severity, cf.code.c_str(), "ConfigSpace", cf.title, cf.evidence, cf.why, cf.fix);
        }
    }

    int score = 0;
    for (const auto& f : ad.findings) {
        score += severity_weight(f.severity);
    }
    if (score > 100) score = 100;
    ad.risk_score = score;

    bool has_crit = std::any_of(ad.findings.begin(), ad.findings.end(),
                                [](const AcFinding& f) { return f.severity == Severity::Critical; });
    bool has_high = std::any_of(ad.findings.begin(), ad.findings.end(),
                                [](const AcFinding& f) { return f.severity == Severity::High; });

    if (has_crit || score >= 45) {
        ad.verdict = "DETECTED";
        ad.is_suspected_dma = true;
    } else if (has_high || score >= 20) {
        ad.verdict = "SUSPICIOUS";
        ad.is_suspected_dma = true;
    } else if (score > 0) {
        ad.verdict = "WATCH";
    } else {
        ad.verdict = "CLEAN";
    }
}

} // namespace

SystemAuditReport run_full_audit(const AuditParams& params) {
    SystemAuditReport rep;
    rep.posture = collect_system_posture();
    rep.usb = collect_usb_bridges();
    PciInventory inv = collect_pci_devices(rep.posture.smbios_slots);
    rep.ghost_devices = std::move(inv.ghost_devices);

    audit_global_posture(rep.posture, rep.usb, rep.ghost_devices, rep.global_findings);

    if (!params.no_probes) {
        rep.host_telemetry = collect_host_active_telemetry();
    }

    // Ring-0 session: attach if already running, or load embedded if --ring0 (or TestSigning=ON + Admin)
    KernelProbeSession kprobe;
    bool should_try_load = params.try_ring0 || (rep.posture.is_elevated && rep.posture.test_signing);
    kprobe.open_or_load(should_try_load, params.keep_driver);
    rep.ring0_status = kprobe.status();

    std::unordered_map<std::string, const PciDeviceInfo*> by_id;
    std::unordered_map<uint64_t, std::vector<std::string>> dsn_owners;
    std::set<std::string> pnp_bdfs;
    for (const auto& d : inv.present_devices) {
        by_id[to_upper_ascii(d.instance_id)] = &d;
        pnp_bdfs.insert(d.bdf_str);
        if (d.serial_number.has_value() && *d.serial_number != 0) {
            dsn_owners[*d.serial_number].push_back(d.bdf_str);
        }
    }

    // Ring-0 global checks: ECAM brute-scan vs PnP + hardware IOMMU MMIO check
    if (kprobe.is_open()) {
        for (const auto& m : rep.posture.mcfg_entries) {
            auto ecam_devs = kprobe.scan_ecam(m.segment_group, m.base_address, m.start_bus, m.end_bus);
            for (const auto& ed : ecam_devs) {
                std::string ebdf = hex8(ed.bus) + ":" + hex8(ed.device) + "." + std::to_string(ed.function);
                if (m.segment_group == 0 && pnp_bdfs.find(ebdf) == pnp_bdfs.end()) {
                    rep.ecam_hidden_devices.push_back(ed);
                    rep.global_findings.push_back({
                        Severity::Critical, "RING0-HIDDEN", "Ring0/ECAM",
                        "Скрытое PCIe-устройство в ECAM (отсутствует в Windows PnP): " + ebdf,
                        "BDF=" + ebdf + " VID:DID=" + hex16(ed.vendor_id) + ":" + hex16(ed.device_id) +
                            " CC=" + hex8(ed.base_class) + ":" + hex8(ed.sub_class),
                        "Устройство отвечает на физическом ECAM-адресе, но скрыто от SetupAPI/Device Manager",
                        "Проверь BDF — явный маркер скрытого/отключённого от PnP DMA-устройства"
                    });
                }
            }
        }

        if (rep.posture.dmar.present && !rep.posture.dmar.drhds.empty()) {
            auto ihw = kprobe.read_iommu_mmio(rep.posture.dmar.drhds[0].register_base, true);
            if (ihw.ok) {
                rep.ring0_iommu_hw = ihw;
                if (!ihw.hw_enabled) {
                    rep.global_findings.push_back({
                        Severity::High, "RING0-IOMMU-OFF", "Ring0/IOMMU",
                        "Таблица DMAR есть, но аппаратный биты VT-d Translation Enable (GSTS.TES) = 0",
                        "DRHD_GSTS=0x" + hex32(ihw.status_reg),
                        "Аппаратная трансляция DMA выключена на уровне кремния",
                        "Включи VT-d и DMA Protection в BIOS/ОС"
                    });
                }
            }
        } else if (rep.posture.ivrs.present && !rep.posture.ivrs.ivhds.empty()) {
            auto ihw = kprobe.read_iommu_mmio(rep.posture.ivrs.ivhds[0].iommu_base, false);
            if (ihw.ok) {
                rep.ring0_iommu_hw = ihw;
                if (!ihw.hw_enabled) {
                    rep.global_findings.push_back({
                        Severity::High, "RING0-IOMMU-OFF", "Ring0/IOMMU",
                        "Таблица IVRS есть, но аппаратный бит AMD-Vi IommuEn = 0",
                        "IVHD_CTRL=0x" + hex32(ihw.status_reg),
                        "Аппаратная трансляция DMA выключена в контроллере IOMMU",
                        "Проверь настройки IOMMU в BIOS"
                    });
                }
            }
        }
    }

    // Build devices & run active probes + Ring-0 timed reads
    std::vector<uint32_t> bus_p50s;
    for (auto& d : inv.present_devices) {
        AuditedDevice ad;
        ad.dev = d;
        ad.is_bridge = is_bridge_device(d);

        auto pit = by_id.find(to_upper_ascii(d.parent_instance_id));
        if (pit != by_id.end()) {
            ad.parent_bdf = pit->second->bdf_str;
            ad.parent_max_speed = pit->second->max_link_speed;
            ad.parent_max_width = pit->second->max_link_width;
            ad.parent_max_payload = pit->second->max_payload_size;
            ad.parent_acs_support = pit->second->acs_support;
        }

        if (!params.no_probes) {
            if (!ad.is_bridge && !d.has_problem) {
                ad.active_probe = probe_pci_device_actively(d);
            }
            for (const auto& we : rep.host_telemetry.whea_errors) {
                bool bdf_match = (we.has_bdf && d.bus && d.device && d.function &&
                                  we.bus == *d.bus && we.device == *d.device && we.function == *d.function);
                bool id_match = (!we.has_bdf && we.vendor_id == d.vendor_id && we.device_id == d.device_id);
                if (bdf_match || id_match) {
                    ad.whea_errors.push_back(we);
                }
            }
        }

        if (params.cfg_dir.has_value()) {
            if (auto cfg_p = find_cfg_for_bdf(*params.cfg_dir, d.bdf_str)) {
                ad.matched_cfg = parse_and_audit_cfg_file(*cfg_p);
            }
        }

        if (kprobe.is_open() && d.bus && d.device && d.function) {
            if (const auto* m = find_mcfg_for_bus(rep.posture, *d.bus)) {
                auto cr = kprobe.read_cfg_timed(m->base_address, m->start_bus,
                                                static_cast<uint8_t>(*d.bus),
                                                static_cast<uint8_t>(*d.device),
                                                static_cast<uint8_t>(*d.function));
                if (cr.ok) {
                    ad.ring0_cfg_timing = cr.timing;
                    if (!ad.is_bridge && cr.timing.p50_cycles > 0) bus_p50s.push_back(cr.timing.p50_cycles);

                    auto parsed = parse_and_audit_cfg_bytes(cr.raw_4k, "Ring0 ECAM " + d.bdf_str, "ring0-ecam");
                    // Extract PCIe Cap DevSta (offset +0x0A inside 0x10 cap)
                    for (const auto& sc : parsed.std_caps) {
                        if (sc.id == 0x10 && sc.offset + 0x0C <= cr.raw_4k.size()) {
                            ad.ring0_dev_sta = static_cast<uint16_t>(cr.raw_4k[sc.offset + 0x0A]) |
                                               (static_cast<uint16_t>(cr.raw_4k[sc.offset + 0x0B]) << 8);
                            ad.has_ring0_dev_sta = true;
                            break;
                        }
                    }
                    if (!ad.matched_cfg.has_value()) {
                        ad.matched_cfg = std::move(parsed);
                    }
                }
            }
            if (!ad.is_bridge) {
                for (const auto& b : d.bars) {
                    if (!b.is_io && !b.is_bridge_window && b.base != 0 && b.size >= 64) {
                        ad.ring0_bar0_peek = kprobe.peek_bar_timed(b.base, 64);
                        break;
                    }
                }
            }
        }

        rep.devices.push_back(std::move(ad));
    }

    uint32_t bus_median_rdtsc = 0;
    if (!bus_p50s.empty()) {
        std::sort(bus_p50s.begin(), bus_p50s.end());
        bus_median_rdtsc = bus_p50s[bus_p50s.size() / 2];
    }

    for (auto& ad : rep.devices) {
        audit_single_device(ad, rep.posture, dsn_owners, bus_median_rdtsc);
    }

    std::sort(rep.devices.begin(), rep.devices.end(), [](const AuditedDevice& a, const AuditedDevice& b) {
        if (a.risk_score != b.risk_score) return a.risk_score > b.risk_score;
        if (a.is_bridge != b.is_bridge) return !a.is_bridge;
        return a.dev.bdf_str < b.dev.bdf_str;
    });

    for (const auto& gf : rep.global_findings) {
        if (gf.severity == Severity::Critical) ++rep.critical_count;
        else if (gf.severity == Severity::High) ++rep.high_count;
        else if (gf.severity == Severity::Medium) ++rep.med_count;
    }
    for (const auto& ad : rep.devices) {
        if (ad.risk_score >= 20) ++rep.flagged_devices;
        for (const auto& f : ad.findings) {
            if (f.severity == Severity::Critical) ++rep.critical_count;
            else if (f.severity == Severity::High) ++rep.high_count;
            else if (f.severity == Severity::Medium) ++rep.med_count;
        }
    }

    if (params.cfg_file.has_value() && !params.cfg_file->empty()) {
        rep.cfg_audit = parse_and_audit_cfg_file(*params.cfg_file);
    }

    if (params.diff_donor.has_value() && params.diff_card.has_value() &&
        !params.diff_donor->empty() && !params.diff_card->empty()) {
        CfgAuditResult donor = parse_and_audit_cfg_file(*params.diff_donor);
        CfgAuditResult card  = parse_and_audit_cfg_file(*params.diff_card);
        rep.cfg_diff = diff_cfg(donor, card);
    }

    return rep;
}

} // namespace dma
