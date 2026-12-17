# dma_audit

Активный эмулятор античит-проверок PCIe-устройств и прошивок DMA-карт под Windows x64 (C++20 + опциональный встроенный Ring-0 WDM-драйвер).

Не ограничивается чтением пассивных свойств PnP: отправляет реальные `DeviceIoControl`-запросы контроллерам (`NVMe`, `NDIS`, `WLAN`, `xHCI`, `DXGI`), читает аппаратные TLP-ошибки ядра (`WHEA-Logger Event ID 17`), а при активном Ring-0 драйвере сканирует шину ECAM напрямую, профилирует задержки `__rdtsc()` и читает живой `BAR0` MMIO.

```text
  Уровень A (User-Mode, без TestSigning):
    ├─ SetupAPI / CfgMgr32 / SMBIOS Type 9 / ACPI (MCFG, DMAR, IVRS)
    ├─ NVMe Identify (IOCTL_STORAGE_QUERY_PROPERTY)
    ├─ Ethernet NDIS (OID_802_3_PERMANENT_ADDRESS, OID_GEN_HARDWARE_STATUS)
    ├─ Wi-Fi (WlanEnumInterfaces), xHCI (IOCTL_USB_GET_ROOT_HUB_NAME + порты), GPU (DXGI)
    └─ Kernel EventLog: WHEA-Logger Event ID 17 (Bad TLP / Replay / UR по BDF)

  Уровень B (Ring-0 WDM драйвер dma_audit_drv.sys, встроен в exe как RCDATA):
    ├─ ECAM Bus 0..255 Brute-Scan vs PnP (поиск скрытых BDF)
    ├─ Чтение 4096B (0x000..0xFFF) с замером __rdtsc() на каждый dword
    ├─ Read-Only Peek живого BAR0 MMIO (0xFFFFFFFF / 0x00 / __rdtsc() тайминг)
    ├─ Проверка PCIe DevSta (URD / FED / NFED / CED)
    └─ Прямое чтение регистров VT-d GSTS.TES / AMD-Vi Control.IommuEn
```

## Граница применимости (DSE / Ring-0)

- **Уровень A** работает из коробки на любой Windows 10/11 x64 без отключения проверки подписей.
- **Уровень B (автоматически при запуске от Администратора):** `dma_audit_drv.sys` уже зашит внутрь `dma_audit.exe` (ресурс `RCDATA`), сам извлекается во временный файл, запускается через SCM (`\\.\DmaAuditProbe`, доступ ограничен `SDDL_DEVOBJ_SYS_ALL_ADM_ALL`) и выгружается после скана. Отдельно ничего устанавливать или передавать не нужно (при желании отключается флагом `--no-ring0`).
- По правилам Windows Driver Signature Enforcement (DSE) загрузка `.sys` драйвера в ядро требует либо тестовой подписи (`bcdedit /set testsigning on` на стенде + доверенный сертификат), либо переподписи вашей EV/WHQL подписью (`--extract-driver`). Если DSE блокирует загрузку (`Error 577`), программа без сбоя остаётся на всех активных пробах Уровня A.

---

## Коды проверок

| Слой | Коды | Что проверяется |
|---|---|---|
| **Active Probes (User-Mode)** | `PROBE-NVME`, `PROBE-NDIS`, `PROBE-WLAN`, `PROBE-XHCI`, `PROBE-DXGI`, `WHEA-17` | Реальный отклик `NVMe Identify` (`VID/MN/SN/FW`), `OID_802_3_PERMANENT_ADDRESS` и `HardwareStatus` NDIS, инициализация радио WLAN, число портов Root Hub xHCI, регистрация GPU в DXGI и аппаратные PCIe-ошибки `WHEA-Logger ID 17` |
| **Ring-0 Kernel (`--ring0`)** | `RING0-HIDDEN`, `RING0-LAT`, `RING0-BARFF`, `RING0-BAR00`, `RING0-DEVSTA`, `RING0-IOMMU-OFF` | Скрытые от PnP BDF в ECAM; всплески `__rdtsc()` при чтении `0x000..0xFFF`; мёртвый BAR0 (`0xFF` / `0x00`); биты `URD/FED/NFED/CED` в `DevSta`; реальные биты включения IOMMU в MMIO |
| **Silicon / Driver / PnP** | `ID-001`..`007`, `DRV-001`..`003`, `DRV-INF`, `DRV-SIG`, `PNP-XHCI`, `TIME-001` | Голые FPGA ID (`10EE`/`1172`/`1204`/`0666`), частичный спуф `Subsys`, `Code 10/28/43/52`, ручная подмена INF (`MatchingDeviceId`), `WinVerifyTrust` + `CryptCATAdmin` подпись `.sys`, `FirstInstallDate` |
| **PCIe Link / BAR / DSN / IRQ** | `DSN-001`..`003`, `LNK-001`..`004`, `BAR-001`..`004`, `BAR-MISMATCH`, `IRQ-001`..`002`, `PWR-001`, `CFG-001`..`003` | Коллизии/нули DSN, деградация линка и NVMe на `x1 Gen2`, `MPS > Parent`, `BarTypes` vs `ALLOC_LOG_CONF`, `INTx`-only, отсутствие `D3hot` |
| **4KB Dump / Diff / USB** | `BIN-*`, `USB-LIVE`, `USB-HIST`, `USB-DRV`, `PNP-GHOST`, `SYS-*`, `IOM-*` | Циклы и вылеты указателей `CapList`/`ExtCap`, `MSI-X BIR`, скрытый `Xilinx VSEC (0x000B)`, порегистровый `--diff`, `FT601`/`FT2232`/`Xilinx JTAG`/`FX3`/`CH347` |

---

## Сборка (Windows x64)

- Для сборки только User-Mode части достаточно Visual Studio (2019 / 2022 / 18) + Windows SDK.
- При наличии WDK (`10.0.26100.0`) скрипт автоматически собирает `driver\dma_audit_drv.c` -> `build\dma_audit_drv.sys`, подписывает dev-сертификатом и вшивает в `build\dma_audit.exe`:

```bat
cmd /c build.bat
```

---

## Запуск и флаги

```powershell
# Интерактивный TUI (вкладки 1..5, фильтр F, live-мониторинг W, экспорт JSON E)
.\build\dma_audit.exe

# Показать только подозрительные устройства (автоматически гонит и активные пробы, и Ring-0 если разрешено системой)
.\build\dma_audit.exe --scan

# Отключить попытку загрузки Ring-0 драйвера (только User-Mode активные пробы)
.\build\dma_audit.exe --no-ring0 --scan

# Детальный разбор устройства (показывает активный IOCTL-ответ, время в мс, DSN, BAR, тайминги)
.\build\dma_audit.exe --device 01:00.0

# Извлечь встроенный .sys драйвер на диск (для инспекции или переподписи)
.\build\dma_audit.exe --extract-driver .\dma_audit_drv.sys

# Аудит дампа Config Space (raw .bin / lspci -xxxx / RWEverything hex) и сравнение с донором
.\build\dma_audit.exe --cfg card_4k.bin
.\build\dma_audit.exe --cfg-dir .\dumps --scan
.\build\dma_audit.exe --diff donor_real.bin my_card.bin

# Мониторинг hotplug + экспорт JSON
.\build\dma_audit.exe --watch --scan
.\build\dma_audit.exe --json report.json --no-color
```

## Лицензия

[MIT](LICENSE)
