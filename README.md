# dma_audit

User-mode верификатор PCIe-устройств и прошивок DMA-карт под Windows x64 (C++20, без kernel-драйвера и `TestSigning`).

Читает живую телеметрию шины из `pci.sys`, `CfgMgr32`, `ACPI` (`MCFG`, `DMAR`, `IVRS`), `SMBIOS Type 9`, проверяет подписи `.sys`-драйверов и историю PnP/USB, а при подаче внешнего дампа (`--cfg`, `--cfg-dir`, `--diff`) разбирает 256B/4KB Configuration Space и сравнивает прошивку карты с эталонным донором.

```text
  SetupAPI / CfgMgr32 ──┐
  ACPI (MCFG/DMAR/IVRS) ├──► ac_engine (скоринг 0..100) ──► Консольный TUI (вкладки 1..5)
  SMBIOS Type 9 / Trust ┤                               ├──► CLI-отчёт (--scan / --all / --device)
  USB / FTDI / JTAG PnP ┤                               ├──► Live Watch (--watch)
  256B/4KB Config Dump ─┘                               └──► JSON (--json)
```

## Граница применимости (честно о User-Mode)

Windows не отдаёт user-mode процессам сырые байты `0x000..0xFFF` живого ECAM и не даёт читать MMIO регистры BAR0 напрямую.

- **Без дампов** (`dma_audit`, `--scan`, `--all`, `--watch`) проверяются: VID/DID/Subsys/Rev, Class/ProgIF, ошибки запуска (`Code 10/12/28/43/52`), принудительная подмена INF (`MatchingDeviceId`), подпись `.sys`, `DEVPKEY_PciDevice_SerialNumber` (DSN) и его коллизии, `LinkSpeed`/`LinkWidth`/`MPS`/`MRRS`, соответствие `BarTypes` и выделенных BAR, `MSI`/`MSI-X`, child-узел xHCI (`USB\ROOT_HUB30`), `D3`/`ASPM`/`AER`, `SMBIOS Type 9` слоты, таймстампы PnP, USB/JTAG-мосты и состояние IOMMU.
- **С дампом** (`--cfg`, `--cfg-dir`, `--diff`) дополнительно проверяются: цепочки Standard (`0x34`) и Extended (`0x100..0xFFF`) Capabilities, выравнивание и циклы `NextPtr`, `MSI-X Table BIR`, `AER` счётчики, скрытые `Xilinx MCAP/JTAG VSEC (0x000B)`, побайтовая и порегистровая разница с донором.

---

## Что именно и где палится (коды проверок)

| Слой | Коды | Что фиксируется |
|---|---|---|
| **Silicon / ID** | `ID-001`..`ID-007` | Открытые FPGA ID (`10EE`, `1172`, `1204`, `0666`, `70xx`); частичный спуф (`SubsysVID == 10EE`); нулевой `Subsys`; ID из переиспользуемого донор-пула; дефолтный Class `00/05/07/FF` или битый `ProgIF` у NVMe/xHCI |
| **Driver / PnP** | `DRV-001`..`DRV-003`, `DRV-INF`, `DRV-SIG`, `PNP-XHCI` | Ошибка инициализации драйвера в BAR (`Code 10/43`) или отсутствие драйвера (`Code 28`); `WinUSB`/`libusb` на PCIe; несовпадение `MatchingDeviceId` с `VEN` (ручная подмена INF); невалидная/test-подпись `.sys` (`WinVerifyTrust` + `CryptCATAdmin`); xHCI без `USB\ROOT_HUB30` |
| **DSN / Serial** | `DSN-001`..`DSN-003` | Отсутствующий DSN на сетевой карте; нулевой/шаблонный `0x0000...` / `0xDEADBEEF...`; дубликат DSN на двух разных PCIe-устройствах в системе |
| **PCIe Link / BAR / IRQ** | `LNK-001`..`LNK-004`, `BAR-001`..`BAR-004`, `BAR-MISMATCH`, `IRQ-001`..`IRQ-002` | Деградация скорости/ширины; NVMe-донор на `x1 Gen1/Gen2`; `MPS` выше лимита Root Port; пустые или гигантские (>= 16 MB не на GPU) BAR; расхождение `BarTypes` и `ALLOC_LOG_CONF`; `INTx`-only на современном доноре; NVMe без MSI-X |
| **Power / Caps / Timeline** | `PWR-001`, `CFG-001`..`CFG-003`, `TIME-001` | Нет поддержки `D3hot`; `PCIe Cap v1` на `>= Gen2`; отсутствие `AER`; туннель `USB4/Thunderbolt`; `FirstInstallDate` свежее установки Windows на скомпрометированном узле |
| **4KB Config Dump** | `BIN-FPGA`, `BIN-SUBSYSFPGA`, `BIN-SUBSYS0`, `BIN-CAPLOOP`, `BIN-CAPPTR`, `BIN-EXTLOOP`, `BIN-EXTPTR`, `BIN-MSIXBAR`, `BIN-DSN0`, `BIN-XILVSEC`, `BIN-AERERR` | Битые указатели capability, зацикленные цепочки, `MSI-X Table BIR` в пустой/IO BAR, нулевой DSN, зашитый `Xilinx VSEC (0x000B ID=0x0001)` под чужим VID, ненулевые ошибки в `AER Status` |
| **USB / JTAG / OS** | `USB-LIVE`, `USB-HIST`, `USB-DRV`, `PNP-GHOST`, `SYS-*`, `IOM-*` | Подключённые или оставшиеся в PnP `FT600/FT601`, `FT2232H`, `Xilinx Platform Cable`, `Digilent`, `FX3`, `CH347`; службы `FTD3XX`/`xusb22`/`CYUSB3`; `TestSigning`/`KDBG`/отключённый `SecureBoot`/`DMAR`/`IVRS` |

---

## Сборка (Windows x64)

Требуется Visual Studio (2019 / 2022 / 18) с C++ и Windows SDK (`CMake` и `Ninja` подтягиваются из установки VS автоматически):

```bat
cmd /c build.bat
```

Скрипт собирает `build\dma_audit.exe` и прогоняет юнит-тесты `ctest` (`build\dma_audit_tests.exe`).

---

## Запуск и режимы

### Интерактивный TUI

```powershell
.\build\dma_audit.exe
```

Навигация:
- `1`..`5` или `Tab` — вкладки: `PCIe Devices` / `DFS Topology` / `System & SMBIOS` / `USB/Ghosts` / `4KB Hex & Diff`
- `↑` / `↓`, `PgUp` / `PgDn` — выбор устройства и скролл
- `F` — фильтр списка: `ENDPOINTS` → `FLAGGED` → `ALL`
- `W` — включить/выключить live-мониторинг hotplug каждые 2 сек
- `R` — пересканировать систему
- `E` — сохранить отчёт в `dma_audit_report.json`
- `Q` / `Esc` — выход

### CLI-режимы

```powershell
# Показать только подозрительные устройства (Score >= 20 или ProblemCode != 0) + глобальные находки
.\build\dma_audit.exe --scan

# Полный дамп всех PCIe-устройств на шине
.\build\dma_audit.exe --all

# Детальный разбор одного устройства по BDF или VID:DID
.\build\dma_audit.exe --device 04:00.0
.\build\dma_audit.exe --device 10EE:0666

# Аудит дампа Config Space (raw .bin, текст lspci -xxxx, 32-bit hex из RWEverything/PCILeech)
.\build\dma_audit.exe --cfg card_4k.bin
.\build\dma_audit.exe --cfg lspci_dump.txt

# Автопривязка дампов из папки к живым BDF (ищутся <BB>_<DD>_<F>.bin/.txt/.cfg/.hex)
.\build\dma_audit.exe --cfg-dir .\dumps --scan

# Порегистровое и побайтовое сравнение прошивки карты с дампом реального донора
.\build\dma_audit.exe --diff donor_real.bin my_card.bin

# Мониторинг hotplug PCIe/USB в консоль + экспорт в JSON
.\build\dma_audit.exe --watch --scan
.\build\dma_audit.exe --json report.json --no-color
```

### Как быстро снять дамп для `--cfg` / `--diff`

- **Из Linux / LiveUSB** (полные 4096 байт):
  ```bash
  sudo lspci -xxxx -s 03:00.0 > 03_00_0.txt
  ```
- **Из Windows**: через `RWEverything` (PCI → сохранить 256B/4KB в `.bin` или hex-текст) либо через `pcileech`.
- Программа сама определяет формат входного файла (`raw-bin` или `hex-text` побайтно / LE-dword).

## Лицензия

[MIT](LICENSE)

