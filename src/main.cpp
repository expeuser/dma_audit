#include "tui.hpp"
#include "ac_engine.hpp"
#include "kernel_probe.hpp"

#include <io.h>
#include <iostream>
#include <string>

namespace {

void print_help() {
    std::cout <<
        "dma_audit v3 - Active PCIe / DMA Firmware & Ring-0 Anti-Cheat Verifier (Windows x64)\n\n"
        "Использование:\n"
        "  dma_audit                         Запуск интерактивного TUI\n"
        "  dma_audit --scan                  Консольный отчёт по найденным проблемам\n"
        "  dma_audit --all                   Консольный отчёт по всем PCIe устройствам\n"
        "  dma_audit --device <BDF|VID:DID>  Разбор одного устройства (напр. 01:00.0 или 10EE:0666)\n"
        "  dma_audit --ring0                 Загрузить встроенный Ring-0 драйвер (ECAM scan, __rdtsc, BAR0 MMIO)\n"
        "  dma_audit --keep-driver           Не выгружать Ring-0 драйвер после завершения\n"
        "  dma_audit --extract-driver <path> Извлечь встроенный dma_audit_drv.sys на диск\n"
        "  dma_audit --no-probes             Отключить активные IOCTL/WHEA опросы устройств\n"
        "  dma_audit --cfg <file>            Аудит 256B/4KB дампа (raw .bin / lspci -xxxx / hex)\n"
        "  dma_audit --cfg-dir <dir>         Автопривязка дампов <BDF>.bin/.txt к живым PCIe-устройствам\n"
        "  dma_audit --diff <donor> <card>   Порегистровое и побайтовое сравнение с эталонным донором\n"
        "  dma_audit --watch                 Мониторинг hotplug PCIe/USB (TUI или CLI с --scan)\n"
        "  dma_audit --json <out.json>       Экспорт полного отчёта в JSON\n"
        "  dma_audit --no-color              Отключить ANSI-цвета\n"
        "  dma_audit --help                  Показать эту справку\n";
}

} // namespace

int main(int argc, char* argv[]) {
    dma::CliOptions opts;

    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--scan" || a == "-s") opts.cli_scan = true;
        else if (a == "--all" || a == "-a") { opts.cli_scan = true; opts.show_all = true; }
        else if (a == "--no-color") opts.no_color = true;
        else if (a == "--watch" || a == "-w") opts.watch = true;
        else if (a == "--no-probes") opts.no_probes = true;
        else if (a == "--ring0" || a == "-r0") opts.try_ring0 = true;
        else if (a == "--keep-driver") opts.keep_driver = true;
        else if (a == "--help" || a == "-h" || a == "/?") opts.help = true;
        else if ((a == "--device" || a == "-d") && i + 1 < argc) { opts.cli_scan = true; opts.target_device = argv[++i]; }
        else if ((a == "--cfg" || a == "-c") && i + 1 < argc) { opts.cfg_path = argv[++i]; }
        else if (a == "--cfg-dir" && i + 1 < argc) { opts.cfg_dir = argv[++i]; }
        else if (a == "--diff" && i + 2 < argc) { opts.diff_donor = argv[++i]; opts.diff_card = argv[++i]; }
        else if ((a == "--json" || a == "-j") && i + 1 < argc) { opts.json_out = argv[++i]; }
        else if (a == "--extract-driver" && i + 1 < argc) { opts.extract_driver_path = argv[++i]; }
        else {
            std::cerr << "Неизвестный аргумент: " << a << "\n";
            return 2;
        }
    }

    dma::init_console(!opts.no_color);

    if (opts.help) {
        print_help();
        return 0;
    }

    if (!opts.extract_driver_path.empty()) {
        std::string err;
        if (!dma::extract_embedded_driver(opts.extract_driver_path, err)) {
            std::cerr << "Ошибка извлечения драйвера: " << err << "\n";
            return 1;
        }
        std::cout << "Драйвер сохранён: " << opts.extract_driver_path << "\n";
        return 0;
    }

    bool is_tty = (_isatty(_fileno(stdout)) != 0) && (_isatty(_fileno(stdin)) != 0);
    if (opts.watch && (opts.cli_scan || !is_tty)) {
        return dma::run_cli_watch(opts);
    }

    dma::AuditParams ap;
    ap.no_probes = opts.no_probes;
    ap.try_ring0 = opts.try_ring0;
    ap.keep_driver = opts.keep_driver;
    if (!opts.cfg_path.empty())   ap.cfg_file = opts.cfg_path;
    if (!opts.cfg_dir.empty())    ap.cfg_dir = opts.cfg_dir;
    if (!opts.diff_donor.empty()) ap.diff_donor = opts.diff_donor;
    if (!opts.diff_card.empty())  ap.diff_card = opts.diff_card;

    dma::SystemAuditReport report = dma::run_full_audit(ap);

    if (!opts.json_out.empty()) {
        if (!dma::export_json_report(report, opts.json_out)) {
            std::cerr << "Ошибка записи JSON: " << opts.json_out << "\n";
            return 1;
        }
        if (opts.cli_scan) {
            dma::print_cli_report(report, opts);
        } else {
            std::cout << "JSON сохранён: " << opts.json_out << "\n";
        }
        return 0;
    }

    if (opts.cli_scan || !is_tty) {
        dma::print_cli_report(report, opts);
        return 0;
    }

    return dma::run_interactive_tui(report, opts);
}
