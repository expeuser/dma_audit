#pragma once

#include "ac_engine.hpp"
#include <string>

namespace dma {

struct CliOptions {
    bool cli_scan = false;
    bool show_all = false;
    bool no_color = false;
    bool watch = false;
    bool no_probes = false;
    bool try_ring0 = false;
    bool keep_driver = false;
    bool help = false;
    std::string target_device;
    std::string cfg_path;
    std::string cfg_dir;
    std::string diff_donor;
    std::string diff_card;
    std::string json_out;
    std::string extract_driver_path;
};

void init_console(bool enable_vt);
int run_interactive_tui(SystemAuditReport& report, const CliOptions& opts);
void print_cli_report(const SystemAuditReport& report, const CliOptions& opts);
int run_cli_watch(const CliOptions& opts);
bool export_json_report(const SystemAuditReport& report, const std::string& path);

} // namespace dma
