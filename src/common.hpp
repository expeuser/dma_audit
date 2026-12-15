#pragma once

#include <cstdint>
#include <cstdio>
#include <iomanip>
#include <optional>
#include <sstream>
#include <string>
#include <vector>

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

namespace dma {

enum class Severity : uint8_t {
    Info = 0,
    Low = 1,
    Medium = 2,
    High = 3,
    Critical = 4
};

inline const char* severity_tag(Severity s) {
    switch (s) {
        case Severity::Critical: return "CRIT";
        case Severity::High:     return "HIGH";
        case Severity::Medium:   return "MED ";
        case Severity::Low:      return "LOW ";
        default:                 return "INFO";
    }
}

inline std::string wide_to_utf8(const std::wstring& ws) {
    if (ws.empty()) return {};
    int needed = WideCharToMultiByte(CP_UTF8, 0, ws.data(), static_cast<int>(ws.size()), nullptr, 0, nullptr, nullptr);
    if (needed <= 0) return {};
    std::string out(static_cast<size_t>(needed), '\0');
    WideCharToMultiByte(CP_UTF8, 0, ws.data(), static_cast<int>(ws.size()), out.data(), needed, nullptr, nullptr);
    return out;
}

inline std::wstring utf8_to_wide(const std::string& s) {
    if (s.empty()) return {};
    int needed = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (needed <= 0) return {};
    std::wstring out(static_cast<size_t>(needed), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), out.data(), needed);
    return out;
}

inline std::string hex16(uint16_t v) {
    std::ostringstream oss;
    oss << std::uppercase << std::hex << std::setw(4) << std::setfill('0') << v;
    return oss.str();
}

inline std::string hex8(uint8_t v) {
    std::ostringstream oss;
    oss << std::uppercase << std::hex << std::setw(2) << std::setfill('0') << static_cast<unsigned>(v);
    return oss.str();
}

inline std::string hex32(uint32_t v) {
    std::ostringstream oss;
    oss << std::uppercase << std::hex << std::setw(8) << std::setfill('0') << v;
    return oss.str();
}

inline std::string hex64(uint64_t v) {
    std::ostringstream oss;
    oss << std::uppercase << std::hex << std::setw(16) << std::setfill('0') << v;
    return oss.str();
}

inline std::string format_bytes(uint64_t bytes) {
    if (bytes == 0) return "0 B";
    const char* units[] = {"B", "KB", "MB", "GB", "TB"};
    int idx = 0;
    double val = static_cast<double>(bytes);
    while (val >= 1024.0 && idx < 4 && (bytes % 1024 == 0 || val >= 10240.0)) {
        val /= 1024.0;
        bytes /= 1024;
        ++idx;
    }
    std::ostringstream oss;
    if (idx == 0 || (static_cast<uint64_t>(val) * 100 == static_cast<uint64_t>(val * 100.0))) {
        oss << static_cast<uint64_t>(val) << " " << units[idx];
    } else {
        oss << std::fixed << std::setprecision(1) << val << " " << units[idx];
    }
    return oss.str();
}

inline std::string json_escape(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (unsigned char c : s) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out += buf;
                } else {
                    out += static_cast<char>(c);
                }
        }
    }
    return out;
}

inline std::string to_lower_ascii(std::string s) {
    for (char& c : s) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    return s;
}

inline std::string to_upper_ascii(std::string s) {
    for (char& c : s) {
        if (c >= 'a' && c <= 'z') c = static_cast<char>(c - 'a' + 'A');
    }
    return s;
}

// Compute UTF-8 display column width (approximate terminal cell count)
inline size_t utf8_cols(const std::string& s) {
    size_t cols = 0;
    for (size_t i = 0; i < s.size();) {
        unsigned char c = static_cast<unsigned char>(s[i]);
        if (c == 0x1B && i + 1 < s.size() && s[i + 1] == '[') {
            i += 2;
            while (i < s.size() && !(s[i] >= 0x40 && s[i] <= 0x7E)) ++i;
            if (i < s.size()) ++i;
            continue;
        }
        if ((c & 0x80) == 0) {
            ++i;
            ++cols;
        } else if ((c & 0xE0) == 0xC0) {
            i += 2;
            ++cols;
        } else if ((c & 0xF0) == 0xE0) {
            i += 3;
            ++cols;
        } else if ((c & 0xF8) == 0xF0) {
            i += 4;
            ++cols;
        } else {
            ++i;
            ++cols;
        }
    }
    return cols;
}

inline std::string fit_utf8(const std::string& s, size_t max_cols) {
    if (max_cols == 0) return "";
    size_t cur = 0;
    size_t i = 0;
    size_t last_good = 0;
    while (i < s.size()) {
        unsigned char c = static_cast<unsigned char>(s[i]);
        size_t adv = 1;
        if ((c & 0xE0) == 0xC0) adv = 2;
        else if ((c & 0xF0) == 0xE0) adv = 3;
        else if ((c & 0xF8) == 0xF0) adv = 4;
        if (i + adv > s.size()) adv = s.size() - i;
        if (cur + 1 > max_cols) {
            if (max_cols >= 2 && last_good > 0) {
                // Trim back 1 char for ellipsis
                size_t trim = last_good;
                while (trim > 0 && (static_cast<unsigned char>(s[trim - 1]) & 0xC0) == 0x80) --trim;
                if (trim > 0) --trim;
                return s.substr(0, trim) + "…";
            }
            return s.substr(0, last_good);
        }
        last_good = i + adv;
        i += adv;
        ++cur;
    }
    return s;
}

inline std::string pad_utf8(const std::string& s, size_t target_cols) {
    std::string trimmed = fit_utf8(s, target_cols);
    size_t w = utf8_cols(trimmed);
    if (w < target_cols) {
        trimmed.append(target_cols - w, ' ');
    }
    return trimmed;
}

} // namespace dma
