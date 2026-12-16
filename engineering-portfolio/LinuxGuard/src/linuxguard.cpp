#include <algorithm>
#include <cerrno>
#include <cmath>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <string>
#include <unistd.h>
#include <vector>

namespace fs = std::filesystem;

struct ProcessInfo {
    int pid{};
    long rss_kib{};
    std::string command;
};

static void print_uptime() {
    std::ifstream in("/proc/uptime");
    double seconds = 0.0;
    if (!(in >> seconds)) {
        std::cout << "Uptime: unavailable\n";
        return;
    }
    const auto total = static_cast<long long>(seconds);
    const long long days = total / 86400;
    const long long hours = (total % 86400) / 3600;
    const long long minutes = (total % 3600) / 60;
    std::cout << "Uptime: " << days << " days, "
              << std::setw(2) << std::setfill('0') << hours << ":"
              << std::setw(2) << minutes << std::setfill(' ') << "\n";
}

static void print_load() {
    std::ifstream in("/proc/loadavg");
    double a, b, c;
    if (!(in >> a >> b >> c)) {
        std::cout << "Load average: unavailable\n";
        return;
    }
    std::cout << std::fixed << std::setprecision(2)
              << "Load average: " << a << " " << b << " " << c << "\n";
}

static void print_memory() {
    std::ifstream in("/proc/meminfo");
    std::string key, unit;
    long long value = 0, total = -1, available = -1;
    while (in >> key >> value >> unit) {
        if (key == "MemTotal:") total = value;
        if (key == "MemAvailable:") available = value;
    }
    if (total < 0) {
        std::cout << "Memory: unavailable\n";
        return;
    }
    const double gib = 1024.0 * 1024.0;
    std::cout << std::fixed << std::setprecision(2)
              << "Memory: " << total / gib << " GiB total";
    if (available >= 0) std::cout << ", " << available / gib << " GiB available";
    std::cout << "\n";
}

static bool read_process(const fs::path& dir, ProcessInfo& out) {
    const std::string name = dir.filename().string();
    try {
        std::size_t used = 0;
        out.pid = std::stoi(name, &used);
        if (used != name.size()) return false;
    } catch (...) {
        return false;
    }

    // comm is parenthesized and may contain spaces.
    std::ifstream stat(dir / "stat");
    std::string line;
    if (!std::getline(stat, line)) return false;
    const auto close = line.rfind(')');
    if (close == std::string::npos || close + 2 >= line.size()) return false;
    out.command = line.substr(line.find('(') + 1, close - line.find('(') - 1);

    // Fields after comm start at field 3. RSS is field 24, hence token 22 here.
    std::istringstream fields(line.substr(close + 2));
    std::string token;
    for (int field = 3; field <= 24; ++field) {
        if (!(fields >> token)) return false;
        if (field == 24) {
            try { out.rss_kib = std::stol(token); }
            catch (...) { return false; }
        }
    }
    return true;
}

static void print_processes(int limit) {
    std::vector<ProcessInfo> processes;
    std::error_code ec;
    for (const auto& entry : fs::directory_iterator("/proc", ec)) {
        ProcessInfo p;
        if (read_process(entry.path(), p)) processes.push_back(std::move(p));
    }
    std::sort(processes.begin(), processes.end(),
              [](const auto& a, const auto& b) { return a.rss_kib > b.rss_kib; });

    std::cout << "\nTop processes by resident memory:\n"
              << std::left << std::setw(9) << "PID"
              << std::setw(12) << "RSS(MiB)" << "COMMAND\n";
    const int count = std::min(limit, static_cast<int>(processes.size()));
    for (int i = 0; i < count; ++i) {
        const auto& p = processes[static_cast<std::size_t>(i)];
        std::cout << std::left << std::setw(9) << p.pid
                  << std::setw(12) << std::fixed << std::setprecision(1)
                  << (p.rss_kib / 1024.0) << p.command << "\n";
    }
}

int main(int argc, char** argv) {
    int top = 10;
    if (argc == 3 && std::string(argv[1]) == "--top") {
        try { top = std::stoi(argv[2]); }
        catch (...) { std::cerr << "Invalid process count\n"; return 2; }
        if (top < 1 || top > 100) {
            std::cerr << "--top must be between 1 and 100\n";
            return 2;
        }
    } else if (argc != 1) {
        std::cerr << "Usage: " << argv[0] << " [--top N]\n";
        return 2;
    }

    std::cout << "LinuxGuard - Linux system diagnostics\n";
    print_uptime();
    print_load();
    print_memory();
    print_processes(top);
    return 0;
}
