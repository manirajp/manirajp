# LinuxGuard

A lightweight Linux system diagnostics utility written in C++17.

## Features
- Reads system uptime and load averages from /proc.
- Reports memory totals and availability from /proc/meminfo.
- Lists processes from /proc/[pid] and sorts by resident memory.
- Uses defensive parsing and reports unavailable metrics rather than crashing.

## Build and run
```bash
g++ -std=c++17 -O2 -Wall -Wextra -pedantic src/linuxguard.cpp -o linuxguard
./linuxguard
./linuxguard --top 15
```

## Architecture
```mermaid
flowchart LR
  CLI[CLI arguments] --> APP[LinuxGuard]
  APP --> UP[/proc/uptime]
  APP --> LOAD[/proc/loadavg]
  APP --> MEM[/proc/meminfo]
  APP --> STAT[/proc/PID/stat]
  APP --> REPORT[Terminal report]
```

## Design notes and limitations
- /proc is a kernel-provided virtual filesystem, not ordinary persistent files.
- Process entries can disappear while being read; such races are handled by skipping unreadable entries.
- RSS is an approximate resident-set measurement, not a complete measure of process memory ownership.
- This initial version is Linux-specific and read-only; it does not modify processes or system configuration.
