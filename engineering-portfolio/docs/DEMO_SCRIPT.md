# 5-minute portfolio demo script

Use a personal Linux VM or machine. Capture your own terminal output; do not fabricate screenshots.

## 1. LinuxGuard (90 seconds)
```bash
cd LinuxGuard
g++ -std=c++17 -O2 -Wall -Wextra -Wpedantic src/linuxguard.cpp -o linuxguard
./linuxguard --top 5
```
Explain /proc, uptime/load averages, MemAvailable, process stat parsing and why a process may disappear during inspection.

## 2. NetShield (90 seconds)
```bash
cd NetShield
g++ -std=c++17 -O2 -Wall -Wextra -Wpedantic src/netshield.cpp -o netshield
./netshield example.com 443
```
Explain DNS resolution, non-blocking connect, select, SO_ERROR, timeout behavior and the limitation that reachability does not prove application health.

## 3. LogSentinel (90 seconds)
```bash
python3 LogSentinel/src/logsentinel.py analyze LogSentinel/samples/auth.log --threshold 3 --json report.json
cat report.json
```
Explain parsing, threshold-based triage, JSON reporting and why repeated failures alone do not establish malicious attribution.

## 4. Engineering quality (30 seconds)
Show the CI workflow, unit tests and SECURITY.md. Capture genuine screenshots from your own environment before sharing with clients.
