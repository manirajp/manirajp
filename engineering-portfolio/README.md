# Systems & Cybersecurity Engineering Portfolio

**C++17 · Linux · Networking · Python · Defensive Security**

A practical portfolio of original engineering utilities demonstrating Linux systems programming, network diagnostics and security-log analysis.

> These are independent demonstrations for portfolio and learning purposes. They are not affiliated with or derived from any employer's proprietary code, internal architecture, customer data or confidential materials.

## Projects

| Project | Language | Focus |
|---|---|---|
| [LinuxGuard](LinuxGuard/README.md) | C++17 | Linux host diagnostics using /proc |
| [NetShield](NetShield/README.md) | C++17 | Authorized single-endpoint TCP diagnostics |
| [LogSentinel](LogSentinel/README.md) | Python 3 | SSH authentication-log triage |

## Architecture

```mermaid
flowchart TB
  U[Operator] --> LG[LinuxGuard]
  U --> NS[NetShield]
  U --> LS[LogSentinel]
  LG --> PROC["Linux /proc filesystem"]
  NS --> DNS["DNS resolution"]
  NS --> TCP["One explicit TCP host:port"]
  LS --> LOG["Sanitized authentication log"]
  LG --> OUT1[Host resource report]
  NS --> OUT2[Reachability and latency]
  LS --> OUT3[Summary and JSON report]
```

## Quick start

### LinuxGuard
```bash
g++ -std=c++17 -O2 -Wall -Wextra -Wpedantic LinuxGuard/src/linuxguard.cpp -o linuxguard
./linuxguard --top 10
```

### NetShield
```bash
g++ -std=c++17 -O2 -Wall -Wextra -Wpedantic NetShield/src/netshield.cpp -o netshield
./netshield example.com 443
```
Only test systems and services you own or are explicitly authorized to assess.

### LogSentinel
```bash
python3 LogSentinel/src/logsentinel.py analyze LogSentinel/samples/auth.log --threshold 3 --json report.json
python3 -m unittest discover -s LogSentinel/tests -v
```

## Engineering practices
- Defensive input handling and useful error reporting.
- Linux process and system information inspection.
- DNS resolution and non-blocking TCP connection handling.
- Reproducible builds and automated tests.
- Structured JSON output and documented limitations.
- Responsible, explicitly authorized security testing.

## Repository documentation
- [Security policy](SECURITY.md)
- [Contributing guide](CONTRIBUTING.md)
- [5-minute demo script](docs/DEMO_SCRIPT.md)
- [CI workflow](.github/workflows/ci.yml)

## Roadmap
- Add unit tests for C++ parsing and connection edge cases.
- Add integration tests with local mock services.
- Add optional CSV/JSON output to LinuxGuard.
- Add IPv6-focused test coverage to NetShield.
- Extend LogSentinel with configurable parsers and time-window aggregation.
- Capture genuine terminal screenshots from a Linux environment.
