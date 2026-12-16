# NetShield

A small C++17 TCP reachability diagnostic for authorized troubleshooting.

## Features
- Resolves a hostname with getaddrinfo.
- Attempts a TCP connection to one explicitly supplied host and port.
- Uses a configurable connection timeout.
- Reports the resolved address and connection latency.
- Does not scan port ranges or enumerate services.

## Build and run
```bash
g++ -std=c++17 -O2 -Wall -Wextra -pedantic src/netshield.cpp -o netshield
./netshield example.com 443
./netshield 127.0.0.1 22 --timeout 2000
```

## Architecture
```mermaid
sequenceDiagram
  participant O as Operator
  participant N as NetShield
  participant D as DNS resolver
  participant S as Target service
  O->>N: host + one port + timeout
  N->>D: getaddrinfo()
  D-->>N: candidate addresses
  N->>S: one TCP connect attempt per resolved address
  S-->>N: connect result
  N-->>O: reachability and elapsed time
```

## Responsible use and limitations
Only test hosts and ports that you own or are explicitly authorized to assess. This tool performs a single connection attempt to the exact host and port provided. A successful TCP handshake does not validate TLS, HTTP or application correctness; a failed connection can result from DNS, routing, firewall policy or service state. It is not a vulnerability scanner.
