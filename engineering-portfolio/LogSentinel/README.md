# LogSentinel

A defensive authentication-log analyzer in Python 3.

## Features
- Parses common SSH Failed password and Invalid user messages.
- Counts failed authentication events by source IP.
- Identifies repeated failures using a configurable threshold.
- Produces readable summaries and JSON reports.
- Uses only Python's standard library.

## Run
```bash
python3 src/logsentinel.py analyze samples/auth.log --threshold 3 --json report.json
python3 -m unittest discover -s tests -v
```

## Architecture
```mermaid
flowchart LR
  LOG[Sanitized auth log] --> PARSE[Recognize SSH failure patterns]
  PARSE --> COUNT[Count events by source IP]
  COUNT --> THRESHOLD[Apply operator threshold]
  THRESHOLD --> TEXT[Human-readable summary]
  THRESHOLD --> JSON[Optional JSON report]
```

## Scope and limitations
This is a log triage aid, not an intrusion detection system. It does not block IPs, make attribution claims, or guarantee detection. Log formats vary by distribution and SSH configuration. Use sanitized logs and protect personal data.
