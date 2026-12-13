# journal-forensics 2.0.0

Read-only systemd journal analysis for Linux. Python 3.10+; no third-party dependencies. GPLv3.

## Usage

```bash
sudo python3 main.py
sudo python3 main.py --since '7 days ago' --dashboard
sudo python3 main.py --boot 0 --timeline
sudo python3 main.py --unit sshd.service --correlate
sudo python3 main.py --category security
sudo python3 main.py --baseline baseline.json
sudo python3 main.py --compare baseline.json
sudo python3 main.py --format json --output report.json
python3 main.py --input evidence.jsonl --dashboard
python3 main.py --help
```

Offline input accepts native journalctl JSON lines, not this tool's exported event schema. Journalctl selectors do not apply to offline input; search and category filters do. Collection defaults to 50,000 input records and 256 KiB per record; adjust with `--max-records` and `--max-record-bytes`. Collection limits retain the first records returned by the source. Use `--lines` to request recent journal entries. Memory is bounded by these configurable limits, not constant. Collection completeness means no detected truncation, malformed records or diagnostics; it does not establish journal retention or permissions coverage.

Fingerprints are SHA-256 of canonical parsed input records, before redaction, not signatures or hashes of original journal files. Redaction is best effort. Output files are atomically replaced with mode 0600; stdout permissions are controlled by the caller. Statistical anomalies use sparse population Z-scores including implicit empty buckets; clusters are grouped by machine, boot, unit, category and time bucket, not causal incident reconstruction. Baseline comparisons are raw count differences and require comparable observation windows. Severity is heuristic, not a system health guarantee.

## Tests

```bash
python3 -m unittest -v
```
