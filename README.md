# SSH Brute-Force Detector

A command-line SOC tool that parses Linux `auth.log`, detects SSH brute-force
attacks, identifies likely account compromise, and generates a SOC-style
**incident report** mapped to MITRE ATT&CK.

Built as a hands-on detection/DFIR exercise while completing **Hack The Box CDSA**
(Certified Defensive Security Analyst). It re-creates, in code, the analysis from
the *Brutus* Sherlock: spotting a failed→success login burst from a single source.

## What it shows
- Log parsing & detection engineering (Python, standard library only)
- Brute-force detection with a **time-windowed rate check** (not just a raw count)
- Compromise identification (brute-force followed by a successful login)
- Automated, analyst-ready **incident reporting** (Markdown + MITRE ATT&CK)

## Usage

```bash
# Console summary
python bruteforce_detector.py samples/auth.log --year 2026

# Full markdown incident report
python bruteforce_detector.py samples/auth.log --year 2026 --report report.md

# Tune sensitivity: 10 failures within 30 seconds
python bruteforce_detector.py samples/auth.log --year 2026 --threshold 10 --window 30
```

### Example output

```
Parsed 19 SSH login events from 4 source IP(s).

[CRITICAL] 203.0.113.5: 8 failed (peak 8/60s), 1 accepted  <-- SUCCESSFUL LOGIN (compromise)
[HIGH] 198.51.100.22: 6 failed (peak 6/60s), 0 accepted
```

The generated report includes a verdict (TP/FP), an IOC table, compromise detail,
MITRE ATT&CK mapping (**T1110 Brute Force**, **T1078 Valid Accounts**), and
recommended response actions.

## How detection works
1. **Parse** — regex-extract every `Failed`/`Accepted password` SSH event
   (timestamp, user, source IP, port).
2. **Group** by source IP and measure the peak failed attempts inside a sliding
   time window (default: 5 attempts / 60s).
3. **Classify** — `HIGH` for brute-force; `CRITICAL` when the same IP also has a
   successful login (probable compromise); otherwise `INFO`.

## Project layout
```
detector/
  parser.py   # auth.log -> structured events
  detect.py   # grouping + windowed brute-force / compromise logic
  report.py   # findings -> markdown incident report
bruteforce_detector.py   # CLI
samples/auth.log         # synthetic test data (safe to share)
tests/                   # pytest suite
```

## Tests
```bash
pip install -r requirements-dev.txt
pytest -q
```

## Roadmap
- [ ] Support Windows Event Logs (EVTX) for failed/successful logons
- [ ] Emit findings as JSON for SIEM ingestion
- [ ] Generate a matching Sigma rule for the detected pattern

---
*Part of my cybersecurity portfolio — [github.com/OscarArevaloSec](https://github.com/OscarArevaloSec).*

## Evidence accuracy update

Correlation now groups by host and source IP. A success must follow a threshold-sized
failure burst within the window and involve an account targeted by that burst.
This includes a possible password-spray sequence; it is a lead, not confirmed compromise.
The is_compromise API name is retained for compatibility. IPv6, host, original
time, and line number are retained. Use --year for yearless logs and optionally
--offset-minutes for an explicit fixed timezone offset. Split logs spanning years
or offset changes. Mixed known/unknown timezones fail explicitly. Ignored lines are counted.
Exit 0: no detection in parsed events; 1: detection; 2: input error; 3: no supported events.
