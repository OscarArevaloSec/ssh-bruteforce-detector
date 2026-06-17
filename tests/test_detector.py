"""Tests for the SSH brute-force detector."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from detector.parser import parse_file, parse_lines
from detector.detect import analyze

SAMPLE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                      "samples", "auth.log")


def _find(findings, ip):
    return next(f for f in findings if f.ip == ip)


def test_parses_all_events():
    events = parse_file(SAMPLE, year=2026)
    assert len(events) == 19  # every line in the sample is an SSH event


def test_detects_compromise():
    findings = analyze(parse_file(SAMPLE, year=2026), threshold=5, window_seconds=60)
    attacker = _find(findings, "203.0.113.5")
    assert attacker.is_bruteforce
    assert attacker.is_compromise
    assert attacker.severity == "CRITICAL"
    assert "deploy" in attacker.compromised_users


def test_bruteforce_without_success_is_high():
    findings = analyze(parse_file(SAMPLE, year=2026), threshold=5, window_seconds=60)
    scanner = _find(findings, "198.51.100.22")
    assert scanner.is_bruteforce
    assert not scanner.is_compromise
    assert scanner.severity == "HIGH"


def test_benign_ip_not_flagged():
    findings = analyze(parse_file(SAMPLE, year=2026), threshold=5, window_seconds=60)
    benign = _find(findings, "192.168.1.10")
    assert not benign.is_bruteforce
    assert benign.severity == "INFO"


def test_window_matters():
    # The same 6 failures spread across hours should NOT trip a 60s window.
    slow = [
        "Jan 01 01:00:00 h sshd[1]: Failed password for root from 9.9.9.9 port 1 ssh2",
        "Jan 01 02:00:00 h sshd[2]: Failed password for root from 9.9.9.9 port 2 ssh2",
        "Jan 01 03:00:00 h sshd[3]: Failed password for root from 9.9.9.9 port 3 ssh2",
        "Jan 01 04:00:00 h sshd[4]: Failed password for root from 9.9.9.9 port 4 ssh2",
        "Jan 01 05:00:00 h sshd[5]: Failed password for root from 9.9.9.9 port 5 ssh2",
        "Jan 01 06:00:00 h sshd[6]: Failed password for root from 9.9.9.9 port 6 ssh2",
    ]
    findings = analyze(list(parse_lines(slow, year=2026)), threshold=5, window_seconds=60)
    assert not findings[0].is_bruteforce


if __name__ == "__main__":
    import subprocess
    raise SystemExit(subprocess.call([sys.executable, "-m", "pytest", "-q", __file__]))
