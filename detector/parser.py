"""Parse OpenSSH events out of a Linux auth.log file.

auth.log lines have no year, e.g.:
    Mar 10 13:58:01 host sshd[1024]: Failed password for invalid user admin from 203.0.113.5 port 40222 ssh2
    Mar 10 14:01:09 host sshd[1099]: Accepted password for deploy from 203.0.113.5 port 41884 ssh2
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime

# syslog timestamp like "Mar 10 13:58:01" (no year).
_TS = r"(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})"

_FAILED = re.compile(
    _TS + r".*sshd\[\d+\]:\s+Failed password for (?:invalid user )?"
    r"(?P<user>\S+) from (?P<ip>\d{1,3}(?:\.\d{1,3}){3}) port (?P<port>\d+)"
)
_ACCEPTED = re.compile(
    _TS + r".*sshd\[\d+\]:\s+Accepted (?:password|publickey) for "
    r"(?P<user>\S+) from (?P<ip>\d{1,3}(?:\.\d{1,3}){3}) port (?P<port>\d+)"
)


@dataclass(frozen=True)
class AuthEvent:
    time: datetime
    outcome: str  # "failed" or "accepted"
    user: str
    ip: str
    port: int
    raw: str


def _parse_ts(ts: str, year: int) -> datetime:
    # syslog omits the year; caller supplies it (defaults to current year).
    return datetime.strptime(f"{year} {ts}", "%Y %b %d %H:%M:%S")


def parse_lines(lines, year: int | None = None):
    """Yield AuthEvent for every SSH login attempt found in `lines`."""
    if year is None:
        year = datetime.now().year
    for line in lines:
        m = _FAILED.search(line)
        outcome = "failed"
        if not m:
            m = _ACCEPTED.search(line)
            outcome = "accepted"
        if not m:
            continue
        yield AuthEvent(
            time=_parse_ts(m.group("ts"), year),
            outcome=outcome,
            user=m.group("user"),
            ip=m.group("ip"),
            port=int(m.group("port")),
            raw=line.rstrip("\n"),
        )


def parse_file(path, year: int | None = None):
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        return list(parse_lines(fh, year=year))
