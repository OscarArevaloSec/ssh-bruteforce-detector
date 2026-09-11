"""Parse SSH text logs with explicit year/offset assumptions and provenance."""

from __future__ import annotations
import ipaddress
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

_TS = r"(?P<ts>(?:\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)?)|(?:[A-Z][a-z]{2}\s+\d{1,2}\s+\d\d:\d\d:\d\d))"
_PATTERN = re.compile(
    _TS
    + r"\s+(?P<host>\S+)\s+sshd\[\d+\]:\s+(?P<action>Failed password|Accepted password|Accepted publickey) for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)"
)
_MONTHS = {
    m: i
    for i, m in enumerate("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), 1)
}


@dataclass(frozen=True)
class AuthEvent:
    time: datetime
    outcome: str
    user: str
    ip: str
    port: int
    raw: str
    host: str = ""
    line_number: int = 0
    timestamp_original: str = ""


def _parse_ts(ts, year, offset_minutes=None):
    if ts[:4].isdigit():
        value = datetime.fromisoformat(ts.replace("Z", "+00:00"))
    else:
        if year is None:
            raise ValueError(
                "Yearless SSH logs require --year; no current year is assumed"
            )
        month, day, clock = ts.split()
        hour, minute, second = map(int, clock.split(":"))
        value = datetime(year, _MONTHS[month], int(day), hour, minute, second)
    if value.tzinfo is None and offset_minutes is not None:
        value = value.replace(tzinfo=timezone(timedelta(minutes=offset_minutes)))
    return value.astimezone(timezone.utc) if value.tzinfo else value


def parse_lines(lines, year=None, offset_minutes=None, stats=None):
    stats = stats if stats is not None else {}
    stats.update(total=0, parsed=0, ignored=0)
    for number, line in enumerate(lines, 1):
        stats["total"] += 1
        match = _PATTERN.search(line)
        if not match:
            stats["ignored"] += 1
            continue
        try:
            when = _parse_ts(match["ts"], year, offset_minutes)
            ip = str(ipaddress.ip_address(match["ip"]))
            port = int(match["port"])
            if not 1 <= port <= 65535:
                raise ValueError("port outside 1-65535")
        except (ValueError, KeyError) as exc:
            raise ValueError(f"Invalid SSH record at line {number}: {exc}") from exc
        stats["parsed"] += 1
        yield AuthEvent(
            when,
            "failed" if match["action"].startswith("Failed") else "accepted",
            match["user"],
            ip,
            port,
            line.rstrip("\n"),
            match["host"],
            number,
            match["ts"],
        )


def parse_file(path, year=None, offset_minutes=None, stats=None):
    with open(path, encoding="utf-8-sig", errors="strict") as handle:
        return list(parse_lines(handle, year, offset_minutes, stats))
