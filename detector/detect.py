"""Detection logic: turn raw auth events into findings per source IP."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import timedelta

from .parser import AuthEvent


@dataclass
class IPFinding:
    ip: str
    host: str = ""
    failed: int = 0
    accepted: int = 0
    targeted_users: set[str] = field(default_factory=set)
    compromised_users: set[str] = field(default_factory=set)
    first_seen: object = None
    last_seen: object = None
    max_in_window: int = 0  # peak failed attempts within the time window
    events: list[AuthEvent] = field(default_factory=list)
    correlated_successes: list[AuthEvent] = field(default_factory=list)

    @property
    def is_bruteforce(self) -> bool:
        return self._brute

    @property
    def is_compromise(self) -> bool:
        # A successful login from an IP that also brute-forced = likely breach.
        return self._brute and bool(self.compromised_users)

    @property
    def severity(self) -> str:
        if self.is_compromise:
            return "CRITICAL"
        if self.is_bruteforce:
            return "HIGH"
        return "INFO"

    # set by analyze()
    _brute: bool = False


def _peak_in_window(times, window_seconds: int) -> int:
    """Max number of timestamps falling within any `window_seconds` span."""
    if not times:
        return 0
    times = sorted(times)
    span = timedelta(seconds=window_seconds)
    best = 1
    start = 0
    for end in range(len(times)):
        while times[end] - times[start] > span:
            start += 1
        best = max(best, end - start + 1)
    return best


def analyze(events, threshold: int = 5, window_seconds: int = 60):
    """Group events by source IP and flag brute-force / compromise.

    threshold: failed attempts (within the window) to call it brute-force.
    window_seconds: sliding window used to measure attempt rate.
    Returns a list of IPFinding sorted by severity then volume.
    """
    if threshold < 1 or window_seconds < 1:
        raise ValueError("threshold and window must be positive")
    by_ip = {}
    for ev in events:
        f = by_ip.setdefault((ev.host, ev.ip), IPFinding(ip=ev.ip, host=ev.host))
        if f.events and (ev.time.tzinfo is None) != (f.events[0].time.tzinfo is None):
            raise ValueError("Mixed known/unknown timezone; supply --offset-minutes")
        f.events.append(ev)
        if f.first_seen is None or ev.time < f.first_seen:
            f.first_seen = ev.time
        if f.last_seen is None or ev.time > f.last_seen:
            f.last_seen = ev.time
        if ev.outcome == "failed":
            f.failed += 1
            f.targeted_users.add(ev.user)
        else:
            f.accepted += 1
            # Correlate successful logins only after measuring preceding failures.

    for f in by_ip.values():
        if len({e.time.tzinfo is None for e in f.events}) > 1:
            raise ValueError("Mixed known/unknown timezone; supply --offset-minutes")
        failed_times = [e.time for e in f.events if e.outcome == "failed"]
        f.max_in_window = _peak_in_window(failed_times, window_seconds)
        f._brute = f.max_in_window >= threshold
        for success in (e for e in f.events if e.outcome == "accepted"):
            # Account-specific failures, same host and source, preceding this success.
            recent = [
                e
                for e in f.events
                if e.outcome == "failed"
                and 0 < (success.time - e.time).total_seconds() <= window_seconds
            ]
            if len(recent) >= threshold and any(e.user == success.user for e in recent):
                f.compromised_users.add(success.user)
                f.correlated_successes.append(success)

    order = {"CRITICAL": 0, "HIGH": 1, "INFO": 2}
    return sorted(by_ip.values(), key=lambda f: (order[f.severity], -f.failed))
