"""Render findings as a SOC-style markdown incident report (CDSA format)."""

from __future__ import annotations

from datetime import datetime


def _fmt(dt) -> str:
    return (
        (dt.isoformat() + (" (timezone unknown)" if dt.tzinfo is None else ""))
        if dt
        else "n/a"
    )


def build_report(findings, threshold: int, window_seconds: int, source: str) -> str:
    brute = [f for f in findings if f.is_bruteforce]
    compromised = [f for f in findings if f.is_compromise]

    if compromised:
        verdict = "TRUE POSITIVE — correlated failures then success (investigate possible compromise)"
    elif brute:
        verdict = "TRUE POSITIVE — brute-force attempt detected (no confirmed success)"
    else:
        verdict = "No threshold-crossing pattern detected; this does not establish benign activity"

    lines: list[str] = []
    w = lines.append

    w("# SSH Brute-Force Investigation Report")
    w("")
    w(f"- **Generated:** {_fmt(datetime.now())}")
    w(f"- **Source log:** `{source}`")
    w(
        f"- **Detection threshold:** {threshold} failed attempts within {window_seconds}s"
    )
    w(f"- **Verdict:** {verdict}")
    w("")

    w("## 1. Summary")
    w("")
    w(
        f"Analyzed login events from **{len(findings)}** distinct source IP(s). "
        f"Flagged **{len(brute)}** as brute-force; **{len(compromised)}** show a "
        f"successful login after the attack (possible breach)."
    )
    w("")

    w("## 2. Key Indicators (IOCs)")
    w("")
    if brute:
        w(
            "| Source IP | Severity | Failed | Peak/window | Accepted | Compromised user(s) |"
        )
        w(
            "|-----------|----------|-------:|------------:|---------:|---------------------|"
        )
        for f in brute:
            users = ", ".join(sorted(f.compromised_users)) or "—"
            w(
                f"| `{f.ip}` | {f.severity} | {f.failed} | {f.max_in_window} | "
                f"{f.accepted} | {users} |"
            )
    else:
        w("_No malicious source IPs identified._")
    w("")

    if compromised:
        w("## 3. Compromise Detail")
        w("")
        for f in compromised:
            w(f"### `{f.host}` / `{f.ip}` → CRITICAL")
            w("")
            w(
                f"- Brute-forced **{f.failed}** times "
                f"(peak {f.max_in_window} within {window_seconds}s)."
            )
            w(f"- Targeted users: {', '.join(sorted(f.targeted_users)) or '—'}")
            w(f"- **Successful login as: {', '.join(sorted(f.compromised_users))}**")
            # Show the pivotal accepted events as a timeline.
            for ev in f.correlated_successes:
                if ev.outcome == "accepted" and ev.user in f.compromised_users:
                    w(
                        f"  - `{_fmt(ev.time)}` accepted login for **{ev.user}** "
                        f"from `{ev.ip}:{ev.port}`"
                    )
            w("")

    w("## 4. MITRE ATT&CK Mapping")
    w("")
    if brute:
        w("- **T1110 – Brute Force** (candidate behavior)")
    if compromised:
        w(
            "- **T1078 – Valid Accounts** (successful authentication observed; attribution needs corroboration)"
        )
    w("")

    w("## 5. Recommended Actions")
    w("")
    if compromised:
        w(
            "- [ ] **Isolate** affected host(s) and force-reset the compromised account(s)."
        )
        w("- [ ] Hunt for post-exploitation activity from the attacker IP(s).")
    if brute:
        w("- [ ] Corroborate the source and activity before considering a block.")
    w("- [ ] Enforce key-based auth / disable SSH password login.")
    w("- [ ] Deploy rate-limiting (fail2ban) and alert on this pattern in the SIEM.")
    w("")

    return "\n".join(lines)
