from detector.parser import parse_lines
from detector.detect import analyze
import pytest


def line(second, action="Failed password", user="alice", host="h"):
    return f"Mar 10 12:00:{second:02d} {host} sshd[1]: {action} for {user} from 203.0.113.5 port 22 ssh2"


def test_success_before_burst():
    e = [line(0, "Accepted password")] + [line(i) for i in range(1, 6)]
    f = analyze(parse_lines(e, year=2026))[0]
    assert f.is_bruteforce and not f.is_compromise


def test_different_host():
    e = [line(i) for i in range(5)] + [line(6, "Accepted password", host="other")]
    assert all(not f.is_compromise for f in analyze(parse_lines(e, year=2026)))


def test_different_account():
    e = [line(i) for i in range(5)] + [line(6, "Accepted password", user="bob")]
    assert not analyze(parse_lines(e, year=2026))[0].is_compromise


def test_correct_sequence_unordered_input():
    e = [line(6, "Accepted password")] + [line(i) for i in range(5)]
    assert analyze(parse_lines(e, year=2026))[0].is_compromise


def test_positive_window():
    with pytest.raises(ValueError):
        analyze([], window_seconds=-1)


def test_ipv6_provenance():
    e = list(parse_lines([line(1).replace("203.0.113.5", "2001:db8::1")], year=2026))[0]
    assert e.ip == "2001:db8::1" and e.host == "h" and e.line_number == 1


def test_yearless_requires_year():
    with pytest.raises(ValueError, match="year"):
        list(parse_lines([line(1)]))


def test_iso_and_explicit_offset_are_comparable():
    first = line(1).replace("Mar 10 12:00:01", "2026-03-10T12:00:01Z")
    rest = [line(i) for i in range(2, 6)] + [line(6, "Accepted password")]
    assert analyze(parse_lines([first] + rest, year=2026, offset_minutes=0))[
        0
    ].is_compromise
    with pytest.raises(ValueError, match="timezone"):
        analyze(parse_lines([first] + rest, year=2026))


def test_old_success_not_rendered_as_correlated():
    from detector.report import build_report

    events = (
        [line(0, "Accepted password")]
        + [line(i) for i in range(1, 6)]
        + [line(6, "Accepted password")]
    )
    finding = analyze(parse_lines(events, year=2026))[0]
    assert len(finding.correlated_successes) == 1
    assert finding.correlated_successes[0].time.second == 6
    report = build_report([finding], 5, 60, "auth.log")
    assert "12:00:00" not in report
