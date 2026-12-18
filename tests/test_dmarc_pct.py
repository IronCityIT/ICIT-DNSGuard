"""DMARC pct: a policy applied to only part of the mail is not enforcing.

RFC 7489 §6.3: with pct below 100, p=quarantine or p=reject applies to only that
share of the mail that fails authentication. The rest is handled one level
weaker: reject becomes quarantine and quarantine becomes none. A scan that reads
only p= tells a client publishing `p=reject; pct=0` that they are protected when
nothing is being rejected at all.

No live DNS: the one lookup helper the module imports is stubbed.
"""

from __future__ import annotations

import pytest
from modules import dmarc_audit
from modules.dmarc_audit import parse_dmarc
from targets import parse_targets

from dnsguard.report import build

RUA = "rua=mailto:d@example.com"
ENFORCING = "Mail authentication policy is enforcing"
PARTIAL = "Mail authentication policy is only partially applied"
SWITCHED_OFF = "Mail authentication policy is switched off by pct=0"
INVALID = "Mail authentication policy has an invalid pct value"


def scan(monkeypatch, record):
    monkeypatch.setattr(dmarc_audit, "matching_txt", lambda *a, **k: [record] if record else [])
    monkeypatch.setattr(dmarc_audit, "make_resolver", lambda *a, **k: object())
    return dmarc_audit.DmarcAudit().run(parse_targets(["example.com"])[0], {})


def titles(findings):
    return [f.title for f in findings]


def only(findings, title):
    matches = [f for f in findings if f.title == title]
    assert len(matches) == 1, titles(findings)
    return matches[0]


# ── parse ────────────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("tag", "pct"), [("pct=0", 0), ("pct=25", 25), ("pct=100", 100), ("", 100)]
)
def test_parse_reads_a_valid_or_missing_pct(tag, pct):
    parsed = parse_dmarc(f"v=DMARC1; p=reject; {tag}")
    assert parsed["pct"] == pct
    assert parsed["pct_valid"] is True


@pytest.mark.parametrize("value", ["abc", "150", "101", "-5", "", "25%", "2.5"])
def test_parse_treats_an_invalid_pct_like_a_malformed_policy(value):
    # A malformed p= is read as the weakest policy, none. A malformed pct= is
    # read the same way: as covering no mail, never as covering all of it.
    parsed = parse_dmarc(f"v=DMARC1; p=reject; pct={value}")
    assert parsed["pct"] == 0
    assert parsed["pct_valid"] is False


# ── pct=100 and no pct: unchanged ────────────────────────────────────────────


@pytest.mark.parametrize(
    "record", [f"v=DMARC1; p=reject; pct=100; {RUA}", f"v=DMARC1; p=reject; {RUA}"]
)
def test_full_coverage_is_still_enforcing(monkeypatch, record):
    findings = scan(monkeypatch, record)
    assert titles(findings) == [ENFORCING]
    assert findings[0].severity == "info"
    assert (
        findings[0].detail
        == "DMARC is published with p=reject at 100% and reports to 1 address(es)."
    )


# ── pct=25 ───────────────────────────────────────────────────────────────────


def test_reject_at_25_percent_is_partial_and_says_the_rest_is_quarantined(monkeypatch):
    findings = scan(monkeypatch, f"v=DMARC1; p=reject; pct=25; {RUA}")
    assert ENFORCING not in titles(findings)
    partial = only(findings, PARTIAL)
    assert partial.severity == "low"
    assert "25%" in partial.detail
    assert "75%" in partial.detail
    assert "quarantine" in partial.detail
    assert partial.evidence["pct"] == 25
    assert partial.evidence["remainder_policy"] == "quarantine"


def test_quarantine_at_25_percent_says_the_rest_is_delivered(monkeypatch):
    findings = scan(monkeypatch, f"v=DMARC1; p=quarantine; pct=25; {RUA}")
    assert ENFORCING not in titles(findings)
    partial = only(findings, PARTIAL)
    assert "25%" in partial.detail
    assert "p=none" in partial.detail
    assert "deliver it" in partial.detail
    assert partial.evidence["remainder_policy"] == "none"


# ── pct=0 ────────────────────────────────────────────────────────────────────


def monitor_only_severity(monkeypatch):
    findings = scan(monkeypatch, f"v=DMARC1; p=none; {RUA}")
    return only(findings, "Mail authentication policy is monitor-only").severity


@pytest.mark.parametrize(
    ("policy", "remainder"), [("reject", "quarantine"), ("quarantine", "none")]
)
def test_pct_zero_is_as_severe_as_monitor_only(monkeypatch, policy, remainder):
    findings = scan(monkeypatch, f"v=DMARC1; p={policy}; pct=0; {RUA}")
    assert ENFORCING not in titles(findings)
    assert PARTIAL not in titles(findings)
    off = only(findings, SWITCHED_OFF)
    assert off.severity == monitor_only_severity(monkeypatch) == "medium"
    assert "pct=0" in off.detail
    assert off.evidence["remainder_policy"] == remainder


def test_reject_at_zero_says_nothing_is_rejected(monkeypatch):
    off = only(scan(monkeypatch, f"v=DMARC1; p=reject; pct=0; {RUA}"), SWITCHED_OFF)
    assert "no mail that fails authentication is rejected" in off.detail
    assert "quarantine" in off.detail


def test_monitor_only_with_pct_zero_is_reported_once(monkeypatch):
    findings = scan(monkeypatch, f"v=DMARC1; p=none; pct=0; {RUA}")
    assert titles(findings) == ["Mail authentication policy is monitor-only"]


# ── invalid pct ──────────────────────────────────────────────────────────────


@pytest.mark.parametrize("value", ["abc", "150", "-5"])
def test_invalid_pct_is_never_reported_as_enforcing(monkeypatch, value):
    findings = scan(monkeypatch, f"v=DMARC1; p=reject; pct={value}; {RUA}")
    assert ENFORCING not in titles(findings)
    bad = only(findings, INVALID)
    assert bad.severity == "medium"
    assert "0 to 100" in bad.detail


# ── what the dashboard is handed ─────────────────────────────────────────────


@pytest.mark.parametrize(
    ("record", "pct"),
    [
        (f"v=DMARC1; p=reject; pct=25; {RUA}", 25),
        (f"v=DMARC1; p=reject; pct=0; {RUA}", 0),
        (f"v=DMARC1; p=reject; pct=100; {RUA}", 100),
        (f"v=DMARC1; p=reject; {RUA}", 100),
    ],
)
def test_report_carries_the_pct_so_the_dashboard_can_show_it(monkeypatch, record, pct):
    email = build(scan(monkeypatch, record), "example.com")["email_security"]
    assert email["dmarc_policy"] == "reject"
    assert email["dmarc_pct"] == pct
