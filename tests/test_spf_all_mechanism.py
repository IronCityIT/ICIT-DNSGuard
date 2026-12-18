"""The SPF verdict a client sees for each way a record can end.

Only a policy that tells receivers to reject unlisted senders is enforcing. A
record whose all-mechanism is `+all` or `?all`, or that has neither an
all-mechanism nor a `redirect=`, lets any server send as the domain without a
fail, so it is open. A record with `redirect=` and no all-mechanism hands the
decision to the redirect target (RFC 7208 section 6.1): it is exactly as strict
as that target, not open by default.

No live DNS: every lookup goes through a fake zone.
"""

from __future__ import annotations

import pytest
from modules import spf_audit
from modules.spf_audit import follow_redirects
from targets import parse_targets

ENFORCING = "Sender authorisation policy is enforcing"
OPEN_TO_ALL = "Sender policy authorises every server on the internet"
PERMISSIVE = "Sender policy is permissive"
UNKNOWN = "Sender policy could not be fully evaluated"


def fake_zone(zone: dict[str, list[str] | None]):
    """A TXT fetcher over `zone`. None means the lookup itself failed; a name not
    in the zone does not exist. Records every name asked for."""
    asked: list[str] = []

    def fetch(name: str) -> tuple[str, list[str]]:
        asked.append(name)
        if name not in zone:
            return "nxdomain", []
        values = zone[name]
        if values is None:
            return "error", []
        return ("ok", values) if values else ("nodata", [])

    fetch.asked = asked  # type: ignore[attr-defined]
    return fetch


def run_module(monkeypatch, record: str, zone: dict[str, list[str] | None] | None = None):
    monkeypatch.setattr(spf_audit, "find_txt", lambda *a, **k: record)
    monkeypatch.setattr(spf_audit, "make_resolver", lambda *a, **k: object())
    fetch = fake_zone(zone or {})
    monkeypatch.setattr(spf_audit, "resolution", lambda _res, name, _rtype="A": fetch(name))
    return spf_audit.SpfAudit().run(parse_targets(["example.com"])[0], {})


def verdict_text(findings) -> str:
    return " ".join(f"{f.title} {f.detail}" for f in findings).lower()


def assert_open_and_never_enforcing(findings) -> None:
    assert ENFORCING not in [f.title for f in findings]
    assert "info" not in [f.severity for f in findings]
    assert "enforcing" not in verdict_text(findings)


# ── open records ─────────────────────────────────────────────────────────────


@pytest.mark.parametrize("record", ["v=spf1 mx +all", "v=spf1 mx all", "v=spf1 mx +ALL"])
def test_pass_all_is_critical_and_open(monkeypatch, record):
    findings = run_module(monkeypatch, record)
    assert [(f.severity, f.title) for f in findings] == [("critical", OPEN_TO_ALL)]
    assert findings[0].evidence["qualifier"] == "+all"
    assert_open_and_never_enforcing(findings)


@pytest.mark.parametrize("record", ["v=spf1 mx ?all", "v=spf1 mx ?ALL"])
def test_neutral_all_is_open_and_less_severe_than_pass_all(monkeypatch, record):
    findings = run_module(monkeypatch, record)
    assert [(f.severity, f.title) for f in findings] == [("medium", PERMISSIVE)]
    assert "?all (neutral)" in findings[0].detail
    assert "open" in findings[0].detail
    assert_open_and_never_enforcing(findings)


def test_a_record_with_no_all_and_no_redirect_is_open(monkeypatch):
    findings = run_module(monkeypatch, "v=spf1 ip4:192.0.2.1 mx")
    assert [(f.severity, f.title) for f in findings] == [("medium", PERMISSIVE)]
    assert "no all-mechanism" in findings[0].detail
    assert "open" in findings[0].detail
    assert_open_and_never_enforcing(findings)


# ── unchanged: -all and ~all ─────────────────────────────────────────────────


def test_hard_fail_is_still_the_enforcing_positive(monkeypatch):
    findings = run_module(monkeypatch, "v=spf1 mx -all")
    assert [(f.severity, f.title, f.detail) for f in findings] == [
        ("info", ENFORCING, "SPF is published and ends in -all with 1 lookups.")
    ]


def test_soft_fail_is_still_permissive_and_not_called_open(monkeypatch):
    findings = run_module(monkeypatch, "v=spf1 mx ~all")
    assert [(f.severity, f.title, f.detail) for f in findings] == [
        ("medium", PERMISSIVE, "policy ends in ~all (soft fail)")
    ]


# ── redirect= with no all-mechanism follows the target ───────────────────────

REDIRECT = "v=spf1 redirect=_spf.example.net"


def test_redirect_to_a_hard_fail_policy_is_enforcing(monkeypatch):
    findings = run_module(monkeypatch, REDIRECT, {"_spf.example.net": ["v=spf1 mx -all"]})
    assert [(f.severity, f.title) for f in findings] == [("info", ENFORCING)]
    assert "_spf.example.net" in findings[0].detail
    assert findings[0].evidence["qualifier"] == "-all"
    assert findings[0].evidence["redirect"] == ["_spf.example.net"]


@pytest.mark.parametrize(
    ("target_policy", "severity", "title"),
    [
        ("v=spf1 mx ~all", "medium", PERMISSIVE),
        ("v=spf1 mx ?all", "medium", PERMISSIVE),
        ("v=spf1 mx", "medium", PERMISSIVE),
        ("v=spf1 mx +all", "critical", OPEN_TO_ALL),
    ],
)
def test_redirect_takes_the_targets_verdict(monkeypatch, target_policy, severity, title):
    findings = run_module(monkeypatch, REDIRECT, {"_spf.example.net": [target_policy]})
    assert [(f.severity, f.title) for f in findings] == [(severity, title)]
    assert "_spf.example.net" in findings[0].detail
    assert "enforcing" not in verdict_text(findings)


def test_a_chain_of_redirects_is_followed_to_the_end(monkeypatch):
    zone: dict[str, list[str] | None] = {
        "a.example.net": ["v=spf1 redirect=b.example.net"],
        "b.example.net": ["v=spf1 ip4:192.0.2.1 -all"],
    }
    findings = run_module(monkeypatch, "v=spf1 redirect=a.example.net", zone)
    assert [f.title for f in findings] == [ENFORCING]
    assert findings[0].evidence["redirect"] == ["a.example.net", "b.example.net"]


def test_a_redirect_that_could_not_be_read_is_neither_open_nor_enforcing(monkeypatch):
    """A timeout says nothing about the target. Calling the record open would
    tell a client their mail is spoofable because our resolver had a bad moment;
    calling it enforcing would be worse."""
    findings = run_module(monkeypatch, REDIRECT, {"_spf.example.net": None})
    assert [(f.severity, f.title) for f in findings] == [("low", UNKNOWN)]
    assert "_spf.example.net" in findings[0].detail
    assert "open" not in verdict_text(findings)
    assert "enforcing" not in verdict_text(findings)


def test_a_redirect_to_a_missing_policy_is_a_permanent_error_not_open(monkeypatch):
    findings = run_module(monkeypatch, REDIRECT, {})
    assert [f.severity for f in findings] == ["high"]
    assert "permanent error" in findings[0].title
    assert PERMISSIVE not in [f.title for f in findings]
    assert ENFORCING not in [f.title for f in findings]


def test_an_all_mechanism_overrides_the_redirect(monkeypatch):
    """RFC 7208 section 6.1: with an all-mechanism present the redirect is ignored."""
    zone: dict[str, list[str] | None] = {"_spf.example.net": ["v=spf1 -all"]}
    findings = run_module(monkeypatch, "v=spf1 redirect=_spf.example.net ?all", zone)
    assert [(f.severity, f.title) for f in findings] == [("medium", PERMISSIVE)]
    assert "?all (neutral)" in findings[0].detail
    assert "redirect" not in findings[0].evidence


# ── follow_redirects on its own ──────────────────────────────────────────────


def test_follow_redirects_returns_the_records_own_all_without_fetching():
    fetch = fake_zone({})
    assert follow_redirects("example.com", "v=spf1 mx -ALL", fetch) == ("-all", [])
    assert follow_redirects("example.com", "v=spf1 mx", fetch) == ("", [])
    assert fetch.asked == []  # type: ignore[attr-defined]


def test_follow_redirects_matches_the_modifier_case_insensitively():
    fetch = fake_zone({"_spf.example.net": ["v=spf1 mx -all"]})
    assert follow_redirects("example.com", "v=spf1 REDIRECT=_spf.example.net", fetch) == (
        "-all",
        ["_spf.example.net"],
    )


def test_follow_redirects_stops_on_a_loop():
    fetch = fake_zone({"a.example.net": ["v=spf1 redirect=example.com"]})
    qualifier, chain = follow_redirects("example.com", "v=spf1 redirect=a.example.net", fetch)
    assert qualifier is None
    assert chain == ["a.example.net", "example.com"]
    assert fetch.asked == ["a.example.net"]  # type: ignore[attr-defined]


def test_a_redirect_to_a_macro_is_unknown_and_still_named(monkeypatch):
    findings = run_module(monkeypatch, "v=spf1 redirect=%{d}._spf.example.net")
    assert [(f.severity, f.title) for f in findings] == [("low", UNKNOWN)]
    assert "%{d}._spf.example.net" in findings[0].detail


def test_a_redirect_to_itself_is_a_permanent_error_not_open(monkeypatch):
    findings = run_module(monkeypatch, "v=spf1 redirect=example.com")
    assert [f.severity for f in findings] == ["high"]
    assert "loop" in findings[0].detail
