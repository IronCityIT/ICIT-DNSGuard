"""MTA-STS reads as enforcing only when a sender would actually enforce it.

RFC 8461: only `mode: enforce` makes a sending server refuse non-TLS or
bad-certificate delivery, and only from a policy it could fetch and parse. A
policy file missing `version: STSv1`, `mode`, `mx` or `max_age` is not a policy
a sender will apply, so the domain has no MTA-STS at all.

Telling a healthcare client that inbound mail is TLS-protected when it is not is
a false assurance in a HIPAA transmission-security report, so every state that
is *not* enforcement is pinned here — at the module and at the report field the
dashboard reads.

Kept in its own file so it does not collide with open work on the shared mail
tests. Nothing here touches the network: DNS and HTTPS are both injected.
"""

from __future__ import annotations

import pytest
from modules import transport_security_audit as tsa
from modules.transport_security_audit import TransportSecurityAudit
from targets import parse_targets

from dnsguard.report import build

RECORD = "v=STSv1; id=20261216T000000;"
ENFORCED_TITLE = "Encrypted mail transport is enforced"
VALID = {
    "version": "STSv1",
    "mode": "enforce",
    "mx": "mail.example.com",
    "max_age": "1209600",
}


class FakeResponse:
    def __init__(self, status_code=200, text=""):
        self.status_code = status_code
        self.text = text


class FakeSession:
    def __init__(self, response=None, raises=False):
        self.response = response
        self.raises = raises

    def get(self, url, timeout=None):
        if self.raises:
            raise OSError("connection refused")
        return self.response


def policy(**overrides):
    """A valid enforce policy, with fields replaced (or dropped when None)."""
    fields = {**VALID, **overrides}
    return "".join(f"{k}: {v}\n" for k, v in fields.items() if v is not None)


def scan(monkeypatch, *, session, record=RECORD):
    monkeypatch.setattr(tsa, "make_resolver", lambda *a, **k: object())

    def fake_find_txt(_res, name, prefix):
        if name.startswith("_mta-sts.") and prefix.startswith("v=STSv1"):
            return record
        if name.startswith("_smtp._tls.") and prefix.startswith("v=TLSRPTv1"):
            return "v=TLSRPTv1; rua=mailto:tls@example.com"
        return ""

    monkeypatch.setattr(tsa, "find_txt", fake_find_txt)
    return TransportSecurityAudit().run(parse_targets(["example.com"])[0], {"http": session})


def served(text):
    return FakeSession(FakeResponse(text=text))


def enforcing(findings):
    return [f for f in findings if f.title == ENFORCED_TITLE]


def report_says_enforced(findings):
    return build(findings, "example.com")["email_security"]["mta_sts"]


def assert_not_enforcing(findings):
    assert not enforcing(findings), [f.title for f in findings]
    assert report_says_enforced(findings) is False
    assert any(f.severity != "info" or f.confidence == "inconclusive" for f in findings), (
        "a non-enforcing state must still produce a finding the client sees"
    )


# ── no regression: real enforcement still reads as enforced ──────────────────


def test_a_valid_enforce_policy_is_reported_as_enforcing(monkeypatch):
    findings = scan(monkeypatch, session=served(policy()))
    assert len(enforcing(findings)) == 1
    assert report_says_enforced(findings) is True


# ── modes that do not enforce ────────────────────────────────────────────────


def test_testing_mode_is_not_enforcing_and_says_so(monkeypatch):
    findings = scan(monkeypatch, session=served(policy(mode="testing")))
    assert_not_enforcing(findings)
    assert any("testing" in f.detail for f in findings)


def test_none_mode_is_not_enforcing(monkeypatch):
    findings = scan(monkeypatch, session=served(policy(mode="none")))
    assert_not_enforcing(findings)


# ── a policy that cannot be retrieved ────────────────────────────────────────


def test_a_connection_error_is_not_enforcing(monkeypatch):
    findings = scan(monkeypatch, session=FakeSession(raises=True))
    assert_not_enforcing(findings)
    assert any("could not be retrieved" in f.detail for f in findings)


@pytest.mark.parametrize("status", [404, 403, 500, 301])
def test_a_non_200_answer_is_not_enforcing(monkeypatch, status):
    findings = scan(monkeypatch, session=FakeSession(FakeResponse(status_code=status)))
    assert_not_enforcing(findings)
    assert any("could not be retrieved" in f.detail for f in findings)


# ── a policy a sender would reject as malformed ──────────────────────────────


@pytest.mark.parametrize(
    "overrides",
    [
        pytest.param({"version": None}, id="no-version"),
        pytest.param({"version": "STSv2"}, id="wrong-version"),
        pytest.param({"mode": None}, id="no-mode"),
        pytest.param({"mode": "enforcing"}, id="unknown-mode"),
        pytest.param({"mx": None}, id="no-mx"),
        pytest.param({"max_age": None}, id="no-max-age"),
        pytest.param({"max_age": "two weeks"}, id="non-numeric-max-age"),
    ],
)
def test_a_malformed_enforce_policy_is_not_enforcing(monkeypatch, overrides):
    findings = scan(monkeypatch, session=served(policy(**overrides)))
    assert_not_enforcing(findings)


def test_the_malformed_policy_finding_names_what_is_missing(monkeypatch):
    findings = scan(monkeypatch, session=served(policy(version=None, max_age=None)))
    detail = " ".join(f.detail for f in findings)
    assert "version" in detail and "max_age" in detail


def test_a_none_mode_policy_does_not_need_mx(monkeypatch):
    """RFC 8461 §3.2 requires mx only for enforce and testing; a none policy
    without one is still a valid opt-out, and should be reported as that."""
    findings = scan(monkeypatch, session=served(policy(mode="none", mx=None)))
    assert_not_enforcing(findings)
    assert any("switched off" in f.title for f in findings)


# ── no record at all ─────────────────────────────────────────────────────────


def test_no_record_is_not_enforcing_in_the_report(monkeypatch):
    findings = scan(monkeypatch, session=served(policy()), record="")
    assert_not_enforcing(findings)


# ── white-label ──────────────────────────────────────────────────────────────


def test_finding_text_names_no_underlying_tool(monkeypatch):
    findings = scan(monkeypatch, session=served(policy(version=None)))
    findings += scan(monkeypatch, session=FakeSession(FakeResponse(status_code=404)))
    text = " ".join(f"{f.title} {f.detail} {f.remediation}" for f in findings).lower()
    for tool in ("requests", "dnspython", "python", "urllib"):
        assert tool not in text
