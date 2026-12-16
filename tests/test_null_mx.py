"""A domain that declares it handles no mail must not be graded as if it did.

RFC 7505 lets a domain publish a single `MX 0 .` — the "null MX" — to say it
accepts no mail. Paired with `v=spf1 -all` (sends no mail) and a rejecting DMARC
policy, that is the textbook lockdown for a parked or web-only domain, and it is
common in client estates: old practice names, marketing domains.

Scoring such a domain as "no signing keys" (high) and "encrypted transport not
enforced" told the client to set up mail protection on a domain that has no mail
— noisy at best, and wrong. These tests drive every mail module through one fake
zone, the way a real scan would, and build the client report from the result.
Nothing here resolves a real name.
"""

from __future__ import annotations

from types import SimpleNamespace

import dns.resolver
import pytest
from modules import dkim_audit, dmarc_audit, dns_records, spf_audit
from modules import transport_security_audit as tsa
from modules._dns import mail_routing, spf_sends_nothing
from targets import parse_targets

from dnsguard.report import build

DOMAIN = "parked-practice.example"

# The exact lockdown M3AAWG and RFC 7505 describe for a domain with no mail.
NO_MAIL_ZONE = {
    (DOMAIN, "MX"): ["0 ."],
    (DOMAIN, "TXT"): ["v=spf1 -all"],
    (f"_dmarc.{DOMAIN}", "TXT"): [f"v=DMARC1; p=reject; rua=mailto:dmarc@{DOMAIN}"],
    (DOMAIN, "A"): ["192.0.2.10"],
    (DOMAIN, "NS"): ["ns1.example.net.", "ns2.example.net."],
    (DOMAIN, "CAA"): ['0 issue "letsencrypt.org"'],
}

MAIL_MODULES = (
    spf_audit.SpfAudit,
    dkim_audit.DkimAudit,
    dmarc_audit.DmarcAudit,
    tsa.TransportSecurityAudit,
    dns_records.DnsRecords,
)


class Answer(list):
    """Enough of a dnspython answer for the helpers: iterable, with an rrset TTL."""

    def __init__(self, values: list[str]) -> None:
        super().__init__(values)
        self.rrset = SimpleNamespace(ttl=3600)


class FakeZone:
    def __init__(self, records: dict[tuple[str, str], list[str]]) -> None:
        self.records = records

    def resolve(self, name: str, rtype: str) -> Answer:
        values = self.records.get((name.rstrip(".").lower(), rtype))
        if not values:
            raise dns.resolver.NoAnswer()
        return Answer(values)


class NoNetwork:
    def get(self, url, **_kwargs):
        raise AssertionError(f"a domain that accepts no mail has no policy to fetch: {url}")


def scan(monkeypatch, records):
    zone = FakeZone(records)
    for module in (spf_audit, dkim_audit, dmarc_audit, tsa, dns_records):
        monkeypatch.setattr(module, "make_resolver", lambda *a, **k: zone)
    target = parse_targets([DOMAIN])[0]
    ctx = {"http": NoNetwork()}
    return [f for cls in MAIL_MODULES for f in cls().run(target, ctx)]


def mail_findings(findings):
    """Everything a client would read as a mail problem."""
    return [
        f
        for f in findings
        if f.severity != "info"
        and (f.module in {"spf_audit", "dkim_audit", "dmarc_audit", "transport_security_audit"})
    ]


# ── 1. the clean case ────────────────────────────────────────────────────────


def test_a_domain_declared_mail_free_is_clean(monkeypatch):
    findings = scan(monkeypatch, NO_MAIL_ZONE)

    assert mail_findings(findings) == [], [(f.severity, f.title) for f in findings]
    text = " ".join(f"{f.title} {f.detail}" for f in findings).lower()
    assert "no mail signing keys" not in text
    assert "no mail server" not in text and "missing mx" not in text
    assert "encrypted mail transport is not enforced" not in text
    assert any(f.title == "Domain is declared as not handling mail" for f in findings)


def test_the_client_report_for_a_mail_free_domain_carries_no_mail_actions(monkeypatch):
    findings = scan(monkeypatch, NO_MAIL_ZONE)
    report = build(findings, DOMAIN, client_name="Example Client")

    assert report["email_security"]["grade"] == "A+"
    for action in report["quick_wins"]:
        lowered = action.lower()
        assert "dkim" not in lowered and "mta-sts" not in lowered and "mail" not in lowered
    assert not [f for f in report["findings"] if f["severity"] in ("high", "critical")]


# ── 2. a null MX alongside a real one is a misconfiguration ──────────────────


def test_a_null_mx_mixed_with_a_real_mx_is_a_misconfiguration(monkeypatch):
    records = {**NO_MAIL_ZONE, (DOMAIN, "MX"): ["0 .", "10 mail.parked-practice.example."]}
    findings = scan(monkeypatch, records)

    conflicting = [f for f in findings if f.title == "Mail routing is misconfigured"]
    assert len(conflicting) == 1
    assert conflicting[0].severity == "medium"
    assert conflicting[0].remediation
    # Not a valid declaration, so it does not earn the "no mail" pass either.
    assert not any(f.title == "Domain is declared as not handling mail" for f in findings)
    assert any(f.title == "No mail signing keys found" for f in findings)


# ── 3. a null MX does not excuse a sender policy that permits spoofing ───────


@pytest.mark.parametrize(
    ("spf", "expected"),
    [
        ("v=spf1 ~all", "Sender policy is permissive"),
        (None, "No sender authorisation policy published"),
    ],
)
def test_a_null_mx_without_a_hard_fail_spf_keeps_the_spf_finding(monkeypatch, spf, expected):
    records = dict(NO_MAIL_ZONE)
    if spf is None:
        del records[(DOMAIN, "TXT")]
    else:
        records[(DOMAIN, "TXT")] = [spf]
    findings = scan(monkeypatch, records)

    assert any(f.module == "spf_audit" and f.title == expected for f in findings)
    # Receiving no mail says nothing about sending none: signing still matters.
    assert any(f.title == "No mail signing keys found" for f in findings)
    assert not any(f.title == "Domain is declared as not handling mail" for f in findings)


@pytest.mark.parametrize(
    ("mx", "expected"),
    [
        ([], "none"),
        (["10 mail.example.net."], "normal"),
        (["0 ."], "null"),
        (["10 ."], "invalid"),
        (["0 .", "10 mail.example.net."], "invalid"),
    ],
)
def test_mail_routing_classifies_the_mx_set(mx, expected):
    assert mail_routing(mx) == expected


@pytest.mark.parametrize(
    ("record", "expected"),
    [
        ("v=spf1 -all", True),
        ("V=SPF1  -ALL", True),
        ("v=spf1 ~all", False),
        ("v=spf1 ip4:192.0.2.1 -all", False),
        ("", False),
    ],
)
def test_spf_sends_nothing_only_for_a_bare_hard_fail(record, expected):
    assert spf_sends_nothing(record) is expected


def test_an_spf_that_authorises_senders_is_not_a_no_mail_declaration(monkeypatch):
    records = {**NO_MAIL_ZONE, (DOMAIN, "TXT"): ["v=spf1 include:_spf.example.net -all"]}
    findings = scan(monkeypatch, records)

    assert any(f.title == "No mail signing keys found" for f in findings)
