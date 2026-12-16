"""Two sender policies or two DMARC policies are a broken configuration, not a good one.

RFC 7208 section 4.5: more than one `v=spf1` record at a name makes SPF evaluate
to permerror. RFC 7489 section 6.6.3: more than one `v=DMARC1` record at
`_dmarc.<domain>` means DMARC is not applied at all. Both usually happen after a
mail-provider migration that left the old record behind, and a client told
"enforcing" in that state has no protection.

These tests feed the modules a zone through a fake resolver that returns real
dnspython TXT rdata, so the module's own lookup helpers run exactly as they do
against a live server. Nothing here touches the network.
"""

from __future__ import annotations

import dns.rdata
import dns.rdataclass
import dns.rdatatype
import dns.resolver
from modules import dmarc_audit, spf_audit
from targets import parse_targets

from dnsguard.report import build


def txt(*strings: str):
    """One TXT record; several arguments make one record split across strings."""
    text = " ".join('"' + s + '"' for s in strings)
    return dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.TXT, text)


class Zone:
    """A resolver stand-in that answers TXT questions from a dict."""

    def __init__(self, records):
        self.records = records

    def resolve(self, name, rtype):
        answers = self.records.get((name, rtype))
        if not answers:
            raise dns.resolver.NoAnswer()
        return answers


def run(module, monkeypatch, zone):
    monkeypatch.setattr(module, "make_resolver", lambda *a, **k: Zone(zone))
    cls = spf_audit.SpfAudit if module is spf_audit else dmarc_audit.DmarcAudit
    return cls().run(parse_targets(["example.com"])[0], {})


def titles(findings):
    return [f.title for f in findings]


# ── SPF ──────────────────────────────────────────────────────────────────────

SPF_DUPLICATE = {
    ("example.com", "TXT"): [
        txt("v=spf1 include:_spf.google.com -all"),
        txt("v=spf1 include:spf.protection.outlook.com -all"),
        txt("google-site-verification=abc123"),
    ]
}


def test_two_spf_records_are_a_permanent_error_not_enforcing(monkeypatch):
    findings = run(spf_audit, monkeypatch, SPF_DUPLICATE)
    assert len(findings) == 1
    only = findings[0]
    assert only.severity == "high"
    assert "permanent error" in only.title
    assert only.evidence["record_count"] == 2
    assert "enforcing" not in " ".join(titles(findings)).lower()


def test_spf_duplicates_are_matched_case_insensitively(monkeypatch):
    zone = {("example.com", "TXT"): [txt("v=spf1 -all"), txt("V=SPF1 ip4:192.0.2.1 -all")]}
    findings = run(spf_audit, monkeypatch, zone)
    assert any("permanent error" in t for t in titles(findings))


# The SPF audit follows include: targets (RFC 7208 5.2), and an include that
# publishes no policy is itself a permerror. The single-record zones below are
# meant to be valid, so they publish what they include.
INCLUDED = {
    ("_spf.google.com", "TXT"): [txt("v=spf1 ip4:192.0.2.0/24 ~all")],
    ("sendgrid.net", "TXT"): [txt("v=spf1 ip4:198.51.100.0/24 ~all")],
}


def test_one_spf_record_split_across_strings_is_not_a_duplicate(monkeypatch):
    zone = {
        **INCLUDED,
        ("example.com", "TXT"): [
            txt("v=spf1 include:_spf.google.com ", "include:sendgrid.net -all"),
            txt("MS=ms12345678"),
        ],
    }
    findings = run(spf_audit, monkeypatch, zone)
    assert titles(findings) == ["Sender authorisation policy is enforcing"]


def test_unrelated_txt_records_do_not_trigger_the_duplicate_finding(monkeypatch):
    zone = {
        **INCLUDED,
        ("example.com", "TXT"): [
            txt("v=spf1 include:_spf.google.com -all"),
            txt("google-site-verification=abc123"),
            txt("docusign=1234"),
            txt("note: v=spf1 lives in another record"),
        ],
    }
    findings = run(spf_audit, monkeypatch, zone)
    assert titles(findings) == ["Sender authorisation policy is enforcing"]


# ── DMARC ────────────────────────────────────────────────────────────────────

DMARC_DUPLICATE = {
    ("_dmarc.example.com", "TXT"): [
        txt("v=DMARC1; p=reject; rua=mailto:a@example.com"),
        txt("v=DMARC1; p=reject; rua=mailto:b@example.com"),
    ]
}


def test_two_dmarc_records_mean_dmarc_is_not_applied(monkeypatch):
    findings = run(dmarc_audit, monkeypatch, DMARC_DUPLICATE)
    assert len(findings) == 1
    only = findings[0]
    assert only.severity == "high"
    assert "not applied" in only.title
    assert only.evidence["record_count"] == 2
    assert only.evidence["policy"] == "none"
    assert "enforcing" not in " ".join(titles(findings)).lower()


def test_dmarc_duplicates_are_matched_case_insensitively(monkeypatch):
    zone = {
        ("_dmarc.example.com", "TXT"): [
            txt("v=DMARC1; p=reject; rua=mailto:a@example.com"),
            txt("V=dmarc1; p=quarantine; rua=mailto:a@example.com"),
        ]
    }
    findings = run(dmarc_audit, monkeypatch, zone)
    assert any("not applied" in t for t in titles(findings))


def test_one_dmarc_record_beside_unrelated_txt_is_still_enforcing(monkeypatch):
    zone = {
        ("_dmarc.example.com", "TXT"): [
            txt("v=DMARC1; p=reject; rua=mailto:a@example.com"),
            txt("some-vendor-verification=xyz"),
        ]
    }
    findings = run(dmarc_audit, monkeypatch, zone)
    assert titles(findings) == ["Mail authentication policy is enforcing"]


def test_one_dmarc_record_split_across_strings_is_not_a_duplicate(monkeypatch):
    # Only the count is asserted: how the tags of a split record are read is a
    # separate concern from whether it is one record or two.
    zone = {("_dmarc.example.com", "TXT"): [txt("v=DMARC1; p=reject; ", "rua=mailto:a@x.com")]}
    findings = run(dmarc_audit, monkeypatch, zone)
    assert not any("not applied" in t for t in titles(findings))


# ── what the dashboard reads ─────────────────────────────────────────────────


def test_dashboard_fields_do_not_show_a_working_policy_for_duplicates(monkeypatch):
    findings = run(spf_audit, monkeypatch, SPF_DUPLICATE) + run(
        dmarc_audit, monkeypatch, DMARC_DUPLICATE
    )
    email = build(findings, "example.com")["email_security"]
    assert email["spf_valid"] is False
    assert email["dmarc_valid"] is False
    assert email["dmarc_policy"] == "none"
    assert any("permanent error" in t for t in email["spf_issues"])
    assert any("not applied" in t for t in email["dmarc_issues"])
