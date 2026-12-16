"""A subdomain with no DMARC record of its own is governed by its parent's.

RFC 7489 §6.6.3: when `_dmarc.<name>` has no record, receivers fetch the record
of the organizational domain and apply its `sp=` (or `p=` when `sp=` is absent).
Reporting such a subdomain as "no policy published" tells a protected client
they are exposed. These tests cover that, and the ways of getting it wrong in
the other direction: crediting a client with a record that is not theirs, or
calling a lookup that failed a pass.

Only the resolver is stubbed, so the real lookup helpers run. Nothing here
resolves a real name.
"""

from __future__ import annotations

import dns.exception
import dns.resolver
from modules import dmarc_audit
from targets import parse_targets

from dnsguard.report import build

MISSING = ("high", "No mail authentication policy published")
ENFORCING = ("info", "Mail authentication policy is enforcing")
MONITOR_ONLY = ("medium", "Mail authentication policy is monitor-only")
UNVERIFIED = ("medium", "Mail authentication policy could not be verified")

RUA = "rua=mailto:dmarc@example.com"


class StubResolver:
    """Answers from a fixture, raising what the real resolver raises.

    A name with no records of its own and nothing beneath it is NXDOMAIN; a name
    that exists without the requested type is NoAnswer. Every type but CNAME
    follows an alias.
    """

    def __init__(
        self,
        records: dict[tuple[str, str], list[str]],
        failing: set[tuple[str, str]] | None = None,
    ) -> None:
        self.records = records
        self.failing = failing or set()
        self.asked: list[tuple[str, str]] = []

    def resolve(self, name: str, rtype: str) -> list[str]:
        self.asked.append((name, rtype))
        if (name, rtype) in self.failing:
            raise dns.exception.Timeout
        owner = name.rstrip(".")
        while rtype != "CNAME" and (owner, "CNAME") in self.records:
            owner = self.records[(owner, "CNAME")][0]
        if (owner, rtype) in self.records:
            return self.records[(owner, rtype)]
        if any(known == owner or known.endswith("." + owner) for known, _ in self.records):
            raise dns.resolver.NoAnswer
        raise dns.resolver.NXDOMAIN


def zone(name: str, dmarc: str = "") -> dict[tuple[str, str], list[str]]:
    records = {(name, "SOA"): [f"ns1.{name}. hostmaster.{name}. 1 2 3 4 5"]}
    if dmarc:
        records[(f"_dmarc.{name}", "TXT")] = [dmarc]
    return records


def host(name: str) -> dict[tuple[str, str], list[str]]:
    return {(name, "A"): ["192.0.2.25"], (name, "MX"): [f"10 {name}."]}


def audit(monkeypatch, resolver: StubResolver, target: str):
    monkeypatch.setattr(dmarc_audit, "make_resolver", lambda *a, **k: resolver)
    return dmarc_audit.DmarcAudit().run(parse_targets([target])[0], {})


def verdicts(findings) -> list[tuple[str, str]]:
    return [(f.severity, f.title) for f in findings]


def dmarc_lookups(resolver: StubResolver) -> list[str]:
    return [name for name, rtype in resolver.asked if name.startswith("_dmarc.")]


# ── the defect ───────────────────────────────────────────────────────────────


def test_a_mail_subdomain_inherits_the_parents_reject_policy(monkeypatch):
    resolver = StubResolver(
        {**zone("example.com", f"v=DMARC1; p=reject; {RUA}"), **host("mail.example.com")}
    )
    findings = audit(monkeypatch, resolver, "mail.example.com")

    assert verdicts(findings) == [ENFORCING]
    finding = findings[0]
    assert finding.target == "mail.example.com"
    assert finding.evidence["policy"] == "reject"
    assert finding.evidence["inherited"] is True
    assert finding.evidence["policy_source"] == "_dmarc.example.com"
    assert "inherited from the parent domain example.com" in finding.detail
    assert dmarc_lookups(resolver) == ["_dmarc.mail.example.com", "_dmarc.example.com"]

    email = build(findings, "mail.example.com")["email_security"]
    assert email["dmarc_valid"] is True
    assert email["dmarc_policy"] == "reject"
    assert email["dmarc_inherited"] is True


def test_the_subdomain_policy_tag_wins_over_p_when_inherited(monkeypatch):
    resolver = StubResolver(
        {
            **zone("example.com", f"v=DMARC1; p=none; sp=quarantine; {RUA}"),
            **host("mail.example.com"),
        }
    )
    findings = audit(monkeypatch, resolver, "mail.example.com")

    assert verdicts(findings) == [ENFORCING]
    assert findings[0].evidence["policy"] == "quarantine"
    assert "sp=quarantine" in findings[0].detail


def test_a_parent_with_sp_none_leaves_the_subdomain_unenforced(monkeypatch):
    resolver = StubResolver(
        {**zone("example.com", f"v=DMARC1; p=reject; sp=none; {RUA}"), **host("mail.example.com")}
    )
    findings = audit(monkeypatch, resolver, "mail.example.com")

    assert verdicts(findings) == [MONITOR_ONLY]
    assert findings[0].evidence["policy"] == "none"
    assert findings[0].evidence["inherited"] is True
    assert "sp=none" in findings[0].detail
    assert "inherited from the parent domain example.com" in findings[0].detail
    # The fix lives on the parent's record, or on a record of the subdomain's own.
    assert "_dmarc.example.com" in findings[0].evidence["remediation"]


# ── still missing when nothing covers it ─────────────────────────────────────


def test_a_subdomain_whose_parent_publishes_nothing_is_still_missing(monkeypatch):
    resolver = StubResolver({**zone("example.com"), **host("mail.example.com")})
    findings = audit(monkeypatch, resolver, "mail.example.com")

    assert verdicts(findings) == [MISSING]
    assert findings[0].evidence["record"] == ""
    assert dmarc_lookups(resolver) == ["_dmarc.mail.example.com", "_dmarc.example.com"]


def test_the_organizational_domain_itself_costs_no_extra_lookup(monkeypatch):
    resolver = StubResolver({**zone("example.com"), **host("example.com")})
    findings = audit(monkeypatch, resolver, "example.com")

    assert verdicts(findings) == [MISSING]
    assert dmarc_lookups(resolver) == ["_dmarc.example.com"]


def test_a_subdomain_with_its_own_record_never_consults_the_parent(monkeypatch):
    resolver = StubResolver(
        {
            **zone("example.com", f"v=DMARC1; p=reject; {RUA}"),
            **host("mail.example.com"),
            ("_dmarc.mail.example.com", "TXT"): [f"v=DMARC1; p=none; {RUA}"],
        }
    )
    findings = audit(monkeypatch, resolver, "mail.example.com")

    assert verdicts(findings) == [MONITOR_ONLY]
    assert findings[0].evidence["inherited"] is False
    assert dmarc_lookups(resolver) == ["_dmarc.mail.example.com"]


def test_a_delegated_subdomain_zone_is_its_own_organization(monkeypatch):
    """No public suffix list: the walk stops at the nearest zone apex, so a
    subdomain run as its own zone is never credited with the parent's record."""
    resolver = StubResolver(
        {**zone("example.com", f"v=DMARC1; p=reject; {RUA}"), **zone("mail.example.com")}
    )
    findings = audit(monkeypatch, resolver, "mail.example.com")

    assert verdicts(findings) == [MISSING]
    assert dmarc_lookups(resolver) == ["_dmarc.mail.example.com"]


def test_a_public_suffix_record_is_never_credited_to_the_client(monkeypatch):
    """Climbing by label count would reach co.uk; the zone walk stops at the
    client's own apex."""
    resolver = StubResolver(
        {
            **zone("co.uk", f"v=DMARC1; p=reject; {RUA}"),
            **zone("example.co.uk"),
            **host("mail.example.co.uk"),
        }
    )
    findings = audit(monkeypatch, resolver, "mail.example.co.uk")

    assert verdicts(findings) == [MISSING]
    assert "_dmarc.co.uk" not in dmarc_lookups(resolver)


def test_an_aliased_subdomain_inherits_from_its_own_parent_not_the_alias_target(monkeypatch):
    resolver = StubResolver(
        {
            **zone("example.com", f"v=DMARC1; p=reject; {RUA}"),
            ("mail.example.com", "CNAME"): ["mx.provider.net"],
            **zone("provider.net", f"v=DMARC1; p=none; {RUA}"),
            **host("mx.provider.net"),
        }
    )
    findings = audit(monkeypatch, resolver, "mail.example.com")

    assert verdicts(findings) == [ENFORCING]
    assert findings[0].evidence["policy_source"] == "_dmarc.example.com"


# ── a failed lookup is never a pass ──────────────────────────────────────────


def test_a_resolver_error_on_the_parent_record_is_could_not_verify(monkeypatch):
    resolver = StubResolver(
        {**zone("example.com", f"v=DMARC1; p=reject; {RUA}"), **host("mail.example.com")},
        failing={("_dmarc.example.com", "TXT")},
    )
    findings = audit(monkeypatch, resolver, "mail.example.com")

    assert verdicts(findings) == [UNVERIFIED]
    assert findings[0].evidence["record"] == ""
    assert "example.com" in findings[0].detail
    email = build(findings, "mail.example.com")["email_security"]
    assert email["dmarc_valid"] is False


def test_a_resolver_error_finding_the_parent_zone_is_could_not_verify(monkeypatch):
    resolver = StubResolver(
        {**zone("example.com", f"v=DMARC1; p=reject; {RUA}"), **host("mail.example.com")},
        failing={("example.com", "SOA")},
    )
    findings = audit(monkeypatch, resolver, "mail.example.com")

    assert verdicts(findings) == [UNVERIFIED]
    assert "_dmarc.example.com" not in dmarc_lookups(resolver)


# ── where this fix meets the other mail-check fixes ──────────────────────────

NOT_APPLIED = ("high", "Multiple DMARC records: DMARC is not applied")
VENDOR_RUA = "rua=mailto:reports@vendor.net"


def test_a_duplicated_parent_record_is_not_inherited_as_enforcing(monkeypatch):
    """RFC 7489 §6.6.3: two records at the organizational domain mean no policy
    applies there, so the subdomain inherits none — not the first record's p=."""
    resolver = StubResolver(
        {
            **zone("example.com", f"v=DMARC1; p=reject; {RUA}"),
            **host("mail.example.com"),
        }
    )
    resolver.records[("_dmarc.example.com", "TXT")].append(f"v=DMARC1; p=none; {RUA}")
    findings = audit(monkeypatch, resolver, "mail.example.com")

    assert verdicts(findings) == [NOT_APPLIED]
    assert findings[0].target == "mail.example.com"
    assert findings[0].evidence["record_count"] == 2
    assert findings[0].evidence["policy"] == "none"
    assert "example.com" in findings[0].detail
    assert "_dmarc.example.com" in findings[0].evidence["remediation"]


def test_duplicates_on_the_host_end_discovery_without_consulting_the_parent(monkeypatch):
    resolver = StubResolver(
        {
            **zone("example.com", f"v=DMARC1; p=reject; {RUA}"),
            **host("mail.example.com"),
            ("_dmarc.mail.example.com", "TXT"): [
                f"v=DMARC1; p=reject; {RUA}",
                f"v=DMARC1; p=none; {RUA}",
            ],
        }
    )
    findings = audit(monkeypatch, resolver, "mail.example.com")

    assert verdicts(findings) == [NOT_APPLIED]
    assert dmarc_lookups(resolver) == ["_dmarc.mail.example.com"]


def test_an_inherited_outside_mailbox_is_checked_against_the_parent_domain(monkeypatch):
    """RFC 7489 §7.1: the authorization record names the domain the policy came
    from. A vendor that authorized example.com covers mail.example.com too."""
    resolver = StubResolver(
        {
            **zone("example.com", f"v=DMARC1; p=reject; {VENDOR_RUA}"),
            **host("mail.example.com"),
            **zone("vendor.net"),
            ("example.com._report._dmarc.vendor.net", "TXT"): ["v=DMARC1"],
        }
    )
    findings = audit(monkeypatch, resolver, "mail.example.com")

    assert verdicts(findings) == [ENFORCING]
    assert ("mail.example.com._report._dmarc.vendor.net", "TXT") not in resolver.asked


def test_an_inherited_outside_mailbox_without_authorization_is_reported(monkeypatch):
    resolver = StubResolver(
        {
            **zone("example.com", f"v=DMARC1; p=reject; {VENDOR_RUA}"),
            **host("mail.example.com"),
            **zone("vendor.net"),
        }
    )
    findings = audit(monkeypatch, resolver, "mail.example.com")

    undelivered = [f for f in findings if f.title.startswith("Aggregate")]
    assert len(undelivered) == 1
    assert undelivered[0].target == "mail.example.com"
    assert (
        undelivered[0].evidence["authorization_record"] == "example.com._report._dmarc.vendor.net"
    )


def test_an_inherited_partial_policy_says_where_it_comes_from(monkeypatch):
    resolver = StubResolver(
        {
            **zone("example.com", f"v=DMARC1; p=reject; pct=25; {RUA}"),
            **host("mail.example.com"),
        }
    )
    findings = audit(monkeypatch, resolver, "mail.example.com")

    assert verdicts(findings) == [("low", "Mail authentication policy is only partially applied")]
    assert "inherited from the parent domain example.com" in findings[0].detail
    assert findings[0].evidence["remainder_policy"] == "quarantine"


def test_findings_name_no_third_party_tool(monkeypatch):
    resolver = StubResolver(
        {**zone("example.com", f"v=DMARC1; p=reject; sp=none; {RUA}"), **host("mail.example.com")}
    )
    text = " ".join(
        f"{f.title} {f.detail} {f.evidence.get('remediation', '')}"
        for f in audit(monkeypatch, resolver, "mail.example.com")
    ).lower()
    for tool in ("dnspython", "checkdmarc", "dig", "nslookup", "mxtoolbox", "zap", "nuclei"):
        assert f" {tool}" not in text
