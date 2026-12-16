"""Module behaviour, exercised without touching the network.

Each module's decision logic is separated from its lookups, so the tests drive
the logic directly (pure parsers, pure audits) or stub the one lookup helper the
module imported. Nothing here resolves a real name.
"""

from __future__ import annotations

import pytest
from modules import dmarc_audit, dns_records, dnssec_audit, spf_audit, subdomain_discovery
from modules._dns import host_of
from modules.dmarc_audit import parse_dmarc
from modules.dns_records import audit_zone, classify_txt
from modules.spf_audit import parse_spf
from targets import parse_targets


def one(value: str):
    return parse_targets([value])[0]


def severities(findings):
    return sorted({f.severity for f in findings})


def titles(findings):
    return [f.title for f in findings]


# ── host_of ──────────────────────────────────────────────────────────────────


def test_host_of_extracts_the_name_from_every_target_shape():
    assert host_of(one("Example.com")) == "example.com"
    assert host_of(one("https://App.Example.com/path?q=1")) == "app.example.com"
    assert host_of(one("fileserver")) == "fileserver"


# ── SPF ──────────────────────────────────────────────────────────────────────


def test_parse_spf_reads_qualifier_lookups_and_includes():
    parsed = parse_spf("v=spf1 include:_spf.google.com include:sendgrid.net mx -all")
    assert parsed["qualifier"] == "-all"
    assert parsed["strength"] == "hard fail"
    assert parsed["lookup_count"] == 3
    assert parsed["includes"] == ["_spf.google.com", "sendgrid.net"]


def test_parse_spf_handles_a_record_with_no_all_mechanism():
    parsed = parse_spf("v=spf1 ip4:192.0.2.0/24")
    assert parsed["qualifier"] == ""
    assert parsed["strength"] == "unspecified"
    assert parsed["lookup_count"] == 0


def test_bare_a_and_mx_mechanisms_count_toward_the_lookup_budget():
    """The previous implementation only matched "a:"/"mx:", so a record using the
    bare forms was reported as cheaper than it is."""
    assert parse_spf("v=spf1 a mx -all")["lookup_count"] == 2
    assert parse_spf("v=spf1 ~a ?mx +include:x.example -all")["lookup_count"] == 3
    assert parse_spf("v=spf1 redirect=_spf.example.com")["lookup_count"] == 1
    assert parse_spf("v=spf1 ip4:192.0.2.1 ip6:2001:db8::1 -all")["lookup_count"] == 0


def test_spf_missing_record_is_high(monkeypatch):
    monkeypatch.setattr(spf_audit, "find_txt", lambda *a, **k: "")
    monkeypatch.setattr(spf_audit, "make_resolver", lambda *a, **k: object())
    findings = spf_audit.SpfAudit().run(one("example.com"), {})
    assert severities(findings) == ["high"]
    assert "No sender authorisation policy" in findings[0].title


def test_spf_pass_all_is_critical(monkeypatch):
    monkeypatch.setattr(spf_audit, "find_txt", lambda *a, **k: "v=spf1 +all")
    monkeypatch.setattr(spf_audit, "make_resolver", lambda *a, **k: object())
    findings = spf_audit.SpfAudit().run(one("example.com"), {})
    assert "critical" in severities(findings)


def test_spf_over_lookup_budget_is_high(monkeypatch):
    record = "v=spf1 " + " ".join(f"include:s{i}.example.net" for i in range(12)) + " -all"
    monkeypatch.setattr(spf_audit, "find_txt", lambda *a, **k: record)
    monkeypatch.setattr(spf_audit, "make_resolver", lambda *a, **k: object())
    findings = spf_audit.SpfAudit().run(one("example.com"), {})
    assert any("lookup budget" in t for t in titles(findings))
    assert "high" in severities(findings)


def test_spf_strict_record_reports_info_only(monkeypatch):
    monkeypatch.setattr(
        spf_audit, "find_txt", lambda *a, **k: "v=spf1 include:_spf.google.com -all"
    )
    monkeypatch.setattr(spf_audit, "make_resolver", lambda *a, **k: object())
    findings = spf_audit.SpfAudit().run(one("example.com"), {})
    assert severities(findings) == ["info"]


@pytest.mark.parametrize(
    ("record", "qualifier", "strength"),
    [
        # "-all" inside a hostname is not a policy: each of these was read as hard fail.
        ("v=spf1 include:spf-all.example.net +all", "+all", "pass all"),
        ("v=spf1 include:spf-all.example.net ?all", "?all", "neutral"),
        ("v=spf1 include:spf-all.example.net ~all", "~all", "soft fail"),
        ("v=spf1 include:spf-all.example.net", "", "unspecified"),
        # No qualifier means "+" (RFC 7208 section 4.6.2).
        ("v=spf1 ip4:192.0.2.1 all", "+all", "pass all"),
        ("v=spf1 ip4:192.0.2.1 ALL", "+all", "pass all"),
        ("v=spf1 mx -ALL", "-all", "hard fail"),
        # Evaluated left to right; everything after the first match is ignored.
        ("v=spf1 +all -all", "+all", "pass all"),
        ("v=spf1 -all +all", "-all", "hard fail"),
        ("v=spf1 all:example.net allow.example.net", "", "unspecified"),
    ],
)
def test_parse_spf_reads_the_all_mechanism_by_token(record, qualifier, strength):
    parsed = parse_spf(record)
    assert parsed["qualifier"] == qualifier
    assert parsed["strength"] == strength


@pytest.mark.parametrize(
    ("record", "qualifier"),
    [
        # A record published as several TXT strings keeps the inner quotes when the
        # resolver renders it. The strings join with no space (RFC 7208 section 3.3).
        ('v=spf1 mx " "-all', "-all"),
        ('v=spf1 mx " "+all', "+all"),
        ('v=spf1 mx" " -all', "-all"),
        ('v=spf1 mx -a" "ll', "-all"),
        ('v=spf1 include:spf" "-all.example.net +all', "+all"),
    ],
)
def test_parse_spf_reads_the_policy_of_a_record_split_across_strings(record, qualifier):
    assert parse_spf(record)["qualifier"] == qualifier


@pytest.mark.parametrize(
    "record",
    [
        "v=spf1 include:spf-all.example.net +all",
        "v=spf1 ip4:192.0.2.1 all",
        "v=spf1 +all -all",
    ],
)
def test_spf_open_record_is_critical_and_never_enforcing(monkeypatch, record):
    monkeypatch.setattr(spf_audit, "find_txt", lambda *a, **k: record)
    monkeypatch.setattr(spf_audit, "make_resolver", lambda *a, **k: object())
    findings = spf_audit.SpfAudit().run(one("example.com"), {})
    assert severities(findings) == ["critical"]
    assert not any("is enforcing" in t for t in titles(findings))
    # The record need not literally end in "+all", so the text must not say it does.
    assert "ends in" not in findings[0].detail


@pytest.mark.parametrize(
    ("record", "enforcing"),
    [
        ("v=spf1 include:x +all", False),
        ("v=spf1 ?all", False),
        ("v=spf1 include:x", False),
        ("v=spf1 -all", True),
        # The same verdicts when an include names a host containing "-all", which
        # the substring match read as a hard-fail policy and reported as enforcing.
        ("v=spf1 include:spf-all.example.net +all", False),
        ("v=spf1 include:spf-all.example.net ?all", False),
        ("v=spf1 include:spf-all.example.net", False),
        ("v=spf1 include:spf-all.example.net -all", True),
    ],
)
def test_spf_only_a_hard_fail_policy_is_reported_as_enforcing(monkeypatch, record, enforcing):
    monkeypatch.setattr(spf_audit, "find_txt", lambda *a, **k: record)
    monkeypatch.setattr(spf_audit, "make_resolver", lambda *a, **k: object())
    findings = spf_audit.SpfAudit().run(one("example.com"), {})
    reported_enforcing = "Sender authorisation policy is enforcing" in titles(findings)
    assert reported_enforcing is enforcing
    assert (severities(findings) == ["info"]) is enforcing


def test_spf_neutral_record_naming_an_all_like_host_is_medium(monkeypatch):
    record = "v=spf1 include:spf-all.example.net ?all"
    monkeypatch.setattr(spf_audit, "find_txt", lambda *a, **k: record)
    monkeypatch.setattr(spf_audit, "make_resolver", lambda *a, **k: object())
    findings = spf_audit.SpfAudit().run(one("example.com"), {})
    assert severities(findings) == ["medium"]
    assert "?all (neutral)" in findings[0].detail


# ── DMARC ────────────────────────────────────────────────────────────────────


def test_parse_dmarc_reads_every_tag_it_acts_on():
    parsed = parse_dmarc(
        "v=DMARC1; p=reject; sp=quarantine; pct=50; rua=mailto:a@x.com,mailto:b@x.com"
    )
    assert parsed["policy"] == "reject"
    assert parsed["subdomain_policy"] == "quarantine"
    assert parsed["pct"] == 50
    assert parsed["rua"] == ["mailto:a@x.com", "mailto:b@x.com"]


def test_parse_dmarc_defaults_an_unknown_policy_to_none():
    assert parse_dmarc("v=DMARC1; p=bogus")["policy"] == "none"


def test_dmarc_missing_is_high(monkeypatch):
    monkeypatch.setattr(dmarc_audit, "matching_txt", lambda *a, **k: [])
    monkeypatch.setattr(dmarc_audit, "make_resolver", lambda *a, **k: object())
    findings = dmarc_audit.DmarcAudit().run(one("example.com"), {})
    assert severities(findings) == ["high"]


def test_dmarc_monitor_only_and_no_reporting_raises_both(monkeypatch):
    monkeypatch.setattr(dmarc_audit, "matching_txt", lambda *a, **k: ["v=DMARC1; p=none"])
    monkeypatch.setattr(dmarc_audit, "make_resolver", lambda *a, **k: object())
    findings = dmarc_audit.DmarcAudit().run(one("example.com"), {})
    assert set(titles(findings)) == {
        "Mail authentication policy is monitor-only",
        "Mail authentication reports go nowhere",
    }


def test_dmarc_partial_rollout_is_flagged(monkeypatch):
    monkeypatch.setattr(
        dmarc_audit,
        "matching_txt",
        lambda *a, **k: ["v=DMARC1; p=reject; pct=25; rua=mailto:a@x.com"],
    )
    monkeypatch.setattr(dmarc_audit, "make_resolver", lambda *a, **k: object())
    findings = dmarc_audit.DmarcAudit().run(one("example.com"), {})
    assert any("partially applied" in t for t in titles(findings))


# ── DMARC external report authorization (RFC 7489 §7.1) ─────────────────────


def run_dmarc(monkeypatch, record, answers=None, target="example.com"):
    """Run the DMARC module with `record` published and the authorization lookups
    answered from `answers` (name -> (status, values)). A lookup for a name not
    in `answers` fails the test: it proves no external check was made."""
    answers = answers or {}
    asked = []

    def fake_resolution(_res, name, rtype="A"):
        asked.append(name)
        assert rtype == "TXT"
        if name not in answers:
            raise AssertionError(f"unexpected authorization lookup for {name}")
        return answers[name]

    monkeypatch.setattr(dmarc_audit, "matching_txt", lambda *a, **k: [record] if record else [])
    monkeypatch.setattr(dmarc_audit, "make_resolver", lambda *a, **k: object())
    monkeypatch.setattr(dmarc_audit, "resolution", fake_resolution)
    return dmarc_audit.DmarcAudit().run(one(target), {}), asked


ENFORCING = "Mail authentication policy is enforcing"
UNDELIVERED = "Aggregate mail authentication reports will not be delivered"
FORENSIC_UNDELIVERED = "Failure reports will not be delivered"
UNVERIFIED = "Could not verify that an outside report mailbox accepts reports"


def test_dmarc_reports_to_own_domain_need_no_authorization(monkeypatch):
    findings, asked = run_dmarc(monkeypatch, "v=DMARC1; p=reject; rua=mailto:d@example.com")
    assert asked == []
    assert titles(findings) == [ENFORCING]


def test_dmarc_reports_to_a_subdomain_of_the_same_domain_need_no_authorization(monkeypatch):
    findings, asked = run_dmarc(monkeypatch, "v=DMARC1; p=reject; rua=mailto:d@mail.example.com")
    assert asked == []
    assert titles(findings) == [ENFORCING]


def test_dmarc_reports_to_an_authorized_outside_domain_are_healthy(monkeypatch):
    findings, asked = run_dmarc(
        monkeypatch,
        "v=DMARC1; p=reject; rua=mailto:d@reports.vendor.net",
        {"example.com._report._dmarc.reports.vendor.net": ("ok", ["v=DMARC1"])},
    )
    assert asked == ["example.com._report._dmarc.reports.vendor.net"]
    assert titles(findings) == [ENFORCING]


@pytest.mark.parametrize("status", ["nxdomain", "nodata"])
def test_dmarc_reports_to_an_unauthorized_outside_domain_are_not_delivered(monkeypatch, status):
    findings, _ = run_dmarc(
        monkeypatch,
        "v=DMARC1; p=reject; rua=mailto:d@reports.vendor.net",
        {"example.com._report._dmarc.reports.vendor.net": (status, [])},
    )
    assert ENFORCING not in titles(findings)
    [finding] = findings
    assert finding.title == UNDELIVERED
    assert finding.severity == "low"
    assert "will not be delivered" in finding.detail
    assert "mailto:d@reports.vendor.net" in finding.detail
    assert finding.evidence["destination"] == "mailto:d@reports.vendor.net"
    assert (
        finding.evidence["authorization_record"] == "example.com._report._dmarc.reports.vendor.net"
    )


def test_dmarc_authorization_record_must_start_with_the_dmarc_version(monkeypatch):
    findings, _ = run_dmarc(
        monkeypatch,
        "v=DMARC1; p=reject; rua=mailto:d@vendor.net",
        {"example.com._report._dmarc.vendor.net": ("ok", ["some-other-verification=abc"])},
    )
    assert titles(findings) == [UNDELIVERED]


def test_dmarc_flags_only_the_unauthorized_one_of_several_destinations(monkeypatch):
    findings, _ = run_dmarc(
        monkeypatch,
        "v=DMARC1; p=reject; rua=mailto:a@good.net,mailto:b@bad.net",
        {
            "example.com._report._dmarc.good.net": ("ok", ["v=DMARC1;"]),
            "example.com._report._dmarc.bad.net": ("nxdomain", []),
        },
    )
    [finding] = findings
    assert finding.title == UNDELIVERED
    assert finding.evidence["destination"] == "mailto:b@bad.net"
    assert "good.net" not in finding.detail


def test_dmarc_failure_report_destinations_are_checked_too(monkeypatch):
    findings, _ = run_dmarc(
        monkeypatch,
        "v=DMARC1; p=reject; rua=mailto:d@example.com; ruf=mailto:f@forensics.vendor.net",
        {"example.com._report._dmarc.forensics.vendor.net": ("nxdomain", [])},
    )
    assert titles(findings) == [FORENSIC_UNDELIVERED]
    assert findings[0].evidence["destination"] == "mailto:f@forensics.vendor.net"


def test_dmarc_size_limit_suffix_does_not_change_the_destination_domain(monkeypatch):
    """RFC 7489 §6.2 lets a URI carry a size limit: mailto:d@vendor.net!10m."""
    findings, asked = run_dmarc(
        monkeypatch,
        "v=DMARC1; p=reject; rua=mailto:d@vendor.net!10m",
        {"example.com._report._dmarc.vendor.net": ("ok", ["v=DMARC1"])},
    )
    assert asked == ["example.com._report._dmarc.vendor.net"]
    assert titles(findings) == [ENFORCING]


def test_dmarc_authorization_lookup_error_is_could_not_verify(monkeypatch):
    findings, _ = run_dmarc(
        monkeypatch,
        "v=DMARC1; p=reject; rua=mailto:d@vendor.net",
        {"example.com._report._dmarc.vendor.net": ("error", [])},
    )
    assert ENFORCING not in titles(findings)
    [finding] = findings
    assert finding.title == UNVERIFIED
    # Not "info": the report treats info findings as good news and hides them
    # from the client's issue list, and this is not good news.
    assert finding.severity == "low"
    assert "will not be delivered" not in finding.title


def test_dmarc_authorization_lookup_that_raises_is_could_not_verify(monkeypatch):
    """The real lookup helper, against a resolver that blows up: no crash."""

    class BrokenResolver:
        def resolve(self, *_a, **_k):
            raise TimeoutError("lifetime expired")

    monkeypatch.setattr(
        dmarc_audit,
        "matching_txt",
        lambda *a, **k: ["v=DMARC1; p=reject; rua=mailto:d@vendor.net"],
    )
    monkeypatch.setattr(dmarc_audit, "make_resolver", lambda *a, **k: BrokenResolver())
    findings = dmarc_audit.DmarcAudit().run(one("example.com"), {})
    assert titles(findings) == [UNVERIFIED]


# ── DNSSEC ───────────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("dnskey", "ds", "severity", "fragment"),
    [
        ([], [], "low", "not signed"),
        (["key"], [], "medium", "not trusted"),
        (["key"], ["ds"], "info", "signed and trusted"),
    ],
)
def test_dnssec_states(monkeypatch, dnskey, ds, severity, fragment):
    monkeypatch.setattr(dnssec_audit, "make_resolver", lambda *a, **k: object())
    monkeypatch.setattr(
        dnssec_audit, "query", lambda _res, _name, rtype: dnskey if rtype == "DNSKEY" else ds
    )
    findings = dnssec_audit.DnssecAudit().run(one("example.com"), {})
    assert findings[0].severity == severity
    assert fragment in findings[0].title


# ── Zone audit ───────────────────────────────────────────────────────────────


def rec(rtype, value="v", ttl=3600):
    return {"name": "example.com", "type": rtype, "value": value, "ttl": ttl, "purpose": ""}


def test_empty_zone_is_a_single_high_finding():
    findings = audit_zone("dns_records", "example.com", [])
    assert len(findings) == 1
    assert findings[0].severity == "high"


def test_zone_without_address_records_is_flagged():
    findings = audit_zone("dns_records", "example.com", [rec("NS"), rec("NS"), rec("CAA")])
    assert any("does not resolve to an address" in t for t in titles(findings))


def test_single_nameserver_is_a_single_point_of_failure():
    findings = audit_zone("dns_records", "example.com", [rec("A"), rec("NS")])
    assert any("Single point of failure" in t for t in titles(findings))


def test_two_nameservers_are_not_flagged():
    findings = audit_zone("dns_records", "example.com", [rec("A"), rec("NS"), rec("NS")])
    assert not any("Single point of failure" in t for t in titles(findings))


def test_missing_caa_is_low():
    findings = audit_zone("dns_records", "example.com", [rec("A"), rec("NS"), rec("NS")])
    caa = [f for f in findings if "certificate authority" in f.title.lower()]
    assert len(caa) == 1
    assert caa[0].severity == "low"


def test_long_ttl_blocks_fast_failover():
    findings = audit_zone(
        "dns_records", "example.com", [rec("A", ttl=86400), rec("NS"), rec("NS"), rec("CAA")]
    )
    assert any("cannot be re-pointed quickly" in t for t in titles(findings))


def test_very_short_ttl_is_informational():
    findings = audit_zone(
        "dns_records", "example.com", [rec("A", ttl=30), rec("NS"), rec("NS"), rec("CAA")]
    )
    assert any("Very short record lifetime" in t for t in titles(findings))


def test_txt_records_are_classified_for_the_client_report():
    assert classify_txt("v=spf1 -all").startswith("Sender authorisation")
    assert classify_txt("v=DMARC1; p=none").startswith("Mail authentication")
    assert classify_txt("v=DKIM1; k=rsa").startswith("Mail signing")
    assert classify_txt("google-site-verification=abc") == "Text record"


def test_dns_records_module_reports_the_inventory(monkeypatch):
    collected = [rec("A"), rec("NS"), rec("NS"), rec("CAA")]
    monkeypatch.setattr(dns_records.DnsRecords, "collect", lambda self, host, ctx: collected)
    findings = dns_records.DnsRecords().run(one("example.com"), {})
    inventory = [f for f in findings if f.title == "Zone inventory collected"]
    assert len(inventory) == 1
    assert inventory[0].evidence["records"] == collected


# ── Subdomain discovery ──────────────────────────────────────────────────────


def test_a_dangling_alias_is_reported_once_by_the_module_that_verifies_it(monkeypatch):
    """`alias_takeover` follows an alias to its destination and says whether it
    is claimable and by whom. This module could only hedge — "if the destination
    is a de-provisioned hosting account" — so emitting both put one host in a
    client's report twice, at two severities, with the weaker wording
    undermining the stronger.

    The host stays in the inventory; only the duplicate finding is gone."""
    monkeypatch.setattr(subdomain_discovery, "make_resolver", lambda *a, **k: object())
    monkeypatch.setattr(
        subdomain_discovery, "_crtsh_names", lambda *a, **k: ({"old.example.com"}, "ok")
    )

    def fake_query(_res, name, rtype):
        if name == "old.example.com" and rtype == "CNAME":
            return ["deprovisioned.hosting.example.net."]
        if name == "www.example.com" and rtype == "A":
            return ["192.0.2.1"]
        return []

    monkeypatch.setattr(subdomain_discovery, "query", fake_query)
    findings = subdomain_discovery.SubdomainDiscovery().run(one("example.com"), {})

    assert not [f for f in findings if "do not resolve" in f.title]
    inventory = next(f for f in findings if f.title == "Public host inventory collected")
    assert "old.example.com" in {h["host"] for h in inventory.evidence["hosts"]}


def test_the_two_surface_modules_always_run_together():
    """Removing the duplicate is only safe while `alias_takeover` runs wherever
    `subdomain_discovery` does. If the groups ever diverge, dangling aliases
    would stop being reported at all in the group that lost it."""
    import registry

    modules = registry.discover()
    discovery = set(modules["subdomain_discovery"].groups)
    takeover = set(modules["alias_takeover"].groups)
    assert discovery <= takeover, (
        f"groups where dangling aliases go unreported: {discovery - takeover}"
    )


def test_sensitive_hostnames_are_flagged(monkeypatch):
    monkeypatch.setattr(subdomain_discovery, "make_resolver", lambda *a, **k: object())
    monkeypatch.setattr(subdomain_discovery, "_crtsh_names", lambda *a, **k: (set(), "ok"))

    def fake_query(_res, name, rtype):
        if rtype == "A" and name in ("admin.example.com", "staging.example.com"):
            return ["192.0.2.9"]
        return []

    monkeypatch.setattr(subdomain_discovery, "query", fake_query)
    findings = subdomain_discovery.SubdomainDiscovery().run(one("example.com"), {})
    sensitive = [f for f in findings if "Internal-sounding" in f.title]
    assert len(sensitive) == 1
    assert {h["host"] for h in sensitive[0].evidence["hosts"]} == {
        "admin.example.com",
        "staging.example.com",
    }


def test_certificate_transparency_can_be_switched_off(monkeypatch):
    monkeypatch.setattr(subdomain_discovery, "make_resolver", lambda *a, **k: object())
    called = []
    monkeypatch.setattr(
        subdomain_discovery, "_crtsh_names", lambda *a, **k: (called.append(1) or set(), "ok")
    )
    monkeypatch.setattr(subdomain_discovery, "query", lambda *a, **k: [])
    subdomain_discovery.SubdomainDiscovery().run(
        one("example.com"), {"use_certificate_transparency": False}
    )
    assert called == []


# ── Reputation ───────────────────────────────────────────────────────────────


class FakeResponse:
    def __init__(self, payload, status_code=200):
        self._payload = payload
        self.status_code = status_code

    def json(self):
        return self._payload


class FakeSession:
    """Returns a canned response per URL fragment, or raises for one."""

    def __init__(self, routes):
        self.routes = routes
        self.calls = []

    def get(self, url, **kwargs):
        self.calls.append(url)
        for fragment, response in self.routes.items():
            if fragment in url:
                if isinstance(response, Exception):
                    raise response
                return response
        raise AssertionError(f"unexpected request to {url}")


def vt_stats(malicious):
    return {
        "data": {"attributes": {"last_analysis_stats": {"malicious": malicious, "harmless": 60}}}
    }


def test_reputation_without_a_provider_says_unchecked_not_clean(monkeypatch):
    from modules import reputation_lookup

    findings = reputation_lookup.ReputationLookup().run(one("example.com"), {"reputation_keys": {}})
    assert len(findings) == 1
    assert "not consulted" in findings[0].title
    assert findings[0].evidence["consulted"] is False


def test_reputation_flags_a_bad_address(monkeypatch):
    from modules import reputation_lookup

    monkeypatch.setattr(reputation_lookup, "make_resolver", lambda *a, **k: object())
    monkeypatch.setattr(reputation_lookup, "query", lambda *a, **k: ["192.0.2.66"])
    session = FakeSession(
        {
            "/domains/": FakeResponse(vt_stats(0)),
            "/ip_addresses/": FakeResponse(vt_stats(12)),
            "abuseipdb": FakeResponse({"data": {"abuseConfidenceScore": 95, "totalReports": 40}}),
        }
    )
    findings = reputation_lookup.ReputationLookup().run(
        one("example.com"),
        {"http": session, "reputation_keys": {"virustotal": "k1", "abuseipdb": "k2"}},
    )
    flagged = [f for f in findings if "negative reputation" in f.title]
    assert len(flagged) == 1
    assert flagged[0].severity == "high"
    providers = {v["provider"] for v in flagged[0].evidence["verdicts"]}
    assert providers == {"virustotal", "abuseipdb"}


def test_a_clean_lookup_raises_nothing(monkeypatch):
    from modules import reputation_lookup

    monkeypatch.setattr(reputation_lookup, "make_resolver", lambda *a, **k: object())
    monkeypatch.setattr(reputation_lookup, "query", lambda *a, **k: ["192.0.2.1"])
    session = FakeSession(
        {
            "/domains/": FakeResponse(vt_stats(0)),
            "/ip_addresses/": FakeResponse(vt_stats(0)),
        }
    )
    findings = reputation_lookup.ReputationLookup().run(
        one("example.com"), {"http": session, "reputation_keys": {"virustotal": "k1"}}
    )
    assert severities(findings) == ["info"]
    assert all("negative" not in f.title for f in findings)


def test_a_provider_outage_is_reported_as_partial_not_clean(monkeypatch):
    """Absence of a verdict must never read as a clean verdict."""
    from modules import reputation_lookup

    monkeypatch.setattr(reputation_lookup, "make_resolver", lambda *a, **k: object())
    monkeypatch.setattr(reputation_lookup, "query", lambda *a, **k: ["192.0.2.1"])
    session = FakeSession(
        {
            "/domains/": FakeResponse({}, status_code=429),
            "/ip_addresses/": ConnectionError("provider unreachable"),
        }
    )
    findings = reputation_lookup.ReputationLookup().run(
        one("example.com"), {"http": session, "reputation_keys": {"virustotal": "k1"}}
    )
    partial = [f for f in findings if "could not be consulted" in f.title]
    assert len(partial) == 1
    assert partial[0].evidence["unavailable"] == ["virustotal"]
    assert partial[0].evidence["consulted"] == 0


def test_no_api_key_ever_reaches_a_finding(monkeypatch):
    import json

    from modules import reputation_lookup

    monkeypatch.setattr(reputation_lookup, "make_resolver", lambda *a, **k: object())
    monkeypatch.setattr(reputation_lookup, "query", lambda *a, **k: ["192.0.2.1"])
    session = FakeSession(
        {
            "/domains/": FakeResponse(vt_stats(0)),
            "/ip_addresses/": FakeResponse(vt_stats(0)),
        }
    )
    findings = reputation_lookup.ReputationLookup().run(
        one("example.com"),
        {"http": session, "reputation_keys": {"virustotal": "super-secret-key"}},
    )
    serialised = json.dumps([f.to_dict() for f in findings])
    assert "super-secret-key" not in serialised
