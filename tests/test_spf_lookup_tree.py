"""SPF lookup budget across the whole include tree (RFC 7208 section 4.6.4).

A receiver counts every DNS-querying term it evaluates, including the ones inside
included records, and returns permerror past 10. Grading only the top-level
record told clients who stack several mail vendors that they were covered when
no receiver would accept their policy at all.

No live DNS: every lookup goes through a fake zone.
"""

from __future__ import annotations

from modules import spf_audit
from modules.spf_audit import LOOKUP_LIMIT, count_tree_lookups, parse_spf
from targets import parse_targets

IP_ONLY = ["v=spf1 ip4:192.0.2.1 ip6:2001:db8::1 -all"]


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


def includes(prefix: str, n: int) -> str:
    return " ".join(f"include:{prefix}{i}.example.net" for i in range(n))


def ip_only_targets(prefix: str, n: int) -> dict[str, list[str] | None]:
    return {f"{prefix}{i}.example.net": IP_ONLY for i in range(n)}


# ── the count ────────────────────────────────────────────────────────────────


def test_exactly_ten_lookups_is_within_budget():
    record = f"v=spf1 {includes('s', 10)} -all"
    result = count_tree_lookups("example.com", record, fake_zone(ip_only_targets("s", 10)))
    assert result.lookups == 10
    assert result.error == ""
    assert not result.permerror


def test_eleven_lookups_is_a_permanent_error():
    record = f"v=spf1 {includes('s', 11)} -all"
    result = count_tree_lookups("example.com", record, fake_zone(ip_only_targets("s", 11)))
    assert result.lookups == 11
    assert result.permerror


def test_lookups_inside_nested_includes_count():
    # The top-level record costs 2; the vendors it pulls in cost the other 9.
    zone: dict[str, list[str] | None] = {
        "big.example": ["v=spf1 include:n1.example include:n2.example include:n3.example mx -all"],
        "n1.example": ["v=spf1 a ip4:192.0.2.1 -all"],
        "n2.example": ["v=spf1 a ip4:192.0.2.2 -all"],
        "n3.example": ["v=spf1 a ip4:192.0.2.3 -all"],
        "small.example": ["v=spf1 a mx -all"],
    }
    record = "v=spf1 include:big.example include:small.example -all"
    assert parse_spf(record)["lookup_count"] == 2

    result = count_tree_lookups("example.com", record, fake_zone(zone))

    assert result.lookups == 11
    assert result.permerror
    # Each top-level include carries the cost of everything beneath it.
    assert result.contributors == [("big.example", 8), ("small.example", 3)]


def test_redirect_is_counted_and_followed():
    record = "v=spf1 a mx redirect=_spf.example.com"
    over = {"_spf.example.com": [f"v=spf1 {includes('r', 8)} -all"], **ip_only_targets("r", 8)}
    within = {"_spf.example.com": [f"v=spf1 {includes('r', 7)} -all"], **ip_only_targets("r", 7)}

    assert count_tree_lookups("example.com", record, fake_zone(over)).lookups == 11
    assert count_tree_lookups("example.com", record, fake_zone(within)).lookups == 10


def test_redirect_is_not_followed_when_the_record_has_an_all_mechanism():
    """RFC 7208 section 6.1: redirect is ignored when an all-mechanism is present,
    so a receiver never fetches its target."""
    zone = {"_spf.example.com": [f"v=spf1 {includes('r', 20)} -all"], **ip_only_targets("r", 20)}
    fetch = fake_zone(zone)
    result = count_tree_lookups("example.com", "v=spf1 redirect=_spf.example.com -all", fetch)
    assert fetch.asked == []  # type: ignore[attr-defined]
    assert not result.permerror


def test_ip4_ip6_and_all_cost_nothing():
    record = (
        "v=spf1 ip4:192.0.2.0/24 ip4:198.51.100.7 ip6:2001:db8::/32 "
        f"{includes('s', 10)} ip6:2001:db8:1::1 -all"
    )
    result = count_tree_lookups("example.com", record, fake_zone(ip_only_targets("s", 10)))
    assert result.lookups == 10
    assert not result.permerror


def test_an_include_loop_terminates_and_is_a_permanent_error():
    zone: dict[str, list[str] | None] = {
        "a.example": ["v=spf1 include:b.example -all"],
        "b.example": ["v=spf1 include:a.example -all"],
    }
    fetch = fake_zone(zone)
    result = count_tree_lookups("example.com", "v=spf1 include:a.example -all", fetch)
    assert result.permerror
    assert "loop" in result.error
    assert "a.example -> b.example -> a.example" in result.error
    assert len(fetch.asked) == 2  # type: ignore[attr-defined]


def test_a_record_that_includes_its_own_domain_is_a_loop():
    result = count_tree_lookups("example.com", "v=spf1 include:example.com -all", fake_zone({}))
    assert result.permerror
    assert "loop" in result.error


def test_a_missing_include_target_is_a_permanent_error():
    result = count_tree_lookups(
        "example.com", "v=spf1 include:gone.example -all", fake_zone({"gone.example": []})
    )
    assert result.permerror
    assert "gone.example" in result.error

    # NXDOMAIN, and a name that answers TXT but publishes no sender policy, are
    # the same thing to a receiver: the include has nothing to evaluate.
    nx = count_tree_lookups("example.com", "v=spf1 include:nx.example -all", fake_zone({}))
    assert nx.permerror
    not_spf = count_tree_lookups(
        "example.com",
        "v=spf1 include:txt.example -all",
        fake_zone({"txt.example": ["google-site-verification=abc"]}),
    )
    assert not_spf.permerror


def test_a_lookup_that_failed_is_unknown_not_a_permanent_error():
    """A timeout says nothing about the record. Reporting it as permerror would
    tell a client their mail is broken because our resolver had a bad moment."""
    result = count_tree_lookups(
        "example.com", "v=spf1 include:flaky.example -all", fake_zone({"flaky.example": None})
    )
    assert result.lookups == 1
    assert result.error == ""
    assert not result.permerror
    assert result.unresolved == ["flaky.example"]


def test_a_hostile_chain_is_capped_and_still_reported():
    # Every record includes the next, 500 deep: no loop, just endless work.
    zone: dict[str, list[str] | None] = {
        f"d{i}.example": [f"v=spf1 include:d{i + 1}.example -all"] for i in range(500)
    }
    fetch = fake_zone(zone)
    result = count_tree_lookups("example.com", "v=spf1 include:d0.example -all", fetch)
    assert len(fetch.asked) <= 25  # type: ignore[attr-defined]
    assert result.lookups > LOOKUP_LIMIT
    assert result.permerror
    assert result.truncated


def test_a_hostile_wide_record_is_capped():
    record = f"v=spf1 {includes('w', 400)} -all"
    fetch = fake_zone(ip_only_targets("w", 400))
    result = count_tree_lookups("example.com", record, fetch)
    assert len(fetch.asked) <= 25  # type: ignore[attr-defined]
    assert result.lookups >= 400
    assert result.permerror


# ── what the client sees ─────────────────────────────────────────────────────


def run_module(monkeypatch, record: str, zone: dict[str, list[str] | None]):
    monkeypatch.setattr(spf_audit, "find_txt", lambda *a, **k: record)
    monkeypatch.setattr(spf_audit, "make_resolver", lambda *a, **k: object())
    fetch = fake_zone(zone)
    monkeypatch.setattr(spf_audit, "resolution", lambda _res, name, _rtype="A": fetch(name))
    return spf_audit.SpfAudit().run(parse_targets(["example.com"])[0], {})


# 2 at the top, 7 inside the mail suite, 2 inside the CRM: 11.
NESTED_11: dict[str, list[str] | None] = {
    "m365.example": [f"v=spf1 {includes('m', 7)} -all"],
    "crm.example": ["v=spf1 include:crm-eu.example a -all"],
    "crm-eu.example": IP_ONLY,
    **ip_only_targets("m", 7),
}
NESTED_11_RECORD = "v=spf1 include:m365.example include:crm.example -all"


def test_a_domain_over_budget_through_its_includes_gets_a_permanent_error(monkeypatch):
    findings = run_module(monkeypatch, NESTED_11_RECORD, NESTED_11)

    assert [f.severity for f in findings] == ["high"]
    finding = findings[0]
    assert "lookup budget" in finding.title
    assert "11 DNS lookups" in finding.detail
    assert "permanent error" in finding.detail
    assert "no valid sender policy" in finding.detail
    assert "m365.example (8), crm.example (3)" in finding.detail
    assert finding.evidence["spf_result"] == "permerror"
    assert finding.evidence["lookup_count"] == 11
    assert finding.evidence["top_contributors"][0] == {"include": "m365.example", "lookups": 8}
    # The positive is gone: a policy no receiver will evaluate is not enforcing.
    assert not any("enforcing" in f.title for f in findings)


def test_an_include_loop_overrides_the_enforcing_positive(monkeypatch):
    zone: dict[str, list[str] | None] = {"loop.example": ["v=spf1 include:example.com -all"]}
    findings = run_module(monkeypatch, "v=spf1 include:loop.example -all", zone)
    assert [f.severity for f in findings] == ["high"]
    assert "permanent error" in findings[0].title
    assert "loop" in findings[0].detail
    assert findings[0].evidence["spf_result"] == "permerror"


def test_a_missing_include_target_is_reported(monkeypatch):
    findings = run_module(monkeypatch, "v=spf1 include:gone.example -all", {})
    assert [f.severity for f in findings] == ["high"]
    assert "gone.example" in findings[0].detail


def test_within_budget_output_is_unchanged(monkeypatch):
    """At 10 or fewer, the grade is exactly what grading the top-level record gave."""
    zone: dict[str, list[str] | None] = {
        "m365.example": [f"v=spf1 {includes('m', 6)} -all"],
        "crm.example": ["v=spf1 a -all"],
        **ip_only_targets("m", 6),
    }
    record = "v=spf1 include:m365.example include:crm.example -all"
    walked = run_module(monkeypatch, record, zone)

    # The same record when no include can be looked up at all: the old behaviour.
    unwalked = run_module(monkeypatch, record, dict.fromkeys(zone))

    assert [f.to_dict() for f in walked] == [f.to_dict() for f in unwalked]
    assert [f.title for f in walked] == ["Sender authorisation policy is enforcing"]
    assert walked[0].evidence == parse_spf(record)
