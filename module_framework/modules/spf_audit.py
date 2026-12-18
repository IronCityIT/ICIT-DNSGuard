"""SPF posture: is the domain's sender policy present, strict, and within the
RFC 7208 lookup budget? Ported from the analyzer's analyze_email_security()."""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from base import Finding, ScanModule

from ._dns import find_txt, host_of, make_resolver, resolution

# Mechanisms that cost a DNS lookup against the RFC 7208 limit of 10. Note that
# "a" and "mx" cost a lookup in their bare form too — counting only "a:"/"mx:"
# (as the previous implementation did) under-reports records that are already
# over budget, which is the failure mode this check exists to catch.
_LOOKUP_MECHANISMS = frozenset({"include", "a", "mx", "ptr", "exists"})
_QUALIFIERS = "+-~?"
_STRENGTHS = {
    "-all": "hard fail",
    "~all": "soft fail",
    "?all": "neutral",
    "+all": "pass all",
    "": "unspecified",
}

#: RFC 7208 section 4.6.4: past this many DNS-querying terms, across the whole
#: include tree, a receiver stops and returns permerror.
LOOKUP_LIMIT = 10

# Hard caps on the work one record can cause, so a hostile or broken policy
# cannot hang a scan. A tree that stays within the lookup limit needs at most
# LOOKUP_LIMIT fetches, so these only ever bite on records that are already
# over budget — the count is then a lower bound, which still proves permerror.
_MAX_FETCHES = 20
_MAX_DEPTH = LOOKUP_LIMIT

#: Fetch the TXT values at a name: (status, values), status as `_dns.resolution`.
FetchTxt = Callable[[str], tuple[str, list[str]]]


def count_lookups(record: str) -> int:
    """DNS lookups an SPF record costs the receiver, per RFC 7208 section 4.6.4."""
    total = 0
    for token in record.split():
        bare = token.lstrip(_QUALIFIERS).lower()
        if bare.startswith("redirect="):
            total += 1
            continue
        mechanism = bare.split(":", 1)[0].split("=", 1)[0]
        if mechanism in _LOOKUP_MECHANISMS:
            total += 1
    return total


def find_all_mechanism(record: str) -> str:
    """The record's effective all-mechanism with its qualifier, or "" if it has none.

    Matched as a whole token: "-all" also occurs inside hostnames such as
    include:spf-all.example.net. The first one wins because evaluation is left to
    right and stops at a match, and a missing qualifier means "+" (RFC 7208
    sections 4.6.2 and 5.1).
    """
    # A record published as several TXT strings is rendered with the inner quotes
    # kept; the strings join with no space (RFC 7208 section 3.3).
    joined = re.sub(r'"\s+"', "", record)
    for term in joined.lower().split():
        if term == "all":
            return "+all"
        if term in _STRENGTHS:
            return term
    return ""


def find_redirect(record: str) -> str:
    """The record's redirect= target, or "" if it has none. Case-insensitive."""
    joined = re.sub(r'"\s+"', "", record)
    for term in joined.split()[1:]:
        if term.lower().startswith("redirect="):
            return term.split("=", 1)[1]
    return ""


def follow_redirects(domain: str, record: str, fetch: FetchTxt) -> tuple[str | None, list[str]]:
    """The all-mechanism that decides mail matching no other term, and the
    redirect targets followed to find it.

    A record with no all-mechanism hands evaluation to its redirect= target (RFC
    7208 section 6.1), so the target's result is this domain's result. "" means
    the policy ends with neither, which leaves unlisted senders neutral. None
    means it cannot be established here: a lookup failed, the name is a macro,
    the target publishes no policy, or the chain loops or runs too long. The last
    three are permanent errors, which the lookup-tree check reports.
    """
    seen = {domain.lower().rstrip(".")}
    chain: list[str] = []
    current = record
    while True:
        qualifier = find_all_mechanism(current)
        target = find_redirect(current)
        if qualifier or not target:
            return qualifier, chain
        name = target.lower().rstrip(".")
        chain.append(name)
        if "%" in name or name in seen or len(chain) > _MAX_DEPTH:
            return None, chain
        seen.add(name)
        status, values = fetch(name)
        policies = [v for v in values if v.lower().startswith("v=spf1")]
        if status != "ok" or not policies:
            return None, chain
        current = policies[0]


def parse_spf(record: str) -> dict[str, Any]:
    """Pure parse of an SPF record. No network access — unit-testable on its own."""
    qualifier = find_all_mechanism(record)
    return {
        "record": record,
        "qualifier": qualifier,
        "strength": _STRENGTHS[qualifier],
        "lookup_count": count_lookups(record),
        "includes": re.findall(r"include:([^\s]+)", record, flags=re.IGNORECASE),
    }


@dataclass
class TreeLookups:
    """What a receiver spends evaluating the whole policy, includes and all."""

    lookups: int = 0
    #: Why the policy is invalid whatever the count — an include loop, or an
    #: include target with no policy. "" when there is no such error.
    error: str = ""
    #: (top-level include or redirect target, lookups it costs including the
    #: term itself), most expensive first.
    contributors: list[tuple[str, int]] = field(default_factory=list)
    #: Targets whose lookup failed or cannot be resolved here (macros). Only the
    #: term that names them is counted, so `lookups` is a lower bound.
    unresolved: list[str] = field(default_factory=list)
    #: A work cap stopped the walk; `lookups` is a lower bound.
    truncated: bool = False

    @property
    def permerror(self) -> bool:
        return bool(self.error) or self.lookups > LOOKUP_LIMIT

    @property
    def lower_bound(self) -> bool:
        return self.truncated or bool(self.unresolved)


def _targets(record: str) -> list[str]:
    """The names a receiver fetches next: include targets in order, then redirect.

    A redirect is ignored when the record has an all-mechanism (RFC 7208 section
    6.1), so a receiver never fetches its target and neither do we.
    """
    found: list[str] = []
    redirect = ""
    has_all = False
    for token in record.split()[1:]:
        bare = token.lstrip(_QUALIFIERS)
        lowered = bare.lower()
        if lowered.startswith("include:"):
            found.append(bare.split(":", 1)[1])
        elif lowered.startswith("redirect="):
            redirect = bare.split("=", 1)[1]
        elif lowered == "all":
            has_all = True
    if redirect and not has_all:
        found.append(redirect)
    return found


class _TreeWalk:
    def __init__(self, fetch: FetchTxt) -> None:
        self.fetch = fetch
        self.fetches = 0
        self.result = TreeLookups()

    def cost(
        self,
        record: str,
        path: tuple[str, ...],
        contributors: list[tuple[str, int]] | None = None,
    ) -> int:
        """Lookups `record` costs, including everything it pulls in."""
        total = count_lookups(record)
        for target in _targets(record):
            below = self.descend(target, path)
            total += below
            if contributors is not None:
                contributors.append((target.lower().rstrip("."), 1 + below))
        return total

    def descend(self, target: str, path: tuple[str, ...]) -> int:
        """Lookups the record at `target` costs. The term naming it is already
        counted by the caller."""
        name = target.lower().rstrip(".")
        result = self.result
        if "%" in name:
            # A macro expands per message; there is no single name to look up.
            result.unresolved.append(name)
            return 0
        if name in path:
            if not result.error:
                chain = " -> ".join((*path, name))
                result.error = f"The policy includes itself in a loop ({chain})."
            return 0
        if len(path) > _MAX_DEPTH or self.fetches >= _MAX_FETCHES:
            result.truncated = True
            return 0
        self.fetches += 1
        status, values = self.fetch(name)
        if status == "error":
            # Unknown, not broken: a timeout says nothing about the record.
            result.unresolved.append(name)
            return 0
        policies = [v for v in values if v.lower().startswith("v=spf1")]
        if not policies:
            # RFC 7208 section 5.2 / 6.1: a target with no policy is permerror.
            if not result.error:
                result.error = f"The policy includes {name}, which publishes no sender policy."
            return 0
        return self.cost(policies[0], (*path, name))


def count_tree_lookups(domain: str, record: str, fetch: FetchTxt) -> TreeLookups:
    """DNS lookups a receiver needs to evaluate `record`, following every include
    and redirect, per RFC 7208 section 4.6.4. Detects include loops and include
    targets with no policy, and caps the work so a hostile record cannot hang a
    scan. `fetch` is the only way it touches DNS.
    """
    walk = _TreeWalk(fetch)
    contributors: list[tuple[str, int]] = []
    walk.result.lookups = walk.cost(record, (domain.lower().rstrip("."),), contributors)
    walk.result.contributors = sorted(contributors, key=lambda c: -c[1])
    return walk.result


def _permerror_finding(
    module: str, host: str, parsed: dict[str, Any], tree: TreeLookups
) -> Finding:
    count = f"at least {tree.lookups}" if tree.lower_bound else str(tree.lookups)
    top = ", ".join(f"{name} ({n})" for name, n in tree.contributors[:3])
    consequence = (
        "Every receiving mail server stops at this and returns a permanent error, so the "
        "domain is treated as having no valid sender policy at all: forged mail is not "
        "rejected on the strength of it, and legitimate mail can fail authentication."
    )
    if tree.error:
        title = "Sender policy has a permanent error"
        detail = (
            f"{tree.error} {consequence} "
            f"Evaluating it takes {count} DNS lookups; the limit is {LOOKUP_LIMIT}."
        )
        remediation = (
            "Fix or remove that include so every include points at a published sender "
            "policy and none leads back to a record already being evaluated."
        )
    else:
        # Same title as the top-level check always used, so a domain that was
        # already flagged keeps one continuous finding rather than a new one.
        title = "Sender policy exceeds its DNS lookup budget"
        detail = (
            f"Checking this sender policy takes {count} DNS lookups once its includes are "
            f"followed; the limit is {LOOKUP_LIMIT}. {consequence}"
        )
        remediation = (
            "Remove senders you no longer use, or replace includes with the address ranges "
            "they publish (and keep them current), until the whole policy needs "
            f"{LOOKUP_LIMIT} lookups or fewer."
        )
    if top:
        detail += f" Largest contributors: {top}."
    return Finding(
        module=module,
        target=host,
        severity="high",
        title=title,
        detail=detail,
        evidence={
            **parsed,
            "spf_result": "permerror",
            "permerror_reason": tree.error or "lookup limit exceeded",
            "lookup_limit": LOOKUP_LIMIT,
            "lookup_count_is_lower_bound": tree.lower_bound,
            "top_contributors": [{"include": n, "lookups": c} for n, c in tree.contributors[:3]],
            "unresolved_includes": tree.unresolved,
            "remediation": remediation,
        },
    )


class SpfAudit(ScanModule):
    name = "spf_audit"
    description = "Checks the domain's sender authorisation policy for presence, strictness and lookup budget."
    target_kinds = ("domain", "hostname", "url")
    groups = ("quick", "standard", "deep", "email")

    def run(self, target: Any, ctx: dict[str, Any]) -> list[Finding]:
        host = host_of(target)
        if not host:
            return []
        res = make_resolver(ctx.get("nameservers"))
        record = find_txt(res, host, "v=spf1")

        if not record:
            return [
                Finding(
                    module=self.name,
                    target=host,
                    severity="high",
                    title="No sender authorisation policy published",
                    detail=(
                        "No SPF record was found. Any mail server on the internet can "
                        "send mail claiming to be this domain, and legitimate mail is "
                        "more likely to be filtered as spam."
                    ),
                    evidence={
                        "record": "",
                        "remediation": "Publish an SPF TXT record naming every service that sends mail for you, ending in -all.",
                    },
                )
            ]

        fetched: dict[str, tuple[str, list[str]]] = {}

        def fetch(name: str) -> tuple[str, list[str]]:
            # The redirect walk and the lookup tree ask for the same names.
            if name not in fetched:
                fetched[name] = resolution(res, name, "TXT")
            return fetched[name]

        parsed = parse_spf(record)
        tree = count_tree_lookups(host, record, fetch)
        if tree.permerror:
            # The whole-tree figure is the one receivers enforce. Within budget the
            # top-level figure stays, so existing grades and reports do not move.
            parsed["lookup_count"] = tree.lookups
        qualifier, redirects = follow_redirects(host, record, fetch)
        via = ""
        if redirects:
            # The redirect target's all-mechanism is this domain's policy.
            via = f" through its redirect to {redirects[-1]}"
            parsed["redirect"] = redirects
            if qualifier is not None:
                parsed["qualifier"] = qualifier
                parsed["strength"] = _STRENGTHS[qualifier]
        findings: list[Finding] = []
        issues: list[str] = []

        if qualifier == "+all":
            findings.append(
                Finding(
                    module=self.name,
                    target=host,
                    severity="critical",
                    title="Sender policy authorises every server on the internet",
                    detail=f"The SPF record's all-mechanism is +all (a bare all means the same){via}, which permits any host to send mail as this domain.",
                    evidence={
                        **parsed,
                        "remediation": "Replace +all (or a bare all) with -all and enumerate your real senders.",
                    },
                )
            )
        elif qualifier == "~all":
            issues.append(f"policy ends in ~all (soft fail){via}")
        elif qualifier == "?all":
            issues.append(
                f"policy ends in ?all (neutral){via}, so mail from servers it does not list "
                "is neither passed nor failed: the policy is open"
            )
        elif qualifier == "":
            issues.append(
                f"policy has no all-mechanism (unspecified){via}, so mail from "
                "servers it does not list is neither passed nor failed: the policy is open"
            )
        elif qualifier is None and not tree.permerror:
            # The redirect target could not be read. Unknown is neither open nor
            # a pass; a permanent error is already reported by the tree check.
            findings.append(
                Finding(
                    module=self.name,
                    target=host,
                    severity="low",
                    title="Sender policy could not be fully evaluated",
                    detail=(
                        "The SPF record has no all-mechanism of its own and defers to "
                        f"{redirects[-1]}, whose policy could not be read during this scan, so "
                        "how mail from unlisted servers is treated is unknown."
                    ),
                    evidence={
                        **parsed,
                        "remediation": f"Confirm {redirects[-1]} publishes an SPF record ending in -all, then re-scan.",
                    },
                )
            )

        if tree.permerror:
            findings.append(_permerror_finding(self.name, host, parsed, tree))
        elif parsed["lookup_count"] > 7:
            issues.append(f"approaching the DNS lookup limit ({parsed['lookup_count']}/10)")

        if issues:
            findings.append(
                Finding(
                    module=self.name,
                    target=host,
                    severity="medium",
                    title="Sender policy is permissive",
                    detail="; ".join(issues),
                    evidence={
                        **parsed,
                        "remediation": "Tighten the policy to -all once you have confirmed every legitimate sender is listed.",
                    },
                )
            )

        if not findings:
            findings.append(
                Finding(
                    module=self.name,
                    target=host,
                    severity="info",
                    title="Sender authorisation policy is enforcing",
                    detail=f"SPF is published and ends in {parsed['qualifier']}{via} with {parsed['lookup_count']} lookups.",
                    evidence=parsed,
                )
            )
        return findings
