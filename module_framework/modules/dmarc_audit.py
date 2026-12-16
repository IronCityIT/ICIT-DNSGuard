"""DMARC posture: published, enforcing, and reporting somewhere a human reads."""

from __future__ import annotations

import ipaddress
import re
from typing import Any

from base import Finding, ScanModule

from ._dns import find_txt, host_of, make_resolver, resolution

POLICIES = ("none", "quarantine", "reject")


def organizational_domain(res: Any, host: str) -> str | None:
    """The domain whose DMARC record governs `host` when it has none of its own.

    RFC 7489 §3.2 finds this with the public suffix list. This repo carries no
    copy, and climbing by label count would reach `co.uk` for
    `mail.example.co.uk`, so the nearest zone apex stands in: for a client's own
    subdomain that is their registrable domain, and the walk stops there, so it
    never climbs to a public suffix above them. A subdomain delegated as a zone
    of its own is treated as its own organization, which errs towards reporting
    a record as missing rather than crediting one that may not apply.

    Returns `host` when there is no parent to inherit from, and None when a
    lookup failed, so the caller can say it could not verify rather than guess.
    """
    labels = host.rstrip(".").split(".")
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass
    # A two-label name has nothing above it but the TLD: no lookup needed.
    if len(labels) <= 2:
        return host
    for cut in range(len(labels) - 1):
        name = ".".join(labels[cut:])
        # An alias cannot sit at an apex, and an SOA lookup would follow it into
        # the destination's zone, so it is asked first (as in dnssec_audit).
        alias, _ = resolution(res, name, "CNAME")
        if alias == "ok":
            continue
        if alias == "error":
            return None
        if alias == "nxdomain":
            # The name does not exist. Climbing on could reach a public suffix
            # above an unregistered domain, so nothing is inherited.
            return host
        soa, _ = resolution(res, name, "SOA")
        if soa == "ok":
            return name
        if soa == "error":
            return None
        if soa == "nxdomain":
            return host
    return host


def parse_dmarc(record: str) -> dict[str, Any]:
    """Pure parse of a DMARC record into its tags."""
    tags: dict[str, str] = {}
    for part in record.split(";"):
        if "=" in part:
            key, _, value = part.partition("=")
            tags[key.strip().lower()] = value.strip()
    policy = tags.get("p", "none").lower()
    return {
        "record": record,
        "policy": policy if policy in POLICIES else "none",
        "subdomain_policy": tags.get("sp", "").lower(),
        "rua": [a.strip() for a in tags.get("rua", "").split(",") if a.strip()],
        "ruf": [a.strip() for a in tags.get("ruf", "").split(",") if a.strip()],
        "pct": int(m.group(1)) if (m := re.match(r"^(\d{1,3})$", tags.get("pct", "100"))) else 100,
    }


class DmarcAudit(ScanModule):
    name = "dmarc_audit"
    description = "Checks whether the domain tells receivers what to do with unauthenticated mail, and whether it is enforced."
    target_kinds = ("domain", "hostname", "url")
    groups = ("quick", "standard", "deep", "email")

    def run(self, target: Any, ctx: dict[str, Any]) -> list[Finding]:
        host = host_of(target)
        if not host:
            return []
        res = make_resolver(ctx.get("nameservers"))
        source = f"_dmarc.{host}"
        record = find_txt(res, source, "v=dmarc1")

        # RFC 7489 §6.6.3: with no record of its own, a name is governed by its
        # organizational domain's record. Findings stay on the scanned host.
        parent = ""
        if not record:
            org = organizational_domain(res, host)
            if org is None:
                return [self._unverified(host, "")]
            if org != host:
                parent = org
                status, values = resolution(res, f"_dmarc.{org}", "TXT")
                if status == "error":
                    return [self._unverified(host, org)]
                record = next((v for v in values if v.lower().startswith("v=dmarc1")), "")
                if record:
                    source = f"_dmarc.{org}"

        if not record:
            searched = f" for {host} or for its parent domain {parent}" if parent else ""
            return [
                Finding(
                    module=self.name,
                    target=host,
                    severity="high",
                    title="No mail authentication policy published",
                    detail=(
                        f"No DMARC record was found{searched}. Nothing tells receiving mail servers what to do "
                        "with mail that fails authentication, and no one receives reports about "
                        "who is sending mail as this domain."
                    ),
                    evidence={
                        "record": "",
                        "remediation": "Publish a DMARC record at _dmarc with p=none and a rua address, then tighten once reports look clean.",
                    },
                )
            ]

        parsed = parse_dmarc(record)
        inherited = source != f"_dmarc.{host}"
        # An inherited record governs this host through sp=, or through p= when
        # sp= is absent or unrecognised. `policy` carries whichever applies, so
        # the report and dashboard show what receivers actually do for this host.
        tag = "p"
        if inherited and parsed["subdomain_policy"] in POLICIES:
            tag = "sp"
            parsed["policy"] = parsed["subdomain_policy"]
        parsed["inherited"] = inherited
        parsed["policy_source"] = source
        policy = f"{tag}={parsed['policy']}"
        origin = f", inherited from the parent domain {parent}" if inherited else ""
        findings: list[Finding] = []

        if parsed["policy"] == "none":
            remediation = "Move to p=quarantine, then p=reject, once reports confirm your legitimate senders pass."
            if inherited:
                remediation = (
                    f"Set sp=quarantine, then sp=reject, on the record at {source}, or publish a "
                    "record for this host, once reports confirm your legitimate senders pass."
                )
            findings.append(
                Finding(
                    module=self.name,
                    target=host,
                    severity="medium",
                    title="Mail authentication policy is monitor-only",
                    detail=f"The policy is {policy}{origin}, so mail that fails authentication is still delivered. Spoofed mail reaches recipients.",
                    evidence={**parsed, "remediation": remediation},
                )
            )
        elif parsed["pct"] < 100:
            findings.append(
                Finding(
                    module=self.name,
                    target=host,
                    severity="low",
                    title="Mail authentication policy is only partially applied",
                    detail=f"The policy{origin} is enforced on {parsed['pct']}% of failing mail; the remainder is delivered.",
                    evidence={
                        **parsed,
                        "remediation": "Raise pct to 100 once the partial rollout looks clean.",
                    },
                )
            )

        if not parsed["rua"]:
            findings.append(
                Finding(
                    module=self.name,
                    target=host,
                    severity="low",
                    title="Mail authentication reports go nowhere",
                    detail="The policy has no rua address, so aggregate reports about spoofing attempts are never delivered.",
                    evidence={
                        **parsed,
                        "remediation": "Add rua=mailto: pointing at a monitored mailbox or reporting service.",
                    },
                )
            )

        if not findings:
            findings.append(
                Finding(
                    module=self.name,
                    target=host,
                    severity="info",
                    title="Mail authentication policy is enforcing",
                    detail=f"DMARC is published with {policy}{origin} at {parsed['pct']}% and reports to {len(parsed['rua'])} address(es).",
                    evidence=parsed,
                )
            )
        return findings

    def _unverified(self, host: str, parent: str) -> Finding:
        """The host has no record and the policy it would inherit is unknown.

        Never a pass: a lookup that did not complete says nothing about whether
        receivers apply a policy, and "missing" would be just as much a guess.
        """
        where = f"its parent domain {parent}" if parent else "its parent domain"
        return Finding(
            module=self.name,
            target=host,
            severity="medium",
            title="Mail authentication policy could not be verified",
            detail=(
                f"{host} publishes no DMARC record of its own, and the lookup of the policy it "
                f"would inherit from {where} did not complete. Whether receivers apply a policy "
                "to mail sent as this name is unconfirmed."
            ),
            evidence={
                "record": "",
                "remediation": "Re-run the scan. If this persists, check that the domain's DNS servers answer reliably.",
            },
        )
