"""DMARC posture: published, enforcing, and reporting somewhere a human reads."""

from __future__ import annotations

import re
from typing import Any

from base import Finding, ScanModule

from ._dns import find_txt, host_of, make_resolver, matching_txt

POLICIES = ("none", "quarantine", "reject")


def parse_dmarc(record: str) -> dict[str, Any]:
    """Pure parse of a DMARC record into its tags."""
    tags: dict[str, str] = {}
    for part in record.split(";"):
        if "=" in part:
            key, _, value = part.partition("=")
            tags[key.strip().lower()] = value.strip()
    policy = tags.get("p", "none").lower()
    # A malformed pct is read like a malformed p: as the weakest value (covering
    # no mail), never as the default that would let the scan call it enforcing.
    raw_pct = tags.get("pct", "100")
    pct_valid = bool(re.fullmatch(r"[0-9]{1,3}", raw_pct)) and int(raw_pct) <= 100
    return {
        "record": record,
        "policy": policy if policy in POLICIES else "none",
        "subdomain_policy": tags.get("sp", "").lower(),
        "rua": [a.strip() for a in tags.get("rua", "").split(",") if a.strip()],
        "ruf": [a.strip() for a in tags.get("ruf", "").split(",") if a.strip()],
        "pct": int(raw_pct) if pct_valid else 0,
        "pct_valid": pct_valid,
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
        record = find_txt(res, f"_dmarc.{host}", "v=dmarc1")

        # RFC 7489 6.6.3: more than one v=DMARC1 record means DMARC processing
        # does not apply, so the domain has no policy at all — not p=reject.
        records = matching_txt(res, f"_dmarc.{host}", "v=dmarc1")
        if len(records) > 1:
            return [
                Finding(
                    module=self.name,
                    target=host,
                    severity="high",
                    title="Multiple DMARC records: DMARC is not applied",
                    detail=(
                        f"This domain publishes {len(records)} DMARC records. The standard allows "
                        "exactly one, so receiving mail servers ignore all of them and spoofed mail "
                        "is handled as if no policy existed."
                    ),
                    evidence={
                        "record": "",
                        "records": records,
                        "record_count": len(records),
                        "policy": "none",
                        "remediation": "Keep one DMARC record at _dmarc with the policy and rua you intend, and delete the others.",
                    },
                )
            ]

        if not record:
            return [
                Finding(
                    module=self.name,
                    target=host,
                    severity="high",
                    title="No mail authentication policy published",
                    detail=(
                        "No DMARC record was found. Nothing tells receiving mail servers what to do "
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
        findings: list[Finding] = []

        if parsed["policy"] == "none":
            findings.append(
                Finding(
                    module=self.name,
                    target=host,
                    severity="medium",
                    title="Mail authentication policy is monitor-only",
                    detail="The policy is p=none, so mail that fails authentication is still delivered. Spoofed mail reaches recipients.",
                    evidence={
                        **parsed,
                        "remediation": "Move to p=quarantine, then p=reject, once reports confirm your legitimate senders pass.",
                    },
                )
            )
        elif parsed["pct"] < 100:
            findings.append(self._partial_enforcement(host, parsed))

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
                    detail=f"DMARC is published with p={parsed['policy']} at {parsed['pct']}% and reports to {len(parsed['rua'])} address(es).",
                    evidence=parsed,
                )
            )
        return findings

    def _partial_enforcement(self, host: str, parsed: dict[str, Any]) -> Finding:
        """Quarantine or reject with pct below 100 (or an invalid pct).

        RFC 7489 §6.3: the policy applies to only pct% of failing mail; the rest
        is handled one level weaker. So none of these is enforcing, and pct=0 is
        as weak as monitor-only for the policy the record names.
        """
        weaker = {"reject": "quarantine", "quarantine": "none"}
        acted = {"reject": "rejected", "quarantine": "quarantined"}
        policy, pct = parsed["policy"], parsed["pct"]
        remainder = weaker[policy]
        evidence = {
            **parsed,
            "remainder_policy": remainder,
            "remediation": "Raise pct to 100, or remove the tag, once reports confirm your legitimate senders pass.",
        }
        if not parsed["pct_valid"]:
            return Finding(
                module=self.name,
                target=host,
                severity="medium",
                title="Mail authentication policy has an invalid pct value",
                detail=(
                    f"The policy is set to {policy}, but the record's pct value is not a whole "
                    "number from 0 to 100. Receivers may ignore the value or the whole record, "
                    "so the policy cannot be relied on for any mail."
                ),
                evidence={
                    **evidence,
                    "remediation": "Set pct to a whole number from 0 to 100, or remove the tag so the policy covers all mail.",
                },
            )

        if remainder == "quarantine":
            rest = "quarantine it instead of rejecting it"
        else:
            rest = (
                "handle it as p=none and deliver it. Spoofed mail in that share reaches recipients"
            )
        if pct == 0:
            return Finding(
                module=self.name,
                target=host,
                severity="medium",
                title="Mail authentication policy is switched off by pct=0",
                detail=(
                    f"The policy is set to {policy}, but pct=0 means no mail that fails "
                    f"authentication is {acted[policy]}. Receivers {rest}."
                ),
                evidence=evidence,
            )
        return Finding(
            module=self.name,
            target=host,
            severity="low",
            title="Mail authentication policy is only partially applied",
            detail=(
                f"The policy is set to {policy}, but pct={pct} applies it to only {pct}% of mail "
                f"that fails authentication. For the other {100 - pct}%, receivers {rest}."
            ),
            evidence=evidence,
        )
