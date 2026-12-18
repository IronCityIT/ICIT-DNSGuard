"""DMARC posture: published, enforcing, and reporting somewhere a human reads."""

from __future__ import annotations

import ipaddress
import re
from typing import Any

from base import Finding, ScanModule

from ._dns import host_of, make_resolver, matching_txt, resolution

POLICIES = ("none", "quarantine", "reject")

# What a report URI tag delivers, as the client would read it.
REPORT_KINDS = {
    "rua": ("Aggregate mail authentication reports will not be delivered", "aggregate"),
    "ruf": ("Failure reports will not be delivered", "failure"),
}


def destination_domain(uri: str) -> str:
    """The mailbox domain of a DMARC report URI, or "" if it is not a mailto.

    RFC 7489 §6.2 allows a size limit after "!" (mailto:d@vendor.net!10m).
    """
    if not uri.lower().startswith("mailto:"):
        return ""
    address = uri[len("mailto:") :].split("!", 1)[0]
    return address.rpartition("@")[2].strip().lower().rstrip(".")


def same_organization(domain: str, destination: str) -> bool:
    """Whether reports to `destination` stay inside `domain`'s organization.

    Deliberately conservative: the repo has no public-suffix list, so this is an
    exact match or one name being a subdomain of the other, not a true
    organizational-domain comparison. Siblings (a.example.com reporting to
    b.example.com) are therefore treated as outside and checked, which can only
    over-report; it never skips a check RFC 7489 §7.1 requires.
    """
    return (
        destination == domain
        or destination.endswith("." + domain)
        or domain.endswith("." + destination)
    )


def report_authorization(res: Any, domain: str, destination: str) -> tuple[str, str]:
    """RFC 7489 §7.1: an outside mailbox must publish
    <domain>._report._dmarc.<destination> TXT "v=DMARC1..." or receivers drop
    the reports. Returns (status, record name); status is "authorized",
    "unauthorized" or "unverified" (the lookup itself failed)."""
    name = f"{domain}._report._dmarc.{destination}"
    status, values = resolution(res, name, "TXT")
    if status == "error":
        return "unverified", name
    if any(v.lower().startswith("v=dmarc1") for v in values):
        return "authorized", name
    return "unauthorized", name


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
        source = f"_dmarc.{host}"
        # One lookup gives both the record and the count the duplicate check needs.
        own = matching_txt(res, source, "v=dmarc1")
        # RFC 7489 6.6.3: more than one v=DMARC1 record means DMARC processing
        # does not apply, so the domain has no policy at all — not p=reject.
        # Discovery ends there: duplicates are not "no record", so the parent's
        # policy is not consulted either.
        if len(own) > 1:
            return [self._duplicates(host, own)]
        record = own[0] if own else ""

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
                inheritable = [v for v in values if v.lower().startswith("v=dmarc1")]
                if len(inheritable) > 1:
                    return [self._duplicates(host, inheritable, org)]
                record = inheritable[0] if inheritable else ""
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
            findings.append(self._partial_enforcement(host, parsed, origin))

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

        # RFC 7489 §7.1: authorization is checked for the domain the policy was
        # retrieved from, which is the parent when the record is inherited.
        findings.extend(self._outside_destinations(res, host, parsed, parent or host))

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

    def _duplicates(self, host: str, records: list[str], parent: str = "") -> Finding:
        """More than one DMARC record where the policy is looked up: none applies.

        `parent` names the domain whose duplicated record this host would inherit.
        """
        where = (
            f"The parent domain {parent}, whose policy {host} would inherit,"
            if parent
            else "This domain"
        )
        at = f"_dmarc.{parent}" if parent else "_dmarc"
        return Finding(
            module=self.name,
            target=host,
            severity="high",
            title="Multiple DMARC records: DMARC is not applied",
            detail=(
                f"{where} publishes {len(records)} DMARC records. The standard allows "
                "exactly one, so receiving mail servers ignore all of them and spoofed mail "
                "is handled as if no policy existed."
            ),
            evidence={
                "record": "",
                "records": records,
                "record_count": len(records),
                "policy": "none",
                "remediation": (
                    f"Keep one DMARC record at {at} with the policy and rua you intend, "
                    "and delete the others."
                ),
            },
        )

    def _partial_enforcement(self, host: str, parsed: dict[str, Any], origin: str = "") -> Finding:
        """Quarantine or reject with pct below 100 (or an invalid pct).

        `origin` names the parent domain when the record is inherited from it.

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
                    f"The policy is set to {policy}{origin}, but the record's pct value is not a whole "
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
                    f"The policy is set to {policy}{origin}, but pct=0 means no mail that fails "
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
                f"The policy is set to {policy}{origin}, but pct={pct} applies it to only {pct}% of mail "
                f"that fails authentication. For the other {100 - pct}%, receivers {rest}."
            ),
            evidence=evidence,
        )

    def _outside_destinations(
        self, res: Any, host: str, parsed: dict[str, Any], domain: str
    ) -> list[Finding]:
        """One finding per rua/ruf mailbox outside the domain that has not
        authorized it (or whose authorization could not be checked).

        `domain` is where the policy record was found: `host`, or the parent
        domain when the record is inherited. Findings stay on `host`.
        """
        findings: list[Finding] = []
        for tag, (title, kind) in REPORT_KINDS.items():
            for uri in parsed[tag]:
                dest = destination_domain(uri)
                if not dest or same_organization(domain, dest):
                    continue
                status, record_name = report_authorization(res, domain, dest)
                if status == "authorized":
                    continue
                evidence = {
                    **parsed,
                    "destination": uri,
                    "authorization_record": record_name,
                    "authorization": status,
                    "remediation": (
                        f'Ask the operator of {dest} to publish a TXT record "v=DMARC1" at '
                        f"{record_name}, or send reports to a mailbox that has."
                    ),
                }
                if status == "unverified":
                    findings.append(
                        Finding(
                            module=self.name,
                            target=host,
                            severity="low",
                            title="Could not verify that an outside report mailbox accepts reports",
                            detail=(
                                f"The policy sends {kind} reports to {uri}, outside {domain}. "
                                f"The lookup for the authorization record {record_name} failed, "
                                "so whether receivers will deliver these reports is unknown."
                            ),
                            evidence=evidence,
                        )
                    )
                    continue
                findings.append(
                    Finding(
                        module=self.name,
                        target=host,
                        severity="low",
                        title=title,
                        detail=(
                            f"The policy sends {kind} reports to {uri}, outside {domain}, but "
                            f"{dest} has not published the authorization record {record_name}. "
                            f"Receiving mail servers discard reports to an unauthorized outside "
                            f"mailbox, so {kind} reports will not be delivered to that address."
                        ),
                        evidence=evidence,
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
