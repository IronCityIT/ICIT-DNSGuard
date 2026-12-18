"""DKIM posture: does the domain publish signing keys under any known selector?"""

from __future__ import annotations

import base64
import binascii
import re
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from base import Finding, ScanModule

from ._dns import (
    DKIM_SELECTORS,
    find_txt,
    has_null_mx,
    host_of,
    make_resolver,
    spf_sends_nothing,
)

# RFC 8301 section 3.2: verifiers MUST NOT accept signatures made with RSA keys
# shorter than 1024 bits, and signers SHOULD use at least 2048.
RSA_FLOOR_BITS = 1024
RSA_TARGET_BITS = 2048

WEAK_TITLE = "Weak mail signing key: receivers reject this signature"
LEGACY_TITLE = "Mail signing key should be upgraded to 2048-bit"
UNVERIFIED_TITLE = "Could not verify mail signing key"

# How a published key fares with a receiver.
WORKING = "working"  # accepted
LEGACY = "legacy"  # accepted, below the recommended size
WEAK = "weak"  # rejected by every compliant receiver
UNVERIFIED = "unverified"  # p= could not be read as a key at all

# The boundary between two strings of one TXT record, or a stray quote. A long
# key is published as several strings; they concatenate with nothing in between.
_STRING_BOUNDARY = re.compile(r'"\s*"|"')

_SEQUENCE, _INTEGER, _BIT_STRING = 0x30, 0x02, 0x03
# AlgorithmIdentifier content opens with this OID for an RSA key: 1.2.840.113549.1.1.1
_RSA_ENCRYPTION_OID = bytes.fromhex("06092a864886f70d010101")


def _tags(record: str) -> dict[str, str]:
    """The tag=value pairs of a DKIM key record, names lower-cased (RFC 6376 3.2)."""
    tags: dict[str, str] = {}
    for part in _STRING_BOUNDARY.sub("", record).split(";"):
        name, separator, value = part.partition("=")
        if separator:
            tags.setdefault(name.strip().lower(), value.strip())
    return tags


def _der(data: bytes, pos: int) -> tuple[int, int, int]:
    """(tag, content start, content end) of the DER element at `pos`; ValueError if malformed."""
    if pos + 2 > len(data):
        raise ValueError("truncated")
    tag, length = data[pos], data[pos + 1]
    start = pos + 2
    if length & 0x80:
        width = length & 0x7F
        if not 1 <= width <= 4 or start + width > len(data):
            raise ValueError("bad length")
        length = int.from_bytes(data[start : start + width], "big")
        start += width
    end = start + length
    if end > len(data):
        raise ValueError("truncated")
    return tag, start, end


def _modulus_bits(data: bytes, pos: int, limit: int) -> int | None:
    """Modulus size of an RSAPublicKey (PKCS#1) SEQUENCE { n, e } that fills data[pos:limit]."""
    tag, start, end = _der(data, pos)
    if tag != _SEQUENCE or end != limit:
        return None
    tag, n_start, n_end = _der(data, start)
    if tag != _INTEGER:
        return None
    tag, _, e_end = _der(data, n_end)
    if tag != _INTEGER or e_end != end:
        return None
    return int.from_bytes(data[n_start:n_end], "big").bit_length() or None


def rsa_key_bits(key: str) -> int | None:
    """Modulus size of a base64 RSA public key, or None when it is not one.

    RFC 6376 specifies a SubjectPublicKeyInfo; a bare RSAPublicKey is also
    published in the wild and accepted by verifiers, so both are read.
    """
    try:
        data = base64.b64decode("".join(key.split()), validate=True)
    except (binascii.Error, ValueError):
        return None
    try:
        tag, start, end = _der(data, 0)
        if tag != _SEQUENCE or end != len(data):
            return None
        inner, alg_start, alg_end = _der(data, start)
        if inner == _INTEGER:
            return _modulus_bits(data, 0, len(data))
        if inner != _SEQUENCE or not data[alg_start:alg_end].startswith(_RSA_ENCRYPTION_OID):
            return None
        tag, bits_start, bits_end = _der(data, alg_end)
        if tag != _BIT_STRING or bits_end != end or data[bits_start : bits_start + 1] != b"\x00":
            return None
        return _modulus_bits(data, bits_start + 1, bits_end)
    except ValueError:
        return None


def key_strength(record: str) -> tuple[str, int | None]:
    """How receivers will treat the key in one DKIM record, and its RSA size if known."""
    tags = _tags(record)
    key = "".join(tags.get("p", "").split())
    if not key:
        # An empty p= is a revoked key, not a short one; revocation is judged
        # separately and this check leaves it as it found it.
        return WORKING, None
    if tags.get("k", "rsa").lower() != "rsa":
        return WORKING, None  # Ed25519 keys have one fixed size; there is nothing to weaken
    bits = rsa_key_bits(key)
    if bits is None:
        return UNVERIFIED, None
    if bits < RSA_FLOOR_BITS:
        return WEAK, bits
    return (LEGACY if bits < RSA_TARGET_BITS else WORKING), bits


class DkimAudit(ScanModule):
    name = "dkim_audit"
    description = (
        "Looks for published mail-signing keys under the selectors the common mail providers use."
    )
    target_kinds = ("domain", "hostname", "url")
    groups = ("standard", "deep", "email")

    def run(self, target: Any, ctx: dict[str, Any]) -> list[Finding]:
        host = host_of(target)
        if not host:
            return []
        res = make_resolver(ctx.get("nameservers"))
        selectors = tuple(ctx.get("dkim_selectors") or DKIM_SELECTORS)

        # A domain that receives nothing (null MX) and authorises no sender
        # (`v=spf1 -all`) has no mail to sign. Reporting missing keys there is
        # telling a client to set up mail on a domain that deliberately has none.
        spf = find_txt(res, host, "v=spf1")
        if spf_sends_nothing(spf) and has_null_mx(res, host):
            return [
                Finding(
                    module=self.name,
                    target=host,
                    severity="info",
                    category="email",
                    title="Domain is declared as not handling mail",
                    detail=(
                        "The domain publishes a null mail record, so it accepts no mail, and a "
                        "sender policy that authorises no server, so it sends none. Mail "
                        "signing keys are not needed while it stays that way."
                    ),
                    evidence={"null_mx": True, "spf": spf},
                )
            ]

        def probe(selector: str) -> str:
            return find_txt(res, f"{selector}._domainkey.{host}", "v=dkim1")

        with ThreadPoolExecutor(max_workers=10) as pool:
            records = dict(zip(selectors, pool.map(probe, selectors), strict=True))
        found = {s: key_strength(r) for s, r in records.items() if r}

        if not found:
            return [
                Finding(
                    module=self.name,
                    target=host,
                    severity="high",
                    title="No mail signing keys found",
                    detail=(
                        "No DKIM key was published under any of the selectors used by the common "
                        "mail providers. Receivers cannot cryptographically verify that mail from "
                        "this domain is genuine, and forwarded mail loses authentication entirely."
                    ),
                    evidence={
                        "selectors_probed": len(selectors),
                        "remediation": "Enable DKIM signing with your mail provider and publish the selector record it gives you.",
                    },
                )
            ]

        def having(*states: str) -> list[str]:
            return sorted(s for s, (state, _) in found.items() if state in states)

        def bits_of(names: list[str]) -> dict[str, int]:
            return {s: b for s in names if (b := found[s][1]) is not None}

        working = having(WORKING, LEGACY)
        legacy, weak, unverified = having(LEGACY), having(WEAK), having(UNVERIFIED)

        findings: list[Finding] = []
        if working:
            # The report reads "selectors" as DKIM being configured, and takes the
            # largest evidence dict, so this one carries everything the issues do.
            evidence: dict[str, Any] = {"selectors": working, "selectors_probed": len(selectors)}
            if bits := bits_of(sorted(found)):
                evidence["key_bits"] = bits
            for key, names in (
                ("weak_selectors", weak),
                ("unverified_selectors", unverified),
                ("legacy_selectors", legacy),
            ):
                if names:
                    evidence[key] = names
            findings.append(
                Finding(
                    module=self.name,
                    target=host,
                    severity="info",
                    title="Mail signing keys are published",
                    detail=f"Signing keys found under {len(working)} selector(s).",
                    evidence=evidence,
                )
            )

        # Issue findings never carry "selectors": none of these keys is working.
        if weak:
            sizes = ", ".join(f"{s}: {b}-bit" for s, b in bits_of(weak).items())
            detail = (
                f"{len(weak)} selector(s) publish an RSA signing key shorter than 1024 bits "
                f"({sizes}). Receiving mail servers are required to reject signatures made "
                "with keys this short, so mail signed with them is treated as unsigned."
            )
            if not working:
                detail += (
                    " No other working signing key was found, so receivers cannot "
                    "cryptographically verify that mail from this domain is genuine."
                )
            findings.append(
                Finding(
                    module=self.name,
                    target=host,
                    severity="medium" if working else "high",
                    title=WEAK_TITLE,
                    detail=detail,
                    evidence={
                        "weak_selectors": weak,
                        "key_bits": bits_of(weak),
                        "remediation": (
                            "Generate a new 2048-bit RSA signing key with your mail provider, "
                            "publish it under a new selector, switch signing to it, then remove "
                            "the short key."
                        ),
                    },
                )
            )
        if unverified:
            findings.append(
                Finding(
                    module=self.name,
                    target=host,
                    severity="medium",
                    title=UNVERIFIED_TITLE,
                    detail=(
                        f"A signing key record was found under {len(unverified)} selector(s), but "
                        "its key could not be read as a valid public key, so whether receivers "
                        "can use it could not be verified. Treat signing under these selectors as "
                        "not working until the record is corrected."
                    ),
                    evidence={
                        "unverified_selectors": unverified,
                        "remediation": (
                            "Re-publish the selector record exactly as your mail provider gives "
                            "it; a key truncated or mis-split in the DNS zone is the usual cause."
                        ),
                    },
                )
            )
        if legacy:
            findings.append(
                Finding(
                    module=self.name,
                    target=host,
                    severity="low",
                    title=LEGACY_TITLE,
                    detail=(
                        f"{len(legacy)} selector(s) publish a 1024-bit RSA signing key. Receivers "
                        "still accept it, but 2048-bit is the recommended size for new keys."
                    ),
                    evidence={
                        "legacy_selectors": legacy,
                        "key_bits": bits_of(legacy),
                        "remediation": (
                            "At the next key rotation, have your mail provider issue a 2048-bit "
                            "RSA key under a new selector, then retire the 1024-bit one."
                        ),
                    },
                )
            )
        return findings
