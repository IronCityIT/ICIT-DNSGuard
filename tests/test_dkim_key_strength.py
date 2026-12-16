"""DKIM key strength.

RFC 8301 section 3.2: verifiers MUST NOT accept signatures made with RSA keys
shorter than 1024 bits. A selector publishing a 512- or 768-bit key therefore
gives the domain no working mail signing at all, and the report used to say the
opposite — any record starting "v=DKIM1" read as "Mail signing keys are
published".

The keys below are fixed public keys (not secrets), generated once so the suite
needs no crypto dependency. Answers are real TXT rdata, so the module is
exercised through the same lookup helpers a live scan uses.
"""

from __future__ import annotations

import base64

import dns.rdataclass
import dns.rdatatype
import dns.resolver
import pytest
from dns.rdtypes.ANY.TXT import TXT
from modules import dkim_audit
from modules.dkim_audit import (
    LEGACY_TITLE,
    UNVERIFIED_TITLE,
    WEAK_TITLE,
    DkimAudit,
    rsa_key_bits,
)
from targets import Target

from dnsguard.report import build

HOST = "example.com"
PUBLISHED = "Mail signing keys are published"

# SubjectPublicKeyInfo, the form RFC 6376 section 3.6.1 specifies for p=.
RSA_512 = (
    "MFwwDQYJKoZIhvcNAQEBBQADSwAwSAJBAOAj1e0ou7YXTCKshXzRvXVw4TgJQysUNXP+pNQLz3+6B7WlZlMxVX5HHylK"
    "azpel/p3IQ+CVJeb13xuuKWIULUCAwEAAQ=="
)
RSA_768 = (
    "MHwwDQYJKoZIhvcNAQEBBQADawAwaAJhANO5FwsO8KYOQ32TLJAsoS9MIg8mnURxKqoTGKF0rRSD9sgk+DnE9UhfoavS"
    "3zc2+S68LBND+0l3TXbPtgOu8KJcOv4ctuhY3yVXZc6PE/Nr5dHsFbiQCRm7nPKAJGHP5wIDAQAB"
)
RSA_1024 = (
    "MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDO5fkZ2KvGnx47iXnsXvYX1m8zHiBp+rTADS62CZSAm7rLDqxOQjGk"
    "P2g99oeB7TUctEKJSmxTImuUs7a0Av6Y+yoOCqFstLXsVBHMPHZwgAyN838yCD/996bCKGdidcVgwh+zNAg8YMYcrCWI"
    "Va8UR7rcCv1ttw2TjBzBBjl4iwIDAQAB"
)
RSA_2048 = (
    "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAq0795tav81Ul1ag3e65uoGltvWRTOQXZx83xeK7vEzkyEJ+t"
    "rWz12VjwasX96CoGnIYz92r7geAslBx213xPWoAvk2yHh32lkocTIEBYmYbHlfqv2Cgh31YScy5YbkSPdEQiHLI+4Hfw"
    "HOnjTmGEqp+46gRHWRY0L2HWXW958gKpG8NhZ6SKTT50Q+ZXwFJ46tEdnd4sIcZKMD5isE8ySijwRou9/nTSiweVAGbq"
    "KlRgcB/ef/ZXhyDqoBSw+sk30DquYLNLCcjaJCA6ZZdSGi10L1zTwZcYQzDKbP6yprYfvv5eAAQfAeuEeHkXeQqSMmj6"
    "3HpszZ0QzL+o1HMCtwIDAQAB"
)
# A bare RSAPublicKey (PKCS#1). Not what the RFC specifies, but published in the
# wild and accepted by common verifiers, so its size has to be read too.
RSA_768_PKCS1 = (
    "MGgCYQC3PSoOWhCINSaKOmWgh1JvBIDqAoA/7On8M5nhQo0cKDoEoA2zc1DJk5d3S6NC4VV8tK/HPZbyHZy8Ckkpv1Ee"
    "RZla+BuHnfq+ksBiA4gNBdHcYrPaX2jOiHmCMJP1BAECAwEAAQ=="
)
ED25519 = "PpkM1UXrWqFDCpMYhhnIDDTZ0x3Ok5qo78GeCgmaeMI="


def rsa(key: str) -> str:
    return f"v=DKIM1; k=rsa; p={key}"


def txt(value: str) -> TXT:
    """TXT rdata, split into 255-byte strings the way a long key is published."""
    chunks = [value[i : i + 255] for i in range(0, len(value) or 1, 255)]
    return TXT(dns.rdataclass.IN, dns.rdatatype.TXT, [c.encode() for c in chunks])


class StubResolver:
    """Answers TXT for `<selector>._domainkey.example.com` and nothing else."""

    def __init__(self, records):
        self.records = {f"{s}._domainkey.{HOST}": v for s, v in records.items()}

    def resolve(self, name, rtype):
        assert rtype == "TXT"
        if name not in self.records:
            raise dns.resolver.NXDOMAIN
        return [txt(self.records[name])]


@pytest.fixture
def audit(monkeypatch):
    def run(records):
        stub = StubResolver(records)
        monkeypatch.setattr(dkim_audit, "make_resolver", lambda *a, **k: stub)
        return DkimAudit().run(Target(raw=HOST, kind="domain", value=HOST), {})

    return run


def email_block(findings):
    return build(findings, domain=HOST)["email_security"]


def titles(findings):
    return [f.title for f in findings]


# ── keys receivers must reject ───────────────────────────────────────────────


@pytest.mark.parametrize(
    "key,bits",
    [(RSA_512, 512), (RSA_768, 768), (RSA_768_PKCS1, 768)],
    ids=["512-bit", "768-bit", "768-bit-pkcs1"],
)
def test_a_short_rsa_key_is_not_working_mail_signing(audit, key, bits):
    findings = audit({"google": rsa(key)})

    assert titles(findings) == [WEAK_TITLE]
    weak = findings[0]
    assert weak.severity == "high"
    assert "reject" in weak.detail
    assert "2048-bit" in weak.evidence["remediation"]
    assert weak.evidence["weak_selectors"] == ["google"]
    assert weak.evidence["key_bits"] == {"google": bits}
    assert "selectors" not in weak.evidence, "the report reads this as DKIM configured"

    email = email_block(findings)
    assert email["dkim_configured"] is False
    assert email["dkim_selectors"] == []
    assert WEAK_TITLE in email["dkim_issues"]


def test_a_weak_key_beside_a_strong_one_is_still_reported(audit):
    findings = audit({"google": rsa(RSA_2048), "k1": rsa(RSA_512)})

    assert titles(findings) == [PUBLISHED, WEAK_TITLE]
    published, weak = findings
    assert published.evidence["selectors"] == ["google"]
    assert published.evidence["weak_selectors"] == ["k1"]
    # Mail signed with the weak selector still fails, but the domain has signing.
    assert weak.severity == "medium"
    assert weak.evidence["weak_selectors"] == ["k1"]

    email = email_block(findings)
    assert email["dkim_configured"] is True
    assert email["dkim_selectors"] == ["google"]
    assert email["dkim_issues"] == [WEAK_TITLE]


# ── keys that work ───────────────────────────────────────────────────────────


def test_a_2048_bit_key_is_working_with_no_issue(audit):
    findings = audit({"google": rsa(RSA_2048)})

    assert titles(findings) == [PUBLISHED]
    assert findings[0].severity == "info"
    assert findings[0].evidence["selectors"] == ["google"]
    assert findings[0].evidence["key_bits"] == {"google": 2048}
    assert email_block(findings)["dkim_configured"] is True


def test_a_1024_bit_key_works_but_gets_an_upgrade_note(audit):
    findings = audit({"selector1": rsa(RSA_1024)})

    assert titles(findings) == [PUBLISHED, LEGACY_TITLE]
    published, legacy = findings
    assert published.evidence["selectors"] == ["selector1"]
    assert legacy.severity == "low"
    assert "2048-bit" in legacy.evidence["remediation"]
    assert legacy.evidence["key_bits"] == {"selector1": 1024}

    email = email_block(findings)
    assert email["dkim_configured"] is True
    assert email["dkim_issues"] == [LEGACY_TITLE]


@pytest.mark.parametrize(
    "record",
    [f"v=DKIM1; k=ed25519; p={ED25519}", f"v=DKIM1; k = Ed25519 ; p={ED25519}"],
    ids=["ed25519", "ed25519-spaced"],
)
def test_an_ed25519_key_is_working_whatever_its_byte_length(audit, record):
    findings = audit({"s1": record})

    assert titles(findings) == [PUBLISHED]
    assert findings[0].evidence["selectors"] == ["s1"]
    assert email_block(findings)["dkim_configured"] is True


# ── keys that cannot be read ─────────────────────────────────────────────────


@pytest.mark.parametrize(
    "key",
    [
        "not*base64!",
        base64.b64encode(b"\x30\x03\x02\x01").decode(),  # truncated DER
        base64.b64encode(bytes(range(64))).decode(),  # valid base64, not DER
        RSA_2048[:40],  # a key cut short in the zone file
    ],
    ids=["not-base64", "truncated-der", "not-der", "cut-short"],
)
def test_an_unreadable_key_is_reported_never_passed(audit, key):
    findings = audit({"google": rsa(key)})

    assert titles(findings) == [UNVERIFIED_TITLE]
    assert findings[0].severity == "medium"
    assert findings[0].evidence["unverified_selectors"] == ["google"]
    assert email_block(findings)["dkim_configured"] is False


# ── the size reader itself ───────────────────────────────────────────────────


@pytest.mark.parametrize(
    "key,bits",
    [
        (RSA_512, 512),
        (RSA_768, 768),
        (RSA_1024, 1024),
        (RSA_2048, 2048),
        (RSA_768_PKCS1, 768),
        ("", None),
        ("%%%", None),
        (ED25519, None),
    ],
    ids=["512", "768", "1024", "2048", "pkcs1", "empty", "garbage", "ed25519-bytes"],
)
def test_rsa_key_bits(key, bits):
    assert rsa_key_bits(key) == bits
