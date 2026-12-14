"""Tests for checkdmarc.dkim"""

import base64
import unittest
from typing import Any, cast
from unittest.mock import patch

import dns.exception
import dns.resolver
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa

from checkdmarc.dkim import (
    DKIMKeyRevoked,
    DKIMRecordNotFound,
    DKIMSyntaxError,
    InvalidDKIMSelector,
    MultipleDKIMRecords,
    SPFRecordFoundWhereDKIMRecordShouldBe,
    UnusableDKIMKey,
    check_dkim,
    parse_dkim_record,
    query_dkim_record,
)


def _rsa_key(bits: int, *, pkcs1: bool = False) -> str:
    """Base64 of a freshly generated RSA public key, as published in p="""
    public_key = rsa.generate_private_key(
        public_exponent=65537, key_size=bits
    ).public_key()
    key_format = (
        serialization.PublicFormat.PKCS1
        if pkcs1
        else serialization.PublicFormat.SubjectPublicKeyInfo
    )
    der = public_key.public_bytes(serialization.Encoding.DER, key_format)
    return base64.b64encode(der).decode()


def _small_rsa_key() -> str:
    """Base64 of a 512-bit RSA public key. cryptography refuses to generate
    keys this small, so the key is built from a known 512-bit modulus."""
    modulus = (1 << 511) | 0xF0F1  # any odd 512-bit number serves for parsing
    public_key = rsa.RSAPublicNumbers(65537, modulus).public_key()
    der = public_key.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return base64.b64encode(der).decode()


def _ed25519_key() -> str:
    """Base64 of a raw 32-byte Ed25519 public key (RFC 8463 section 4.2)"""
    raw = (
        ed25519.Ed25519PrivateKey.generate()
        .public_key()
        .public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    )
    return base64.b64encode(raw).decode()


RSA_2048 = _rsa_key(2048)
# 32 bytes encode to 44 base64 characters ending in one "=" of padding
ED_KEY = _ed25519_key()
RSA_1024 = _rsa_key(1024)


class _FakeDNS:
    """Answers query_dns calls from a dict of (name, type) -> records or
    exception, standing in for real DNS"""

    def __init__(self, answers: dict):
        self.answers = answers

    def __call__(self, name, record_type, **kwargs):
        answer = self.answers.get((name, record_type), dns.resolver.NoAnswer())
        if isinstance(answer, Exception):
            raise answer
        return answer


def _patch_dns(answers: dict):
    return patch("checkdmarc.dkim.query_dns", new=_FakeDNS(answers))


class TestParseDKIMRecord(unittest.TestCase):
    def testRsa2048(self):
        """A 2048-bit RSA key parses with no warnings"""
        result = parse_dkim_record(f"v=DKIM1; k=rsa; p={RSA_2048}")
        self.assertEqual(result["key_type"], "rsa")
        self.assertEqual(result["key_size"], 2048)
        self.assertFalse(result["testing"])
        self.assertEqual(result["warnings"], [])
        self.assertEqual(result["tags"]["p"]["value"], RSA_2048)

    def testDefaultsWhenTagsOmitted(self):
        """v= and k= are optional; k defaults to rsa (RFC 6376 s3.6.1)"""
        result = parse_dkim_record(f"p={RSA_2048}")
        self.assertEqual(result["key_type"], "rsa")
        self.assertEqual(result["key_size"], 2048)

    def testPkcs1RsaKeyAccepted(self):
        """The bare RSAPublicKey form named in RFC 6376 s3.6.1 is accepted"""
        result = parse_dkim_record(f"p={_rsa_key(2048, pkcs1=True)}")
        self.assertEqual(result["key_size"], 2048)

    def testRsa1024Warns(self):
        """1024-bit keys are allowed but under the 2048 SHOULD (RFC 8301 s3.2)"""
        result = parse_dkim_record(f"v=DKIM1; p={RSA_1024}")
        self.assertEqual(result["key_size"], 1024)
        self.assertEqual(
            result["warnings"],
            [
                (
                    "The RSA key is 1024 bits. Keys of at least 2048 bits are "
                    "recommended (RFC 8301 section 3.2)."
                )
            ],
        )

    def testRsaUnder1024Rejected(self):
        """Receivers must not accept keys under 1024 bits (RFC 8301 s3.2)"""
        with self.assertRaisesRegex(UnusableDKIMKey, "512 bits"):
            parse_dkim_record(f"v=DKIM1; p={_small_rsa_key()}")

    def testEd25519(self):
        """An Ed25519 key is 32 bytes / 256 bits (RFC 8463 s4.2)"""
        result = parse_dkim_record(f"v=DKIM1; k=ed25519; p={_ed25519_key()}")
        self.assertEqual(result["key_type"], "ed25519")
        self.assertEqual(result["key_size"], 256)
        self.assertEqual(result["warnings"], [])

    def testEd25519WrongLength(self):
        """An Ed25519 key of the wrong length is unusable"""
        short = base64.b64encode(b"\x01" * 16).decode()
        with self.assertRaisesRegex(UnusableDKIMKey, "16 bytes long"):
            parse_dkim_record(f"v=DKIM1; k=ed25519; p={short}")

    def testKeyDataWithWhitespace(self):
        """Whitespace inside p= is folding and is removed (RFC 6376 s3.2)"""
        split = f"{RSA_2048[:40]} {RSA_2048[40:100]}\t{RSA_2048[100:]}"
        result = parse_dkim_record(f"v=DKIM1; p={split}")
        self.assertEqual(result["tags"]["p"]["value"], RSA_2048)
        self.assertEqual(result["key_size"], 2048)

    def testTrailingSemicolonAndSpacing(self):
        """Spaces around tags and a trailing ";" are allowed (RFC 6376 s3.2)"""
        result = parse_dkim_record(f"  v = DKIM1 ;k=rsa;  p={RSA_2048} ; ")
        self.assertEqual(result["key_size"], 2048)

    def testRevokedKey(self):
        """An empty p= means the key is revoked (RFC 6376 s3.6.1)"""
        with self.assertRaisesRegex(DKIMKeyRevoked, "revoked"):
            parse_dkim_record("v=DKIM1; k=rsa; p=")

    def testMissingP(self):
        with self.assertRaisesRegex(DKIMSyntaxError, "missing the required p tag"):
            parse_dkim_record("v=DKIM1; k=rsa")

    def testWrongVersion(self):
        """Comparison is exact, so DKIM1.0 is not DKIM1 (RFC 6376 s3.6.1)"""
        with self.assertRaisesRegex(DKIMSyntaxError, 'not "DKIM1.0"'):
            parse_dkim_record(f"v=DKIM1.0; p={RSA_2048}")

    def testVersionNotFirst(self):
        with self.assertRaisesRegex(DKIMSyntaxError, "must be the first tag"):
            parse_dkim_record(f"k=rsa; v=DKIM1; p={RSA_2048}")

    def testDuplicateTag(self):
        """A repeated tag invalidates the whole record (RFC 6376 s3.2)"""
        with self.assertRaisesRegex(DKIMSyntaxError, "k tag appears more than once"):
            parse_dkim_record(f"v=DKIM1; k=rsa; k=rsa; p={RSA_2048}")

    def testBadTagName(self):
        with self.assertRaisesRegex(DKIMSyntaxError, "not a valid tag=value pair"):
            parse_dkim_record(f"v=DKIM1; 1k=rsa; p={RSA_2048}")

    def testMissingEquals(self):
        with self.assertRaisesRegex(DKIMSyntaxError, "not a valid tag=value pair"):
            parse_dkim_record(f"v=DKIM1; rsa; p={RSA_2048}")

    def testControlCharacterInValue(self):
        with self.assertRaisesRegex(DKIMSyntaxError, "character '\\\\x01'"):
            parse_dkim_record(f"v=DKIM1; n=a\x01b; p={RSA_2048}")

    def testInvalidWhitespaceRejected(self):
        """Only SP, HTAB, and CRLF followed by SP/HTAB are whitespace (RFC
        6376 s3.2), so a vertical tab or a bare line break is a syntax error,
        even at the edge of a value where it would otherwise be stripped"""
        for record in (
            f"v=DKIM1; n=\vnotes; p={RSA_2048}",
            f"v=DKIM1; n=one\ntwo; p={RSA_2048}",
            f"v=DKIM1; n=one\rtwo; p={RSA_2048}",
            f"v=DKIM1; n=one\r\ntwo; p={RSA_2048}",
            f"\fv=DKIM1; p={RSA_2048}",
        ):
            with (
                self.subTest(record=record[:20]),
                self.assertRaises(DKIMSyntaxError),
            ):
                parse_dkim_record(record)

    def testFoldedWhitespaceAccepted(self):
        """CRLF followed by a space or tab is folding whitespace (RFC 6376
        s3.2), including inside base64 key data"""
        folded = f"{RSA_2048[:60]}\r\n\t{RSA_2048[60:]}"
        result = parse_dkim_record(f"v=DKIM1;\r\n n=one\r\n two; p={folded}")
        self.assertEqual(result["tags"]["n"]["value"], "one two")
        self.assertEqual(result["tags"]["p"]["value"], RSA_2048)

    def testListItemsMustBeWords(self):
        """h=, s=, and t= items must be nonempty hyphenated-words, with "*"
        allowed only in s= (RFC 6376 s3.6.1)"""
        for record in (
            f"v=DKIM1; s=email:; p={RSA_2048}",
            f"v=DKIM1; t=; p={RSA_2048}",
            f"v=DKIM1; h=sha256:bad token; p={RSA_2048}",
            f"v=DKIM1; h=sha256::sha1; p={RSA_2048}",
            f"v=DKIM1; t=*; p={RSA_2048}",
            f"v=DKIM1; h=-sha256; p={RSA_2048}",
        ):
            with (
                self.subTest(record=record[:30]),
                self.assertRaises(DKIMSyntaxError),
            ):
                parse_dkim_record(record)

    def testListSyntaxErrorsKeepDkim2(self):
        """Malformed h=, s=, or t= lists make the record invalid for DKIM1,
        but DKIM2 ignores those tags, so the DKIM2 assessment still runs"""
        for record in (
            f"v=DKIM1; t=; p={RSA_2048}",
            f"v=DKIM1; h=sha256::sha1; p={RSA_2048}",
            f"v=DKIM1; s=email:; p={RSA_2048}",
        ):
            with self.subTest(record=record[:30]):
                with self.assertRaises(DKIMSyntaxError) as context:
                    parse_dkim_record(record)
                data = cast(Any, context.exception.data)
                self.assertTrue(data["dkim2"]["usable"])

    def testMalformedNotes(self):
        """n= is RFC 2045 quoted-printable, so "=" must start a hex pair.
        DKIM2 ignores n=, so the DKIM2 assessment still runs."""
        for notes in ("bad=ZZ", "trailing=", "half=A", "=G1"):
            with self.subTest(notes=notes):
                with self.assertRaisesRegex(
                    DKIMSyntaxError, "not valid quoted-printable"
                ) as context:
                    parse_dkim_record(f"v=DKIM1; n={notes}; k=ed25519; p={ED_KEY}")
                data = cast(Any, context.exception.data)
                self.assertTrue(data["dkim2"]["usable"])

    def testValidNotes(self):
        """Hex pairs, spaces, and lowercase hex (which RFC 2045 lets robust
        decoders accept) are all fine"""
        for notes in ("caf=C3=A9", "caf=c3=a9", "rotated in 2026", "x"):
            with self.subTest(notes=notes):
                result = parse_dkim_record(f"v=DKIM1; n={notes}; p={RSA_2048}")
                self.assertEqual(result["tags"]["n"]["value"], notes)

    def testUnpaddedBase64Accepted(self):
        """RFC 6376 s2.10 makes base64 padding optional, so a key without it
        is accepted, with a warning for strict decoders"""
        unpadded = ED_KEY.rstrip("=")
        self.assertNotEqual(unpadded, ED_KEY)  # 32 bytes need one "="
        result = parse_dkim_record(f"v=DKIM1; k=ed25519; p={unpadded}")
        self.assertEqual(result["key_type"], "ed25519")
        self.assertEqual(result["key_size"], 256)
        self.assertEqual(len(result["warnings"]), 1)
        self.assertIn('standard "=" padding', result["warnings"][0])

    def testPartialPaddingWarns(self):
        """A key needing "==" but ending in one "=" still decodes"""
        self.assertTrue(ED_KEY.endswith("="))
        result = parse_dkim_record(f"v=DKIM1; k=ed25519; p={ED_KEY}=")
        self.assertIn('standard "=" padding', result["warnings"][0])

    def testPaddedBase64HasNoWarning(self):
        result = parse_dkim_record(f"v=DKIM1; k=ed25519; p={ED_KEY}")
        self.assertEqual(result["warnings"], [])

    def testMalformedBase64(self):
        for key in ("abc=de", "a", "abcde", "===", f"{ED_KEY}=="):
            with (
                self.subTest(key=key[:10]),
                self.assertRaisesRegex(DKIMSyntaxError, "not valid base64"),
            ):
                parse_dkim_record(f"v=DKIM1; k=ed25519; p={key}")

    def testListItemsAccepted(self):
        result = parse_dkim_record(
            f"v=DKIM1; h=sha256:x-new-hash; s=*:email; t=s:x-flag2; p={RSA_2048}"
        )
        self.assertEqual(result["tags"]["s"]["value"], ["*", "email"])
        self.assertEqual(result["tags"]["t"]["value"], ["s", "x-flag2"])

    def testSpfRecord(self):
        with self.assertRaises(SPFRecordFoundWhereDKIMRecordShouldBe):
            parse_dkim_record("v=spf1 include:example.com -all")

    def testUnknownKeyType(self):
        with self.assertRaisesRegex(UnusableDKIMKey, 'key type "dsa"'):
            parse_dkim_record(f"v=DKIM1; k=dsa; p={RSA_2048}")

    def testInvalidBase64(self):
        with self.assertRaisesRegex(DKIMSyntaxError, "not valid base64"):
            parse_dkim_record("v=DKIM1; p=not*base64")

    def testBase64ThatIsNotAKey(self):
        junk = base64.b64encode(b"definitely not DER").decode()
        with self.assertRaisesRegex(UnusableDKIMKey, "not contain a valid RSA"):
            parse_dkim_record(f"v=DKIM1; p={junk}")

    def testNonRsaKeyWithRsaType(self):
        """A valid DER key of another algorithm under k=rsa is unusable"""
        ec_key = (
            ec.generate_private_key(ec.SECP256R1())
            .public_key()
            .public_bytes(
                serialization.Encoding.DER,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        )
        p = base64.b64encode(ec_key).decode()
        with self.assertRaisesRegex(UnusableDKIMKey, "not RSA"):
            parse_dkim_record(f"v=DKIM1; k=rsa; p={p}")

    def testTestingFlag(self):
        """t=y marks the key as testing (RFC 6376 s3.6.1)"""
        result = parse_dkim_record(f"v=DKIM1; t=y:s; p={RSA_2048}")
        self.assertTrue(result["testing"])
        self.assertEqual(result["tags"]["t"]["value"], ["y", "s"])
        self.assertEqual(len(result["warnings"]), 1)
        self.assertIn("testing mode", result["warnings"][0])

    def testStrictFlagOnlyIsNotTesting(self):
        result = parse_dkim_record(f"v=DKIM1; t=s; p={RSA_2048}")
        self.assertFalse(result["testing"])
        self.assertEqual(result["warnings"], [])

    def testHashSha256Only(self):
        result = parse_dkim_record(f"v=DKIM1; h=sha256; p={RSA_2048}")
        self.assertEqual(result["tags"]["h"]["value"], ["sha256"])
        self.assertEqual(result["warnings"], [])

    def testHashAllowsSha1(self):
        """sha1 must not be used (RFC 8301 s3.1)"""
        result = parse_dkim_record(f"v=DKIM1; h=sha1 : sha256; p={RSA_2048}")
        self.assertEqual(result["tags"]["h"]["value"], ["sha1", "sha256"])
        self.assertEqual(len(result["warnings"]), 1)
        self.assertIn("allows sha1", result["warnings"][0])

    def testHashWithoutSha256(self):
        with self.assertRaisesRegex(UnusableDKIMKey, "does not allow sha256"):
            parse_dkim_record(f"v=DKIM1; h=sha1; p={RSA_2048}")

    def testUnknownHash(self):
        result = parse_dkim_record(f"v=DKIM1; h=sha256:sha512; p={RSA_2048}")
        self.assertEqual(
            result["warnings"],
            [
                (
                    "Unknown hash algorithm sha512 in the h tag was ignored "
                    "(RFC 6376 section 3.6.1)."
                )
            ],
        )

    def testServiceEmail(self):
        result = parse_dkim_record(f"v=DKIM1; s=email; p={RSA_2048}")
        self.assertEqual(result["tags"]["s"]["value"], ["email"])

    def testServiceNotEmail(self):
        """s= without email rules the key out for DKIM1 only; DKIM2 ignores
        s=, so the error carries a usable DKIM2 assessment"""
        with self.assertRaisesRegex(
            UnusableDKIMKey, "DKIM1 receivers cannot use this key for email"
        ) as context:
            parse_dkim_record(f"v=DKIM1; s=other; p={RSA_2048}")
        data = cast(Any, context.exception.data)
        self.assertTrue(data["dkim2"]["usable"])
        self.assertIn("The s= tag is deprecated", data["dkim2"]["warnings"][0])

    def testHashWithoutSha256CarriesDkim2(self):
        """h= without sha256 rules the key out for DKIM1 only"""
        with self.assertRaises(UnusableDKIMKey) as context:
            parse_dkim_record(f"v=DKIM1; h=sha1; p={RSA_1024}")
        data = cast(Any, context.exception.data)
        self.assertTrue(data["dkim2"]["usable"])
        # Warnings found before the DKIM1 problem travel with the error
        self.assertEqual(len(data["warnings"]), 2)

    def testBothFailuresHaveNoDkim2(self):
        """A problem that rules the key out for both carries no assessment"""
        with self.assertRaises(UnusableDKIMKey) as context:
            parse_dkim_record(f"v=DKIM1; k=dsa; p={RSA_2048}")
        self.assertIsNone(context.exception.data)

    def testUnknownTagIgnored(self):
        result = parse_dkim_record(f"v=DKIM1; x_custom=1; p={RSA_2048}")
        self.assertEqual(
            result["warnings"],
            ["Unknown tag x_custom was ignored (RFC 6376 section 3.6.1)."],
        )

    def testTagDescriptions(self):
        result = parse_dkim_record(
            f"v=DKIM1; n=notes; x=1; p={RSA_2048}", include_tag_descriptions=True
        )
        self.assertIn("description", result["tags"]["p"])
        self.assertIn("description", result["tags"]["n"])
        self.assertNotIn("description", result["tags"]["x"])

    def testNoDescriptionsByDefault(self):
        result = parse_dkim_record(f"v=DKIM1; p={RSA_2048}")
        self.assertNotIn("description", result["tags"]["p"])


class TestDKIM2Assessment(unittest.TestCase):
    """DKIM2 findings follow the DKIM2 Internet-Drafts and are kept apart
    from the RFC-based DKIM1 warnings"""

    def testCleanRecordUsableWithoutWarnings(self):
        result = parse_dkim_record(f"v=DKIM1; k=rsa; p={RSA_2048}")
        self.assertEqual(result["dkim2"], {"usable": True, "warnings": []})

    def testMissingVersionIsFine(self):
        """A record without v= is processed as v=DKIM1 by both DKIM1 (RFC
        6376 s3.6.1) and DKIM2 (draft-ietf-dkim-dkim2-dns-03 s4.1), so it
        gets no warning from either"""
        result = parse_dkim_record(f"k=rsa; p={RSA_2048}")
        self.assertEqual(result["warnings"], [])
        self.assertEqual(result["dkim2"], {"usable": True, "warnings": []})

    def testDeprecatedTags(self):
        result = parse_dkim_record(f"v=DKIM1; h=sha256; n=hi; s=email; p={RSA_2048}")
        self.assertEqual(
            result["dkim2"]["warnings"],
            [
                (
                    "The h=, n=, s= tags are deprecated and ignored by DKIM2 "
                    "verifiers (draft-ietf-dkim-dkim2-dns-03 section 4)."
                )
            ],
        )
        self.assertTrue(result["dkim2"]["usable"])

    def testOneDeprecatedTagIsSingular(self):
        result = parse_dkim_record(f"v=DKIM1; n=hi; p={RSA_2048}")
        self.assertIn("The n= tag is deprecated", result["dkim2"]["warnings"][0])

    def testTestingModeIgnoredByDkim2(self):
        """t=y still applies to DKIM1, but DKIM2 ignores t="""
        result = parse_dkim_record(f"v=DKIM1; t=y; p={RSA_2048}")
        self.assertTrue(result["testing"])
        self.assertIn(
            "will not treat this key as being in testing mode",
            result["dkim2"]["warnings"][0],
        )

    def testRsaExponentMustBe65537(self):
        """draft-ietf-dkim-dkim2-spec-09 section 3.2"""
        modulus = (
            rsa.generate_private_key(public_exponent=65537, key_size=2048)
            .public_key()
            .public_numbers()
            .n
        )
        der = (
            rsa.RSAPublicNumbers(3, modulus)
            .public_key()
            .public_bytes(
                serialization.Encoding.DER,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        )
        result = parse_dkim_record(f"v=DKIM1; p={base64.b64encode(der).decode()}")
        self.assertEqual(result["warnings"], [])
        self.assertFalse(result["dkim2"]["usable"])
        self.assertIn("exponent is 3", result["dkim2"]["warnings"][0])

    def testMldsa44(self):
        """ML-DSA-44 keys are raw 1312 bytes and DKIM2 only, so they are not
        valid for DKIM1 but are usable for DKIM2"""
        key = base64.b64encode(b"\x07" * 1312).decode()
        with self.assertRaisesRegex(
            UnusableDKIMKey, "DKIM1 verifiers cannot use this key"
        ) as context:
            parse_dkim_record(f"v=DKIM1; k=mldsa44; p={key}")
        data = cast(Any, context.exception.data)
        self.assertEqual(data["dkim2"], {"usable": True, "warnings": []})

    def testMldsa44WrongLength(self):
        key = base64.b64encode(b"\x07" * 1300).decode()
        with self.assertRaisesRegex(UnusableDKIMKey, "1300 bytes long"):
            parse_dkim_record(f"v=DKIM1; k=mldsa44; p={key}")


TARGET = "google._domainkey.example.com"


class TestQueryDKIMRecord(unittest.TestCase):
    def testFound(self):
        record = f"v=DKIM1; p={RSA_2048}"
        with _patch_dns({(TARGET, "TXT"): [record]}):
            result = query_dkim_record("example.com", "google")
        self.assertEqual(result["record"], record)
        self.assertIsNone(result["cname"])
        self.assertEqual(result["warnings"], [])

    def testDelegatedThroughCname(self):
        """An ESP-hosted key reached through a CNAME reports the target"""
        record = f"v=DKIM1; p={RSA_2048}"
        esp = "s1.domainkey.esp.example.net"
        with _patch_dns(
            {
                (TARGET, "TXT"): [record],
                (TARGET, "CNAME"): [esp],
                (esp, "TXT"): [record],
            }
        ):
            result = query_dkim_record("example.com", "google")
        self.assertEqual(result["cname"], esp)
        self.assertEqual(result["warnings"], [])

    def testCnameConflictWarns(self):
        """A local TXT record next to a CNAME to a different key warns"""
        esp = "s1.domainkey.esp.example.net"
        with _patch_dns(
            {
                (TARGET, "TXT"): [f"v=DKIM1; p={RSA_2048}"],
                (TARGET, "CNAME"): [esp],
                (esp, "TXT"): [f"v=DKIM1; p={RSA_1024}"],
            }
        ):
            result = query_dkim_record("example.com", "google")
        self.assertEqual(len(result["warnings"]), 1)
        self.assertIn("has both a TXT record and a CNAME", result["warnings"][0])

    def testNoSecondCnameLookupWhenNotDelegated(self):
        """The TXT/CNAME conflict probe only runs for a delegated selector,
        so a plain selector costs one CNAME lookup, not two"""
        fake = _FakeDNS({(TARGET, "TXT"): [f"p={RSA_2048}"]})
        calls = []

        def counting(name, record_type, **kwargs):
            calls.append((name, record_type))
            return fake(name, record_type, **kwargs)

        with patch("checkdmarc.dkim.query_dns", new=counting):
            query_dkim_record("example.com", "google")
        self.assertEqual(calls.count((TARGET, "CNAME")), 1)

    def testCnameLookupFailureIgnored(self):
        """A failed CNAME lookup does not fail the check"""
        record = f"v=DKIM1; p={RSA_2048}"
        with _patch_dns(
            {(TARGET, "TXT"): [record], (TARGET, "CNAME"): dns.exception.Timeout()}
        ):
            result = query_dkim_record("example.com", "google")
        self.assertIsNone(result["cname"])
        self.assertEqual(result["record"], record)

    def testNxdomain(self):
        with (
            _patch_dns({(TARGET, "TXT"): dns.resolver.NXDOMAIN()}),
            self.assertRaisesRegex(DKIMRecordNotFound, "No DKIM key record"),
        ):
            query_dkim_record("example.com", "google")

    def testNoAnswer(self):
        with (
            _patch_dns({}),
            self.assertRaisesRegex(DKIMRecordNotFound, "has no TXT record"),
        ):
            query_dkim_record("example.com", "google")

    def testEmptyAnswer(self):
        with (
            _patch_dns({(TARGET, "TXT"): []}),
            self.assertRaisesRegex(DKIMRecordNotFound, "has no TXT record"),
        ):
            query_dkim_record("example.com", "google")

    def testDnsFailure(self):
        with (
            _patch_dns({(TARGET, "TXT"): dns.exception.Timeout()}),
            self.assertRaisesRegex(DKIMRecordNotFound, "Could not look up"),
        ):
            query_dkim_record("example.com", "google")

    def testMultipleRecords(self):
        """Selectors must have one TXT record (RFC 6376 s3.6.2.2)"""
        with (
            _patch_dns({(TARGET, "TXT"): [f"p={RSA_2048}", f"p={RSA_1024}"]}),
            self.assertRaisesRegex(MultipleDKIMRecords, "Multiple TXT"),
        ):
            query_dkim_record("example.com", "google")

    def testOtherVersionRecordsIgnored(self):
        """Records with a v= other than DKIM1 are discarded before counting
        (RFC 6376 s3.6.1), so a future-version record beside a DKIM1 record
        is not a multiple-record error"""
        record = f"v=DKIM1; p={RSA_2048}"
        with _patch_dns({(TARGET, "TXT"): ["v=DKIM3; p=abc", record]}):
            result = query_dkim_record("example.com", "google")
        self.assertEqual(result["record"], record)
        self.assertEqual(len(result["warnings"]), 1)
        self.assertIn("version other than DKIM1 were ignored", result["warnings"][0])

    def testOnlyOtherVersionRecords(self):
        with (
            _patch_dns({(TARGET, "TXT"): ["v = DKIM2 ; p=abc"]}),
            self.assertRaisesRegex(DKIMRecordNotFound, "has no TXT record"),
        ):
            query_dkim_record("example.com", "google")

    def testRecordsWithoutVersionStillCounted(self):
        with (
            _patch_dns({(TARGET, "TXT"): ["k=rsa; p=a", "vx=1; p=b"]}),
            self.assertRaises(MultipleDKIMRecords),
        ):
            query_dkim_record("example.com", "google")

    def testOsErrorReportedAsLookupFailure(self):
        """query_dns() re-raises OSError after its retries; that fails the
        selector instead of aborting the scan"""
        with (
            _patch_dns({(TARGET, "TXT"): OSError("network unreachable")}),
            self.assertRaisesRegex(DKIMRecordNotFound, "network unreachable"),
        ):
            query_dkim_record("example.com", "google")

    def testWildcardSpfAnswer(self):
        """A wildcard SPF answer gets the SPF diagnosis, not a not-found error"""
        with (
            _patch_dns({(TARGET, "TXT"): ["v=spf1 include:example.net -all"]}),
            self.assertRaisesRegex(
                SPFRecordFoundWhereDKIMRecordShouldBe, "answered by a wildcard"
            ),
        ):
            query_dkim_record("example.com", "google")

    def testSpfBesideDkimRecordIsIgnored(self):
        """An SPF record beside a DKIM1 record is ignored like any other
        non-DKIM1 record, without being reported as a future version"""
        record = f"v=DKIM1; p={RSA_2048}"
        with _patch_dns({(TARGET, "TXT"): ["v=spf1 -all", record]}):
            result = query_dkim_record("example.com", "google")
        self.assertEqual(result["record"], record)
        self.assertEqual(result["warnings"], [])

    def testIgnoredRecordsKeptInNotFoundError(self):
        with (
            _patch_dns({(TARGET, "TXT"): ["v=DKIM3; p=abc"]}),
            self.assertRaisesRegex(DKIMRecordNotFound, "(?s)were ignored.*v=DKIM3"),
        ):
            query_dkim_record("example.com", "google")

    def testIgnoredRecordsKeptInMultipleError(self):
        with (
            _patch_dns({(TARGET, "TXT"): ["p=a", "k=rsa; p=b", "v=DKIM3; p=c"]}),
            self.assertRaisesRegex(MultipleDKIMRecords, "(?s)were ignored.*v=DKIM3"),
        ):
            query_dkim_record("example.com", "google")

    def testCnameCheckIgnoresFutureVersions(self):
        """A future-version record at the CNAME target is filtered the same
        way as in the main lookup, so it does not cause a conflict warning"""
        record = f"v=DKIM1; p={RSA_2048}"
        esp = "s1.domainkey.esp.example.net"
        with _patch_dns(
            {
                (TARGET, "TXT"): [record],
                (TARGET, "CNAME"): [esp],
                (esp, "TXT"): [record, "v=DKIM3; p=abc"],
            }
        ):
            result = query_dkim_record("example.com", "google")
        self.assertEqual(result["warnings"], [])

    def testMultiLabelSelector(self):
        """Selectors may contain dots (RFC 6376 s3.1)"""
        target = "2024.eu._domainkey.example.com"
        with _patch_dns({(target, "TXT"): [f"p={RSA_2048}"]}):
            result = query_dkim_record("example.com", "2024.eu")
        self.assertEqual(result["record"], f"p={RSA_2048}")

    def testInvalidSelector(self):
        for selector in ("", "bad_selector", "-lead", "trail-", "a..b"):
            with (
                self.subTest(selector=selector),
                self.assertRaises(InvalidDKIMSelector),
            ):
                query_dkim_record("example.com", selector)


class TestCheckDKIM(unittest.TestCase):
    def testMixedResultsKeepOrder(self):
        """Each selector gets its own result, in the order given"""
        ed_key = _ed25519_key()
        with _patch_dns(
            {
                (TARGET, "TXT"): [f"v=DKIM1; p={RSA_2048}"],
                ("ed._domainkey.example.com", "TXT"): [
                    f"v=DKIM1; k=ed25519; p={ed_key}"
                ],
                ("old._domainkey.example.com", "TXT"): ["v=DKIM1; p="],
            }
        ):
            results = cast(
                Any, check_dkim("example.com", ["google", "ed", "old", "missing"])
            )
        self.assertEqual(
            [r["selector"] for r in results], ["google", "ed", "old", "missing"]
        )
        self.assertTrue(results[0]["valid"])
        self.assertEqual(results[0]["key_size"], 2048)
        self.assertTrue(results[1]["valid"])
        self.assertEqual(results[1]["key_type"], "ed25519")
        self.assertEqual(results[1]["dkim2"], {"usable": True, "warnings": []})
        self.assertFalse(results[2]["valid"])
        self.assertIn("revoked", results[2]["error"])
        self.assertEqual(results[2]["record"], "v=DKIM1; p=")
        self.assertFalse(results[3]["valid"])
        self.assertIsNone(results[3]["record"])

    def testDuplicateSelectorsCheckedOnce(self):
        with _patch_dns({(TARGET, "TXT"): [f"p={RSA_2048}"]}):
            results = check_dkim("example.com", ["google", "google", " google. "])
        self.assertEqual(len(results), 1)

    def testWarningsCombined(self):
        """Lookup warnings and parse warnings both reach the result"""
        esp = "s1.domainkey.esp.example.net"
        with _patch_dns(
            {
                (TARGET, "TXT"): [f"v=DKIM1; p={RSA_1024}"],
                (TARGET, "CNAME"): [esp],
                (esp, "TXT"): [f"v=DKIM1; p={RSA_2048}"],
            }
        ):
            result = cast(Any, check_dkim("example.com", ["google"])[0])
        self.assertTrue(result["valid"])
        self.assertEqual(result["cname"], esp)
        self.assertEqual(len(result["warnings"]), 2)

    def testBareStringIsOneSelector(self):
        """A str is not split into one selector per character"""
        with _patch_dns({(TARGET, "TXT"): [f"p={RSA_2048}"]}):
            results = cast(Any, check_dkim("example.com", "google"))
        self.assertEqual([r["selector"] for r in results], ["google"])
        self.assertTrue(results[0]["valid"])

    def testOsErrorDoesNotAbortOtherSelectors(self):
        with _patch_dns(
            {
                (TARGET, "TXT"): OSError("network unreachable"),
                ("s1._domainkey.example.com", "TXT"): [f"p={RSA_2048}"],
            }
        ):
            results = cast(Any, check_dkim("example.com", ["google", "s1"]))
        self.assertFalse(results[0]["valid"])
        self.assertTrue(results[1]["valid"])

    def testDkim1FailureKeepsDkim2Assessment(self):
        """An mldsa44 key is invalid for DKIM1 but keeps its DKIM2 result"""
        key = base64.b64encode(b"\x07" * 1312).decode()
        with _patch_dns({(TARGET, "TXT"): [f"v=DKIM1; k=mldsa44; p={key}"]}):
            result = cast(Any, check_dkim("example.com", ["google"])[0])
        self.assertFalse(result["valid"])
        self.assertIn("DKIM1 verifiers cannot use this key", result["error"])
        self.assertEqual(result["dkim2"], {"usable": True, "warnings": []})

    def testDkim1FailureKeepsWarnings(self):
        with _patch_dns({(TARGET, "TXT"): [f"v=DKIM1; h=sha1; p={RSA_1024}"]}):
            result = cast(Any, check_dkim("example.com", ["google"])[0])
        self.assertFalse(result["valid"])
        self.assertEqual(len(result["warnings"]), 2)
        self.assertTrue(result["dkim2"]["usable"])

    def testDkim1SyntaxErrorKeepsDkim2(self):
        with _patch_dns({(TARGET, "TXT"): [f"v=DKIM1; t=; p={RSA_2048}"]}):
            result = cast(Any, check_dkim("example.com", ["google"])[0])
        self.assertFalse(result["valid"])
        self.assertIn("t tag contains an empty item", result["error"])
        self.assertTrue(result["dkim2"]["usable"])

    def testRevokedKeyHasNoDkim2(self):
        with _patch_dns({(TARGET, "TXT"): ["v=DKIM1; p="]}):
            result = cast(Any, check_dkim("example.com", ["google"])[0])
        self.assertNotIn("dkim2", result)

    def testInvalidSelectorReportedAsError(self):
        result = cast(Any, check_dkim("example.com", ["bad_selector"])[0])
        self.assertFalse(result["valid"])
        self.assertIn("not a valid DKIM selector", result["error"])

    def testDescriptionsPassedThrough(self):
        with _patch_dns({(TARGET, "TXT"): [f"v=DKIM1; p={RSA_2048}"]}):
            result = cast(
                Any,
                check_dkim("example.com", ["google"], include_tag_descriptions=True)[0],
            )
        self.assertIn("description", result["tags"]["v"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
