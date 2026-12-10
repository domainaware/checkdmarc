"""DomainKeys Identified Mail (DKIM) key records"""

from __future__ import annotations

import base64
import binascii
import logging
import re
from collections.abc import Sequence
from typing import Literal, TypedDict

import dns.exception
import dns.resolver
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import load_der_public_key
from dns.nameserver import Nameserver

from checkdmarc._constants import (
    DEFAULT_DNS_MAX_RETRIES,
    DEFAULT_DNS_TIMEOUT,
)
from checkdmarc.utils import (
    _txt_cname_conflict_warning,
    normalize_domain,
    query_dns,
)

"""Copyright 2019-2023 Sean Whalen

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

   https://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License."""

logger = logging.getLogger(__name__)

# RFC 6376 section 3.1: a selector follows the "sub-domain" syntax, so it is
# one or more dot-separated labels made of letters, digits, and hyphens,
# where each label starts and ends with a letter or digit.
_SELECTOR_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9\-]*[A-Za-z0-9])?"
DKIM_SELECTOR_REGEX = re.compile(rf"{_SELECTOR_LABEL}(?:\.{_SELECTOR_LABEL})*")

# RFC 6376 section 3.2: tag-name = ALPHA *ALNUMPUNC, where ALNUMPUNC is a
# letter, digit, or underscore. Tag names are case-sensitive.
DKIM_TAG_NAME_REGEX = re.compile(r"[A-Za-z][A-Za-z0-9_]*")

# RFC 6376 section 3.2: tag-value is visible characters other than ";",
# with whitespace allowed only between them. This checks a value after its
# leading and trailing whitespace has been removed.
DKIM_TAG_VALUE_REGEX = re.compile(
    r"(?:[\x21-\x3A\x3C-\x7E](?:[ \t\r\n]*[\x21-\x3A\x3C-\x7E])*)?"
)

# Whitespace that RFC 6376 section 3.2 allows inside base64 data (FWS)
_WHITESPACE_REGEX = re.compile(r"[ \t\r\n]+")

# RFC 8301 section 3.2: signers MUST use RSA keys of at least 1024 bits and
# SHOULD use keys of at least 2048 bits
DKIM_RSA_MINIMUM_KEY_BITS = 1024
DKIM_RSA_RECOMMENDED_KEY_BITS = 2048

# RFC 8463 section 4.2: an Ed25519 key is 256 bits (32 bytes)
DKIM_ED25519_KEY_BYTES = 32

# DKIM2 is still an Internet-Draft. The DKIM2 checks below follow
# draft-ietf-dkim-dkim2-dns-03 (key records, shared by DKIM1 and DKIM2) and
# draft-ietf-dkim-dkim2-spec-09 (signing rules). They are reported in a
# separate "dkim2" result so that DKIM1 results stay based on published RFCs,
# and so they are easy to update as the drafts change.
DKIM2_DNS_DRAFT = "draft-ietf-dkim-dkim2-dns-03"
DKIM2_SPEC_DRAFT = "draft-ietf-dkim-dkim2-spec-09"

# draft-ietf-dkim-dkim2-dns-03 section 3.6.1: an ML-DSA-44 key is the raw
# 1312-byte public key, with no SubjectPublicKeyInfo wrapper
DKIM_MLDSA44_KEY_BYTES = 1312

# draft-ietf-dkim-dkim2-spec-09 section 3.2: the RSA public exponent MUST be
# 65537 for DKIM2
DKIM2_RSA_PUBLIC_EXPONENT = 65537

# draft-ietf-dkim-dkim2-dns-03 section 6 deprecates these tags, and DKIM2
# verifiers ignore them
DKIM2_DEPRECATED_TAGS = ("h", "n", "s", "t")

DKIM_TAGS = {
    "v": {
        "name": "Version",
        "description": "The version of the DKIM key record. When present it "
        'must be "DKIM1" and must be the first tag in the record.',
        "default": "DKIM1",
    },
    "h": {
        "name": "Acceptable hash algorithms",
        "description": "A colon-separated list of hash algorithms that may "
        "be used with this key. When omitted, all algorithms are allowed.",
    },
    "k": {
        "name": "Key type",
        "description": 'The type of the public key: "rsa" (RFC 6376), '
        '"ed25519" (RFC 8463), or "mldsa44" (DKIM2 only, '
        f"{DKIM2_DNS_DRAFT}).",
        "default": "rsa",
    },
    "n": {
        "name": "Notes",
        "description": "Notes for administrators. Not read by any program.",
    },
    "p": {
        "name": "Public key data",
        "description": "The base64-encoded public key. An empty value means "
        "the key has been revoked.",
    },
    "s": {
        "name": "Service type",
        "description": "A colon-separated list of services this key applies "
        'to: "*" (all, the default) or "email".',
        "default": "*",
    },
    "t": {
        "name": "Flags",
        "description": 'A colon-separated list of flags. "y" means the '
        "domain is testing DKIM and receivers must treat its signed mail "
        'like unsigned mail. "s" means the i= domain in signatures must '
        "exactly match the d= domain, with no subdomains.",
    },
}

_KNOWN_KEY_TYPES = ("rsa", "ed25519", "mldsa44")
_KNOWN_HASH_ALGORITHMS = ("sha1", "sha256")


class DKIMError(Exception):
    """Raised when a fatal DKIM error occurs"""

    def __init__(self, msg: str, data: dict | None = None):
        """
        Args:
            msg (str): The error message
            data (dict): A dictionary of data to include in the results
        """
        self.data = data
        Exception.__init__(self, msg)


class DKIMRecordNotFound(DKIMError):
    """Raised when a DKIM key record could not be found"""


class InvalidDKIMSelector(DKIMError):
    """Raised when a DKIM selector is not valid sub-domain syntax"""


class MultipleDKIMRecords(DKIMError):
    """Raised when more than one TXT record exists for a selector"""


class SPFRecordFoundWhereDKIMRecordShouldBe(DKIMError):
    """Raised when an SPF record is found where a DKIM key record should be"""


class DKIMSyntaxError(DKIMError):
    """Raised when a DKIM key record does not follow the RFC 6376 syntax"""


class DKIMKeyRevoked(DKIMError):
    """Raised when a DKIM key record has an empty p= tag, which means the key
    has been revoked"""


class UnusableDKIMKey(DKIMError):
    """Raised when a DKIM key record is well formed but receivers cannot use
    it to verify email signatures"""


class DKIMQueryResult(TypedDict):
    record: str
    cname: str | None
    warnings: list[str]


class _DKIMTagValueOptional(TypedDict, total=False):
    description: str


class DKIMTagValue(_DKIMTagValueOptional):
    value: str | list[str]


DKIMTags = dict[str, DKIMTagValue]


class DKIM2Assessment(TypedDict):
    """Whether DKIM2 verifiers can use a key record, per the DKIM2 drafts"""

    usable: bool
    warnings: list[str]


class ParsedDKIMRecord(TypedDict):
    tags: DKIMTags
    key_type: str
    key_size: int | None
    testing: bool
    warnings: list[str]
    dkim2: DKIM2Assessment


class DKIMFailure(TypedDict):
    selector: str
    valid: Literal[False]
    error: str
    # The record and parsed tags are included when the error was found
    # after the record had been retrieved
    record: str | None
    cname: str | None
    warnings: list[str]


class DKIMSuccess(TypedDict):
    selector: str
    valid: Literal[True]
    record: str
    cname: str | None
    tags: DKIMTags
    key_type: str
    key_size: int | None
    testing: bool
    warnings: list[str]
    dkim2: DKIM2Assessment


DKIMResult = DKIMSuccess | DKIMFailure


def _split_list(value: str) -> list[str]:
    """Splits a colon-separated tag value, ignoring whitespace around items
    (RFC 6376 section 3.6.1 allows FWS around the ":" separators)"""
    return [item.strip() for item in value.split(":")]


def _has_other_version(record: str) -> bool:
    """Tells whether a TXT record starts with a v= tag other than DKIM1"""
    name, separator, rest = record.strip().partition("=")
    if separator == "" or name.strip() != "v":
        return False
    return rest.split(";", 1)[0].strip() != "DKIM1"


def query_dkim_record(
    domain: str,
    selector: str,
    *,
    nameservers: Sequence[str | Nameserver] | None = None,
    resolver: dns.resolver.Resolver | None = None,
    timeout: float = DEFAULT_DNS_TIMEOUT,
    retries: int = DEFAULT_DNS_MAX_RETRIES,
) -> DKIMQueryResult:
    """
    Queries DNS for the DKIM key record at ``selector._domainkey.domain``

    Args:
        domain (str): A domain name
        selector (str): The DKIM selector
        nameservers (list): A list of nameservers to query
        resolver (dns.resolver.Resolver): A resolver object to use for DNS
                                          requests
        timeout (float): number of seconds to wait for an answer from DNS
        retries (int): The number of times to retry on timeout or other
                       transient errors

    Returns:
        dict: a ``dict`` with the following keys:
                     - ``record`` - the unparsed DKIM key record
                     - ``cname`` - the CNAME target the record was found
                       through, or ``None`` (common when an email service
                       provider hosts the key)
                     - ``warnings`` - warning conditions found

    Raises:
        :exc:`checkdmarc.dkim.InvalidDKIMSelector`
        :exc:`checkdmarc.dkim.DKIMRecordNotFound`
        :exc:`checkdmarc.dkim.MultipleDKIMRecords`
    """
    domain = normalize_domain(domain)
    selector = selector.strip().rstrip(".")
    if DKIM_SELECTOR_REGEX.fullmatch(selector) is None:
        raise InvalidDKIMSelector(
            f"{selector!r} is not a valid DKIM selector (RFC 6376 section 3.1)."
        )
    target = f"{selector}._domainkey.{domain}"
    logger.debug(f"Checking for a DKIM key record at {target}")
    warnings: list[str] = []
    try:
        # RFC 6376 section 3.6.2.2: the strings of one TXT record are joined
        # with no whitespace between them, which query_dns does
        records = query_dns(
            target,
            "TXT",
            nameservers=nameservers,
            resolver=resolver,
            timeout=timeout,
            retries=retries,
        )
    except dns.resolver.NXDOMAIN:
        raise DKIMRecordNotFound(f"No DKIM key record exists at {target}.")
    except dns.resolver.NoAnswer:
        raise DKIMRecordNotFound(
            f"{target} exists, but it has no TXT record holding a DKIM key."
        )
    except dns.exception.DNSException as error:
        raise DKIMRecordNotFound(f"Could not look up {target}: {error}")

    # RFC 6376 section 3.6.1 and draft-ietf-dkim-dkim2-dns-03 section 3.6.2.2:
    # records whose v= tag is not "DKIM1" are discarded before counting
    ignored = [r for r in records if _has_other_version(r)]
    records = [r for r in records if not _has_other_version(r)]
    if len(ignored) > 0:
        ignored_str = "\n\n".join(ignored)
        warnings.append(
            f"TXT records at {target} with a version other than DKIM1 were "
            f"ignored (RFC 6376 section 3.6.1).\n\n{ignored_str}"
        )
    if len(records) == 0:
        raise DKIMRecordNotFound(
            f"{target} exists, but it has no TXT record holding a DKIM key."
        )
    if len(records) > 1:
        # RFC 6376 section 3.6.2.2: "TXT RRs MUST be unique for a particular
        # selector name". With more than one, the result is undefined, so
        # receivers may pick either record.
        records_str = "\n\n".join(records)
        raise MultipleDKIMRecords(
            f"Multiple TXT records were found at {target}. Only one is "
            "permitted, and receivers may use any of them (RFC 6376 section "
            f"3.6.2.2).\n\n{records_str}"
        )
    record = records[0]

    cname = None
    try:
        cnames = query_dns(
            target,
            "CNAME",
            nameservers=nameservers,
            resolver=resolver,
            timeout=timeout,
            retries=retries,
        )
        if len(cnames) > 0:
            cname = cnames[0]
    except (dns.exception.DNSException, OSError) as error:
        # No CNAME means the record is not delegated, and a failed lookup
        # only loses that detail; the TXT record was already found above.
        # query_dns() re-raises socket-level OSErrors once its retries are
        # used up.
        logger.debug(f"CNAME lookup for {target} failed: {error}")

    cname_warning = _txt_cname_conflict_warning(
        target,
        record,
        record_kind="DKIM key",
        is_record=lambda r: True,
        multiple_records_outcome=(
            "may use any of them, because the result is undefined "
            "(RFC 6376 section 3.6.2.2)"
        ),
        lookup=query_dns,
        nameservers=nameservers,
        resolver=resolver,
        timeout=timeout,
        retries=retries,
    )
    if cname_warning is not None:
        warnings.append(cname_warning)

    return {"record": record, "cname": cname, "warnings": warnings}


def parse_dkim_record(
    record: str,
    *,
    include_tag_descriptions: bool = False,
) -> ParsedDKIMRecord:
    """
    Parses a DKIM key record and checks that its public key can be used

    Args:
        record (str): A DKIM key record
        include_tag_descriptions (bool): Include descriptions in parsed results

    Returns:
        dict: a ``dict`` with the following keys:
         - ``tags`` - a ``dict`` of DKIM tags

           - ``value`` - The tag value (``h``, ``s``, and ``t`` are lists)
           - ``description`` - A description of the tag

         - ``key_type`` - ``rsa``, ``ed25519``, or ``mldsa44``
         - ``key_size`` - The key length in bits
         - ``testing`` - ``True`` when the ``t=y`` flag is set
         - ``warnings`` - A ``list`` of warnings
         - ``dkim2`` - Whether DKIM2 verifiers can use the key, based on the
           DKIM2 Internet-Drafts

           - ``usable`` - ``False`` when a DKIM2 rule rules the key out
           - ``warnings`` - A ``list`` of DKIM2-specific warnings

         .. note::
            ``description`` is only included if
            ``include_tag_descriptions`` is set to ``True``

    Raises:
        :exc:`checkdmarc.dkim.SPFRecordFoundWhereDKIMRecordShouldBe`
        :exc:`checkdmarc.dkim.DKIMSyntaxError`
        :exc:`checkdmarc.dkim.DKIMKeyRevoked`
        :exc:`checkdmarc.dkim.UnusableDKIMKey`
    """
    logger.debug("Parsing the DKIM key record")
    warnings: list[str] = []
    record = record.strip()
    if record.lower().startswith("v=spf1"):
        raise SPFRecordFoundWhereDKIMRecordShouldBe(
            "Found an SPF record where a DKIM key record should be; most "
            "likely, the selector does not exist and the request for TXT "
            "records was answered by a wildcard record."
        )

    # RFC 6376 section 3.2: tag-list = tag-spec *( ";" tag-spec ) [ ";" ]
    raw_specs = record.split(";")
    if raw_specs[-1].strip() == "":
        # The optional trailing ";" leaves an empty final item
        raw_specs = raw_specs[:-1]
    raw_tags: dict[str, str] = {}
    order: list[str] = []
    for spec in raw_specs:
        name, separator, value = spec.partition("=")
        name = name.strip()
        value = value.strip()
        if separator == "" or DKIM_TAG_NAME_REGEX.fullmatch(name) is None:
            raise DKIMSyntaxError(
                f"{spec.strip()!r} is not a valid tag=value pair "
                "(RFC 6376 section 3.2)."
            )
        if DKIM_TAG_VALUE_REGEX.fullmatch(value) is None:
            raise DKIMSyntaxError(
                f"The value of the {name} tag contains characters that are "
                "not allowed (RFC 6376 section 3.2)."
            )
        if name in raw_tags:
            # RFC 6376 section 3.2: "Tags with duplicate names MUST NOT
            # occur within a single tag-list; if a tag name does occur more
            # than once, the entire tag-list is invalid."
            raise DKIMSyntaxError(
                f"The {name} tag appears more than once, which makes the "
                "whole record invalid (RFC 6376 section 3.2)."
            )
        raw_tags[name] = value
        order.append(name)

    # RFC 6376 section 3.6.1: v= is optional, but when present it must be
    # the first tag and must be exactly "DKIM1"; other records are discarded
    if "v" in raw_tags:
        if order[0] != "v":
            raise DKIMSyntaxError(
                "The v tag must be the first tag in the record "
                "(RFC 6376 section 3.6.1)."
            )
        if raw_tags["v"] != "DKIM1":
            raise DKIMSyntaxError(
                f'The version must be "DKIM1", not "{raw_tags["v"]}" '
                "(RFC 6376 section 3.6.1)."
            )

    if "p" not in raw_tags:
        raise DKIMSyntaxError(
            "The record is missing the required p tag (RFC 6376 section 3.6.1)."
        )

    tags: DKIMTags = {}
    for name in order:
        if name in ("h", "s", "t"):
            tags[name] = {"value": _split_list(raw_tags[name])}
        elif name == "p":
            tags[name] = {"value": _WHITESPACE_REGEX.sub("", raw_tags[name])}
        else:
            tags[name] = {"value": raw_tags[name]}
        if name not in DKIM_TAGS:
            # RFC 6376 section 3.6.1: unknown tags MUST be ignored
            warnings.append(f"Unknown tag {name} was ignored (RFC 6376 section 3.6.1).")
    if include_tag_descriptions:
        for name, tag in tags.items():
            if name in DKIM_TAGS:
                tag["description"] = DKIM_TAGS[name]["description"]

    key_type = raw_tags.get("k", DKIM_TAGS["k"]["default"])
    if key_type not in _KNOWN_KEY_TYPES:
        # RFC 6376 section 6.1.2: a verifier that does not support the key
        # type fails the signature, so this key cannot be used
        raise UnusableDKIMKey(
            f'The key type "{key_type}" is not supported by receivers; use '
            '"rsa" (RFC 6376), "ed25519" (RFC 8463), or "mldsa44" (DKIM2 '
            f"only, {DKIM2_DNS_DRAFT})."
        )

    if "h" in raw_tags:
        hashes = _split_list(raw_tags["h"])
        if "sha256" not in hashes:
            # RFC 8301 section 3.1: sha256 is the only hash receivers may
            # accept, so a key restricted to other hashes cannot be used
            raise UnusableDKIMKey(
                "The h tag does not allow sha256, the only hash receivers "
                "accept (RFC 8301 section 3.1)."
            )
        if "sha1" in hashes:
            warnings.append(
                "The h tag allows sha1, which must not be used for signing "
                "or verifying (RFC 8301 section 3.1). Remove it."
            )
        for hash_name in hashes:
            if hash_name not in _KNOWN_HASH_ALGORITHMS:
                warnings.append(
                    f"Unknown hash algorithm {hash_name} in the h tag was "
                    "ignored (RFC 6376 section 3.6.1)."
                )

    if "s" in raw_tags:
        services = _split_list(raw_tags["s"])
        if "*" not in services and "email" not in services:
            raise UnusableDKIMKey(
                'The s tag does not include "email" or "*", so this key '
                "cannot be used for email (RFC 6376 section 3.6.1)."
            )

    testing = False
    if "t" in raw_tags:
        flags = _split_list(raw_tags["t"])
        if "y" in flags:
            testing = True
            warnings.append(
                "The t=y flag marks this key as being in testing mode, so "
                "receivers must treat mail it signs like unsigned mail "
                "(RFC 6376 section 3.6.1). Remove the flag once testing is "
                "complete."
            )

    key_data = str(tags["p"]["value"])
    if key_data == "":
        # RFC 6376 section 3.6.1: "An empty value means that this public key
        # has been revoked."
        raise DKIMKeyRevoked(
            "The p tag is empty, which means this key has been revoked "
            "(RFC 6376 section 3.6.1)."
        )
    try:
        key_bytes = base64.b64decode(key_data, validate=True)
    except (binascii.Error, ValueError):
        raise DKIMSyntaxError("The p tag is not valid base64 (RFC 6376 section 3.6.1).")

    dkim2_usable = True
    dkim2_warnings: list[str] = []
    key_size: int | None
    if key_type == "ed25519":
        # RFC 8463 section 4.2: the p= value is the raw 32-byte Ed25519 key
        if len(key_bytes) != DKIM_ED25519_KEY_BYTES:
            raise UnusableDKIMKey(
                f"The Ed25519 public key is {len(key_bytes)} bytes long; it "
                f"must be {DKIM_ED25519_KEY_BYTES} bytes "
                "(RFC 8463 section 4.2)."
            )
        key_size = DKIM_ED25519_KEY_BYTES * 8
    elif key_type == "mldsa44":
        # draft-ietf-dkim-dkim2-dns-03 sections 3.6.1 and 8: the p= value is
        # the raw 1312-byte ML-DSA-44 key, and any other length is malformed
        if len(key_bytes) != DKIM_MLDSA44_KEY_BYTES:
            raise UnusableDKIMKey(
                f"The ML-DSA-44 public key is {len(key_bytes)} bytes long; "
                f"it must be {DKIM_MLDSA44_KEY_BYTES} bytes "
                f"({DKIM2_DNS_DRAFT} section 3.6.1)."
            )
        # ML-DSA keys are not described by a bit length the way RSA keys
        # are, so report the public key size in bits for consistency
        key_size = DKIM_MLDSA44_KEY_BYTES * 8
        warnings.append(
            "mldsa44 keys are defined only for DKIM2, so DKIM1 verifiers "
            f"cannot use this key ({DKIM2_DNS_DRAFT} section 3.6.1)."
        )
    else:
        # RFC 6376 section 3.6.1 describes an ASN.1 DER RSAPublicKey, but
        # signers widely publish the SubjectPublicKeyInfo form instead and
        # receivers accept both (draft-ietf-dkim-dkim2-dns-03 section 6
        # makes both forms explicit, resolving RFC 6376 errata 3017, 6674,
        # and 7001)
        try:
            public_key = load_der_public_key(key_bytes)
        except (ValueError, UnsupportedAlgorithm):
            raise UnusableDKIMKey(
                "The p tag does not contain a valid RSA public key "
                "(RFC 6376 section 3.6.1)."
            )
        if not isinstance(public_key, rsa.RSAPublicKey):
            raise UnusableDKIMKey(
                "The p tag holds a public key that is not RSA, but the key "
                'type is "rsa".'
            )
        key_size = public_key.key_size
        if key_size < DKIM_RSA_MINIMUM_KEY_BITS:
            # RFC 8301 section 3.2: verifiers MUST NOT consider signatures
            # made with RSA keys under 1024 bits valid
            raise UnusableDKIMKey(
                f"The RSA key is {key_size} bits; receivers reject keys "
                f"under {DKIM_RSA_MINIMUM_KEY_BITS} bits "
                "(RFC 8301 section 3.2)."
            )
        if key_size < DKIM_RSA_RECOMMENDED_KEY_BITS:
            warnings.append(
                f"The RSA key is {key_size} bits. Keys of at least "
                f"{DKIM_RSA_RECOMMENDED_KEY_BITS} bits are recommended "
                "(RFC 8301 section 3.2)."
            )
        exponent = public_key.public_numbers().e
        if exponent != DKIM2_RSA_PUBLIC_EXPONENT:
            dkim2_usable = False
            dkim2_warnings.append(
                f"The RSA public exponent is {exponent}; DKIM2 requires "
                f"{DKIM2_RSA_PUBLIC_EXPONENT} ({DKIM2_SPEC_DRAFT} section 3.2)."
            )

    if order[0] != "v":
        # The drafts disagree here. draft-ietf-dkim-dkim2-dns-03 section
        # 3.6.1 keeps v= optional, but draft-ietf-dkim-dkim2-spec-09 section
        # 3.7 says key records not beginning with "v=DKIM1" are ignored.
        # Starting with v=DKIM1 satisfies both.
        dkim2_warnings.append(
            'The record does not begin with "v=DKIM1". '
            f"{DKIM2_SPEC_DRAFT} section 3.7 says DKIM2 verifiers ignore "
            f"such records, although {DKIM2_DNS_DRAFT} section 3.6.1 keeps "
            'v= optional. Add "v=DKIM1;" to the start of the record.'
        )
    deprecated = [name for name in order if name in DKIM2_DEPRECATED_TAGS]
    if len(deprecated) > 0:
        listed = ", ".join(f"{name}=" for name in deprecated)
        note = (
            f"The {listed} tag{'s are' if len(deprecated) > 1 else ' is'} "
            f"deprecated and ignored by DKIM2 verifiers ({DKIM2_DNS_DRAFT} "
            "section 6)."
        )
        if testing:
            note += (
                " Because t= is ignored, DKIM2 verifiers will not treat this "
                "key as being in testing mode."
            )
        dkim2_warnings.append(note)

    return {
        "tags": tags,
        "key_type": key_type,
        "key_size": key_size,
        "testing": testing,
        "warnings": warnings,
        "dkim2": {"usable": dkim2_usable, "warnings": dkim2_warnings},
    }


def check_dkim(
    domain: str,
    selectors: Sequence[str],
    *,
    include_tag_descriptions: bool = False,
    nameservers: Sequence[str | Nameserver] | None = None,
    resolver: dns.resolver.Resolver | None = None,
    timeout: float = DEFAULT_DNS_TIMEOUT,
    retries: int = DEFAULT_DNS_MAX_RETRIES,
) -> list[DKIMResult]:
    """
    Checks the DKIM key record for each given selector.

    DKIM selectors cannot be discovered from DNS, so only the selectors
    passed in are checked.

    Args:
        domain (str): A domain name
        selectors (list): One or more DKIM selectors
        include_tag_descriptions (bool): Include descriptions in parsed results
        nameservers (list): A list of nameservers to query
        resolver (dns.resolver.Resolver): A resolver object to use for DNS
                                          requests
        timeout (float): number of seconds to wait for an answer from DNS
        retries (int): The number of times to retry on timeout or other
                       transient errors

    Returns:
        list: One ``dict`` per selector, in the order given, with these keys:

              - ``selector`` - The selector
              - ``valid`` - ``True``
              - ``record`` - The unparsed record
              - ``cname`` - The CNAME target, or ``None``
              - ``tags`` - A dictionary of tags and values
              - ``key_type`` - ``rsa``, ``ed25519``, or ``mldsa44``
              - ``key_size`` - The key length in bits
              - ``testing`` - ``True`` when the ``t=y`` flag is set
              - ``warnings`` - A ``list`` of warnings
              - ``dkim2`` - ``usable`` and ``warnings`` for DKIM2 verifiers,
                based on the DKIM2 Internet-Drafts

              If an error occurs, the ``dict`` has these keys:

              - ``selector`` - The selector
              - ``valid`` - ``False``
              - ``error`` - The error message
              - ``record`` - The unparsed record, or ``None`` if none was
                found
              - ``cname`` - The CNAME target, or ``None``
              - ``warnings`` - warning conditions found before the error
    """
    domain = normalize_domain(domain)
    results: list[DKIMResult] = []
    seen: set[str] = set()
    for selector in selectors:
        selector = selector.strip().rstrip(".")
        if selector in seen:
            continue
        seen.add(selector)
        record: str | None = None
        cname: str | None = None
        warnings: list[str] = []
        try:
            query_results = query_dkim_record(
                domain,
                selector,
                nameservers=nameservers,
                resolver=resolver,
                timeout=timeout,
                retries=retries,
            )
            record = query_results["record"]
            cname = query_results["cname"]
            warnings = query_results["warnings"]
            parsed = parse_dkim_record(
                record, include_tag_descriptions=include_tag_descriptions
            )
            warnings += parsed["warnings"]
            success: DKIMSuccess = {
                "selector": selector,
                "valid": True,
                "record": record,
                "cname": cname,
                "tags": parsed["tags"],
                "key_type": parsed["key_type"],
                "key_size": parsed["key_size"],
                "testing": parsed["testing"],
                "warnings": warnings,
                "dkim2": parsed["dkim2"],
            }
            results.append(success)
        except DKIMError as error:
            failure: DKIMFailure = {
                "selector": selector,
                "valid": False,
                "error": str(error),
                "record": record,
                "cname": cname,
                "warnings": warnings,
            }
            results.append(failure)
    return results
