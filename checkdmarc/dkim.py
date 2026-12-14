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

# RFC 6376 section 3.2: a folded line break (CRLF followed by a space or tab)
# is whitespace; once folds are removed, the only whitespace left is spaces
# and tabs, and any other character outside printable ASCII is not allowed
_FOLD_REGEX = re.compile(r"\r\n(?=[ \t])")
_INVALID_CHARACTER_REGEX = re.compile(r"[^\t\x20-\x7E]")

# Whitespace allowed inside base64 data, after folds are removed
_WHITESPACE_REGEX = re.compile(r"[ \t]+")

# RFC 6376 section 3.6.1: n= is a qp-section from RFC 2045 section 6.7:
# printable characters other than "=", spaces, and tabs, where "=" must
# start a hex-octet ("=" and two hexadecimal digits). RFC 2045 requires
# uppercase hex digits from encoders but lets robust decoders accept
# lowercase, so both are accepted here.
_QP_TEXT = r"(?:=[0-9A-Fa-f]{2}|[\x21-\x3C\x3E-\x7E])"
_QP_SECTION_REGEX = re.compile(rf"(?:{_QP_TEXT}(?:[ \t]*{_QP_TEXT})*)?")

# RFC 6376 section 2.10: base64string is base64 characters followed by an
# optional one or two "=" padding characters
_BASE64STRING_REGEX = re.compile(r"[A-Za-z0-9+/]+={0,2}")

# RFC 6376 section 3.6.1: items in the h=, s=, and t= lists are
# hyphenated-word = ALPHA [ *(ALPHA / DIGIT / "-") (ALPHA / DIGIT) ]
_HYPHENATED_WORD_REGEX = re.compile(r"[A-Za-z](?:[A-Za-z0-9\-]*[A-Za-z0-9])?")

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

# draft-ietf-dkim-dkim2-dns-03 section 4.2: an ML-DSA-44 key is the raw
# 1312-byte public key, with no SubjectPublicKeyInfo wrapper
DKIM_MLDSA44_KEY_BYTES = 1312

# draft-ietf-dkim-dkim2-spec-09 section 3.2: the RSA public exponent MUST be
# 65537 for DKIM2
DKIM2_RSA_PUBLIC_EXPONENT = 65537

# draft-ietf-dkim-dkim2-dns-03 section 4 deprecates these tags, and DKIM2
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


class _DKIMFailureOptional(TypedDict, total=False):
    # Present when the record parsed but DKIM1 verifiers cannot use the key,
    # because DKIM2 verifiers may still be able to
    dkim2: DKIM2Assessment


class DKIMFailure(_DKIMFailureOptional):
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
    return [item.strip(" \t") for item in value.split(":")]


def _is_spf_record(record: str) -> bool:
    """Tells whether a TXT record is an SPF record"""
    return record.strip().lower().startswith("v=spf1")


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
    except (dns.exception.DNSException, OSError) as error:
        # query_dns() re-raises socket-level OSErrors once its retries are
        # used up; either way this selector failed, not the whole scan
        raise DKIMRecordNotFound(f"Could not look up {target}: {error}")

    # RFC 6376 section 3.6.1 and draft-ietf-dkim-dkim2-dns-03 section 3:
    # records whose v= tag is not "DKIM1" are discarded before counting.
    # SPF records are set apart so that a wildcard SPF answer gets its own
    # diagnosis instead of being counted as a future DKIM version.
    spf_records = [r for r in records if _is_spf_record(r)]
    ignored = [r for r in records if _has_other_version(r) and not _is_spf_record(r)]
    records = [r for r in records if not _has_other_version(r)]
    ignored_note = ""
    if len(ignored) > 0:
        ignored_str = "\n\n".join(ignored)
        ignored_note = (
            f"TXT records at {target} with a version other than DKIM1 were "
            f"ignored (RFC 6376 section 3.6.1).\n\n{ignored_str}"
        )
        warnings.append(ignored_note)
    if len(records) == 0:
        if len(spf_records) > 0:
            raise SPFRecordFoundWhereDKIMRecordShouldBe(
                f"Found an SPF record at {target} where a DKIM key record "
                "should be; most likely, the selector does not exist and the "
                "request for TXT records was answered by a wildcard record."
            )
        message = f"{target} exists, but it has no TXT record holding a DKIM key."
        if ignored_note:
            message = f"{message} {ignored_note}"
        raise DKIMRecordNotFound(message)
    if len(records) > 1:
        # RFC 6376 section 3.6.2.2: "TXT RRs MUST be unique for a particular
        # selector name". With more than one, the result is undefined, so
        # receivers may pick either record.
        records_str = "\n\n".join(records)
        message = (
            f"Multiple TXT records were found at {target}. Only one is "
            "permitted, and receivers may use any of them (RFC 6376 section "
            f"3.6.2.2).\n\n{records_str}"
        )
        if ignored_note:
            message = f"{message}\n\n{ignored_note}"
        raise MultipleDKIMRecords(message)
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

    cname_warning = None
    if cname is not None:
        # Only a delegated selector can have a TXT/CNAME conflict. Skipping
        # the probe otherwise avoids a second CNAME lookup, which matters
        # because query_dns() does not cache failed lookups.
        cname_warning = _txt_cname_conflict_warning(
            target,
            record,
            record_kind="DKIM key",
            # Count only the records the main lookup would use
            is_record=lambda r: not _has_other_version(r),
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
        :exc:`checkdmarc.dkim.UnusableDKIMKey` - when the key cannot be used
        by DKIM1 verifiers.

        When the only problems are ones DKIM2 ignores (the h=, n=, s=, and t=
        tags, or an mldsa44 key), the ``DKIMSyntaxError`` or
        ``UnusableDKIMKey`` exception's ``data`` holds ``warnings`` and the
        ``dkim2`` assessment, because DKIM2 verifiers may still be able to
        use the key.
    """
    logger.debug("Parsing the DKIM key record")
    warnings: list[str] = []
    # RFC 6376 section 3.2: the only whitespace allowed is spaces, tabs, and
    # line breaks folded as CRLF followed by a space or tab (FWS). Folds are
    # removed first, so any other control character left is an error.
    record = _FOLD_REGEX.sub("", record)
    invalid_character = _INVALID_CHARACTER_REGEX.search(record)
    record = record.strip(" \t")
    if _is_spf_record(record):
        raise SPFRecordFoundWhereDKIMRecordShouldBe(
            "Found an SPF record where a DKIM key record should be; most "
            "likely, the selector does not exist and the request for TXT "
            "records was answered by a wildcard record."
        )
    if invalid_character is not None:
        raise DKIMSyntaxError(
            f"The record contains the character {invalid_character.group()!r}, "
            "which is not allowed. Only printable ASCII characters, spaces, "
            "tabs, and folded line breaks are permitted (RFC 6376 section 3.2)."
        )

    # RFC 6376 section 3.2: tag-list = tag-spec *( ";" tag-spec ) [ ";" ]
    raw_specs = record.split(";")
    if raw_specs[-1].strip(" \t") == "":
        # The optional trailing ";" leaves an empty final item
        raw_specs = raw_specs[:-1]
    raw_tags: dict[str, str] = {}
    order: list[str] = []
    for spec in raw_specs:
        # Values need no character check of their own: the whole-record
        # check above already allows only printable ASCII, spaces, and tabs,
        # and splitting on ";" removes the one visible character that
        # tag-value excludes (RFC 6376 section 3.2)
        name, separator, value = spec.partition("=")
        spec_text = spec.strip(" \t")
        name = name.strip(" \t")
        value = value.strip(" \t")
        if separator == "" or DKIM_TAG_NAME_REGEX.fullmatch(name) is None:
            raise DKIMSyntaxError(
                f"{spec_text!r} is not a valid tag=value pair (RFC 6376 section 3.2)."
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

    # Syntax problems in tags that DKIM2 ignores (h=, n=, s=, and t=, per
    # draft-ietf-dkim-dkim2-dns-03 section 4) make the record invalid for
    # DKIM1 only, so they are collected instead of raised, and the key still
    # gets its DKIM2 assessment
    dkim1_syntax_problems: list[str] = []

    # RFC 6376 section 3.6.1: the h=, s=, and t= tags are colon-separated
    # lists with at least one item, and every item is a hyphenated-word
    # ("*" is also allowed in s=)
    lists: dict[str, list[str]] = {}
    for name in ("h", "s", "t"):
        if name not in raw_tags:
            continue
        items = _split_list(raw_tags[name])
        for item in items:
            if (name == "s" and item == "*") or _HYPHENATED_WORD_REGEX.fullmatch(
                item
            ) is not None:
                continue
            dkim1_syntax_problems.append(
                f"The {name} tag contains "
                f"{'an empty item' if item == '' else f'the invalid item {item!r}'}"
                "; each item must be a word made of letters, digits, and "
                "hyphens (RFC 6376 section 3.6.1)."
            )
        lists[name] = items

    if "n" in raw_tags and _QP_SECTION_REGEX.fullmatch(raw_tags["n"]) is None:
        dkim1_syntax_problems.append(
            'The n tag is not valid quoted-printable text: each "=" must be '
            "followed by two hexadecimal digits (RFC 6376 section 3.6.1 and "
            "RFC 2045 section 6.7)."
        )

    tags: DKIMTags = {}
    for name in order:
        if name in lists:
            tags[name] = {"value": lists[name]}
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

    # DKIM1 and DKIM2 verifiers can disagree about one key: DKIM2 ignores the
    # h= and s= restrictions, and mldsa44 keys exist only for DKIM2. Problems
    # that rule the key out for only one of them are collected here, so that
    # a key unusable for DKIM1 still gets its DKIM2 assessment and vice versa.
    # Problems that rule it out for both raise right away.
    dkim1_problems: list[str] = []
    dkim2_problems: list[str] = []

    key_type = raw_tags.get("k", DKIM_TAGS["k"]["default"])
    if key_type not in _KNOWN_KEY_TYPES:
        # RFC 6376 section 6.1.2: a verifier that does not support the key
        # type fails the signature, so this key cannot be used
        raise UnusableDKIMKey(
            f'The key type "{key_type}" is not supported by receivers; use '
            '"rsa" (RFC 6376), "ed25519" (RFC 8463), or "mldsa44" (DKIM2 '
            f"only, {DKIM2_DNS_DRAFT})."
        )

    if "h" in lists:
        hashes = lists["h"]
        if "sha256" not in hashes:
            # RFC 8301 section 3.1: sha256 is the only hash receivers may
            # accept, so a key restricted to other hashes cannot be used
            dkim1_problems.append(
                "The h tag does not allow sha256, the only hash DKIM1 "
                "receivers accept (RFC 8301 section 3.1)."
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

    if "s" in lists:
        services = lists["s"]
        if "*" not in services and "email" not in services:
            dkim1_problems.append(
                'The s tag does not include "email" or "*", so DKIM1 '
                "receivers cannot use this key for email (RFC 6376 section "
                "3.6.1)."
            )

    testing = False
    if "t" in lists and "y" in lists["t"]:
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
    # RFC 6376 section 2.10 makes the "=" padding at the end of base64 data
    # optional, but strict base64 decoders require it, so the expected
    # padding is restored before decoding and its absence is a warning
    if _BASE64STRING_REGEX.fullmatch(key_data) is None:
        raise DKIMSyntaxError("The p tag is not valid base64 (RFC 6376 section 2.10).")
    unpadded = key_data.rstrip("=")
    expected_padding = -len(unpadded) % 4
    if len(key_data) - len(unpadded) != expected_padding:
        warnings.append(
            'The p tag\'s base64 data does not end with the standard "=" '
            "padding. RFC 6376 section 2.10 allows this, but some verifiers "
            "decode base64 strictly and may reject the key. Publish the key "
            "with its padding."
        )
    try:
        key_bytes = base64.b64decode(unpadded + "=" * expected_padding, validate=True)
    except (binascii.Error, ValueError):
        raise DKIMSyntaxError("The p tag is not valid base64 (RFC 6376 section 2.10).")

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
        # draft-ietf-dkim-dkim2-dns-03 sections 4.2 and 4.3: the p= value is
        # the raw 1312-byte ML-DSA-44 key, and any other length is malformed
        if len(key_bytes) != DKIM_MLDSA44_KEY_BYTES:
            raise UnusableDKIMKey(
                f"The ML-DSA-44 public key is {len(key_bytes)} bytes long; "
                f"it must be {DKIM_MLDSA44_KEY_BYTES} bytes "
                f"({DKIM2_DNS_DRAFT} section 4.3)."
            )
        # ML-DSA keys are not described by a bit length the way RSA keys
        # are, so report the public key size in bits for consistency
        key_size = DKIM_MLDSA44_KEY_BYTES * 8
        dkim1_problems.append(
            "mldsa44 keys are defined only for DKIM2, so DKIM1 verifiers "
            f"cannot use this key ({DKIM2_DNS_DRAFT} section 4.2)."
        )
    else:
        # RFC 6376 section 3.6.1 describes an ASN.1 DER RSAPublicKey, but
        # signers widely publish the SubjectPublicKeyInfo form instead and
        # receivers accept both (draft-ietf-dkim-dkim2-dns-03 sections 4.2
        # and 6 make both forms explicit)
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
            # made with RSA keys under 1024 bits valid. DKIM2 keeps the same
            # minimum (draft-ietf-dkim-dkim2-spec-09 section 3.2).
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
            dkim2_problems.append(
                f"The RSA public exponent is {exponent}; DKIM2 requires "
                f"{DKIM2_RSA_PUBLIC_EXPONENT} ({DKIM2_SPEC_DRAFT} section 3.2)."
            )

    dkim2_notes: list[str] = []
    deprecated = [name for name in order if name in DKIM2_DEPRECATED_TAGS]
    if len(deprecated) > 0:
        listed = ", ".join(f"{name}=" for name in deprecated)
        note = (
            f"The {listed} tag{'s are' if len(deprecated) > 1 else ' is'} "
            f"deprecated and ignored by DKIM2 verifiers ({DKIM2_DNS_DRAFT} "
            "section 4)."
        )
        if testing:
            note += (
                " Because t= is ignored, DKIM2 verifiers will not treat this "
                "key as being in testing mode."
            )
        dkim2_notes.append(note)
    dkim2: DKIM2Assessment = {
        "usable": len(dkim2_problems) == 0,
        "warnings": dkim2_problems + dkim2_notes,
    }

    # The record is usable enough to assess for DKIM2, so its DKIM2
    # assessment and warnings travel with the error for check_dkim() to report
    if len(dkim1_syntax_problems) > 0:
        raise DKIMSyntaxError(
            " ".join(dkim1_syntax_problems + dkim1_problems),
            data={"dkim2": dkim2, "warnings": warnings},
        )
    if len(dkim1_problems) > 0:
        raise UnusableDKIMKey(
            " ".join(dkim1_problems),
            data={"dkim2": dkim2, "warnings": warnings},
        )

    return {
        "tags": tags,
        "key_type": key_type,
        "key_size": key_size,
        "testing": testing,
        "warnings": warnings,
        "dkim2": dkim2,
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
        selectors (list): One or more DKIM selectors. A single ``str`` is
                          treated as one selector.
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
              - ``dkim2`` - Only when the record is well formed but DKIM1
                verifiers cannot use the key (for example, an ``mldsa44``
                key): ``usable`` and ``warnings`` for DKIM2 verifiers
    """
    domain = normalize_domain(domain)
    if isinstance(selectors, str):
        # A str is itself a sequence of characters, so treat a bare string as
        # one selector instead of checking each of its letters
        selectors = [selectors]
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
            if error.data is not None:
                # A well-formed key that only DKIM1 verifiers cannot use
                # still carries its warnings and DKIM2 assessment
                failure["warnings"] = warnings + error.data.get("warnings", [])
                if "dkim2" in error.data:
                    failure["dkim2"] = error.data["dkim2"]
            results.append(failure)
    return results
