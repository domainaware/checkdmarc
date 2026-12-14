"""Validates and parses email-related DNS records"""

from __future__ import annotations

import json
import logging
import warnings as _warnings
from collections.abc import Sequence
from csv import DictWriter
from io import StringIO
from time import sleep
from typing import TypedDict

import dns.resolver
from dns.nameserver import Nameserver

import checkdmarc._constants
from checkdmarc._constants import (
    DEFAULT_DNS_MAX_RETRIES,
    DEFAULT_DNS_TIMEOUT,
)
from checkdmarc._constants import (
    RECOMMENDED_DNS_NAMESERVERS as RECOMMENDED_DNS_NAMESERVERS,
)
from checkdmarc.bimi import BIMICheckResult, check_bimi
from checkdmarc.dkim import DKIMResult, check_dkim
from checkdmarc.dmarc import DMARCErrorResults, DMARCResults, check_dmarc
from checkdmarc.dnssec import check_dnssec
from checkdmarc.dnssec import test_dnssec as test_dnssec
from checkdmarc.mta_sts import MTASTSCheckResult, check_mta_sts
from checkdmarc.mta_sts import MTASTSCheckResults as MTASTSCheckResults
from checkdmarc.smtp import MXResults, check_mx
from checkdmarc.smtp_tls_reporting import (
    SMTPTLSReportingResult,
    check_smtp_tls_reporting,
)
from checkdmarc.smtp_tls_reporting import (
    SMTPTLSReportingResults as SMTPTLSReportingResults,
)
from checkdmarc.soa import SOARecordResults, check_soa
from checkdmarc.spf import SPFRecordResults, check_spf
from checkdmarc.utils import (
    DNSException,
    NameserverResult,
    NameserverResultError,
    get_base_domain,
    get_nameservers,
    normalize_domain,
)
from checkdmarc.utils import (
    MXHost as MXHost,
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


__version__ = checkdmarc._constants.__version__


class _DomainCheckResultOptional(TypedDict, total=False):
    """Optional fields for DomainCheckResult"""

    bimi: BIMICheckResult
    dkim: list[DKIMResult]


class DomainCheckResult(_DomainCheckResultOptional):
    """Result of checking a single domain"""

    domain: str
    base_domain: str
    dnssec: bool
    soa: SOARecordResults
    ns: NameserverResult
    mx: MXResults
    spf: SPFRecordResults
    dmarc: DMARCResults | DMARCErrorResults
    smtp_tls_reporting: SMTPTLSReportingResult
    mta_sts: MTASTSCheckResult


def check_domains(
    domains: list[str],
    *,
    parked: bool = False,
    approved_nameservers: Sequence[str | Nameserver] | None = None,
    approved_mx_hostnames: list[str] | None = None,
    check_mx_tls: bool = False,
    skip_tls: bool | None = None,
    bimi_selector: str = "default",
    dkim_selectors: Sequence[str] | None = None,
    include_tag_descriptions: bool = False,
    nameservers: Sequence[str | Nameserver] | None = None,
    resolver: dns.resolver.Resolver | None = None,
    timeout: float = DEFAULT_DNS_TIMEOUT,
    retries: int = DEFAULT_DNS_MAX_RETRIES,
    wait: float = 0.0,
) -> DomainCheckResult | list[DomainCheckResult]:
    """
    Check the given domains for email security records (SPF, DMARC, MX/STARTTLS,
    DNSSEC, SOA, NS, MTA-STS, SMTP TLS Reporting, BIMI, and optionally DKIM),
    parse them, and return the results

    Args:
        domains (list): A list of domains to check
        parked (bool): Indicates that the domains are parked
        approved_nameservers (list): A list of approved nameserver substrings
        approved_mx_hostnames (list): A list of approved MX hostname substrings
        check_mx_tls (bool): Test each MX host for STARTTLS and TLS support
                             (off by default)
        skip_tls (bool): Deprecated, no effect — TLS testing is opt-in via
                         ``check_mx_tls``
        bimi_selector (str): The BIMI selector to test
        dkim_selectors (list): DKIM selectors to check on each domain. DKIM
                               selectors cannot be discovered from DNS, so
                               DKIM is only checked when they are given.
        include_tag_descriptions (bool): Include descriptions of
                                               tags and/or tag values in the
                                               results
        nameservers (list): A list of nameservers to query
        resolver (dns.resolver.Resolver): A resolver object to use for DNS
                                          requests
        timeout (float): number of seconds to wait for an answer from DNS
        retries (int): The number of times to retry on timeout or other transient errors
        wait (float): number of seconds to wait between processing domains

    Returns:
       A single ``DomainCheckResult`` (when one domain is provided) or a
       ``list`` of ``DomainCheckResult`` (when multiple domains are provided).

       Each ``DomainCheckResult`` contains:

       - ``domain`` - The domain name
       - ``base_domain`` - The base domain
       - ``dnssec`` - ``True`` when the domain's zone has a DS record at its
         parent and the zone's DNSKEY and record signatures verify against
         it; ``False`` for unsigned or broken zones (bool — see
         :func:`checkdmarc.dnssec.check_dnssec` for the trust assumptions)
       - ``soa`` - Start of Authority record information
       - ``ns`` - Nameserver information and warnings
       - ``mx`` - Mail exchanger records and STARTTLS test results
       - ``spf`` - SPF record validation results
       - ``dmarc`` - DMARC record validation results
       - ``smtp_tls_reporting`` - SMTP TLS reporting configuration
       - ``mta_sts`` - MTA-STS policy validation results
       - ``bimi`` - BIMI record validation results (optional, only if bimi_selector is not None)
       - ``dkim`` - A list of DKIM key record results, one per selector
         (optional, only if dkim_selectors is given)
    """
    if skip_tls is not None:
        _warnings.warn(
            "The skip_tls parameter is deprecated and has no effect; "
            "TLS testing is opt-in via check_mx_tls",
            DeprecationWarning,
            stacklevel=2,
        )
    domains = sorted(
        {normalize_domain(d.rstrip(".\r\n").strip().split(",")[0]) for d in domains}
    )
    not_domains = []
    for domain in domains:
        if "." not in domain:
            not_domains.append(domain)
    for domain in not_domains:
        domains.remove(domain)
    while "" in domains:
        domains.remove("")
    results = []
    for domain in domains:
        domain = normalize_domain(domain)
        logger.debug(f"Checking: {domain}")

        domain_results = {
            "domain": domain,
            "base_domain": get_base_domain(domain),
            "dnssec": None,
            "soa": {},
            "ns": [],
            "mx": [],
        }

        domain_results["dnssec"] = check_dnssec(
            domain, nameservers=nameservers, timeout=timeout
        )
        domain_results["soa"] = check_soa(
            domain, nameservers=nameservers, resolver=resolver, timeout=timeout
        )

        domain_results["ns"] = check_ns(
            domain,
            approved_nameservers=approved_nameservers,
            nameservers=nameservers,
            resolver=resolver,
            timeout=timeout,
            retries=retries,
        )

        mta_sts_mx_patterns = None
        mta_sts_result = check_mta_sts(
            domain,
            nameservers=nameservers,
            resolver=resolver,
            timeout=timeout,
            retries=retries,
        )
        domain_results["mta_sts"] = mta_sts_result
        if mta_sts_result["valid"] is True:
            mta_sts_mx_patterns = mta_sts_result["policy"]["mx"]
        domain_results["mx"] = check_mx(
            domain,
            approved_mx_hostnames=approved_mx_hostnames,
            mta_sts_mx_patterns=mta_sts_mx_patterns,
            check_mx_tls=check_mx_tls,
            nameservers=nameservers,
            resolver=resolver,
            timeout=timeout,
            retries=retries,
        )

        domain_results["spf"] = check_spf(
            domain,
            parked=parked,
            nameservers=nameservers,
            resolver=resolver,
            timeout=timeout,
            retries=retries,
        )

        domain_results["dmarc"] = check_dmarc(
            domain,
            parked=parked,
            include_dmarc_tag_descriptions=include_tag_descriptions,
            nameservers=nameservers,
            resolver=resolver,
            timeout=timeout,
            retries=retries,
        )

        domain_results["smtp_tls_reporting"] = check_smtp_tls_reporting(
            domain,
            nameservers=nameservers,
            resolver=resolver,
            timeout=timeout,
            retries=retries,
        )
        if bimi_selector is not None:
            domain_results["bimi"] = check_bimi(
                domain,
                selector=bimi_selector,
                parsed_dmarc_record=domain_results["dmarc"],
                include_tag_descriptions=include_tag_descriptions,
                nameservers=nameservers,
                resolver=resolver,
                timeout=timeout,
                retries=retries,
            )
        if dkim_selectors:
            domain_results["dkim"] = check_dkim(
                domain,
                dkim_selectors,
                include_tag_descriptions=include_tag_descriptions,
                nameservers=nameservers,
                resolver=resolver,
                timeout=timeout,
                retries=retries,
            )

        results.append(domain_results)
        if wait > 0.0:
            logger.debug(f"Sleeping for {wait} seconds")
            sleep(wait)
    if len(results) == 1:
        return results[0]

    return results


def check_ns(
    domain: str,
    *,
    approved_nameservers: Sequence[str | Nameserver] | None = None,
    nameservers: Sequence[str | Nameserver] | None = None,
    resolver: dns.resolver.Resolver | None = None,
    timeout: float = DEFAULT_DNS_TIMEOUT,
    retries: int = DEFAULT_DNS_MAX_RETRIES,
) -> NameserverResult:
    """
    Returns a dictionary of nameservers and warnings or a dictionary with an
    empty list and an error.

    Args:
        domain (str): A domain name
        approved_nameservers (list): A list of approved nameserver substrings
        nameservers (list): A list of nameservers to query
        resolver (dns.resolver.Resolver): A resolver object to use for DNS
                                          requests
        timeout (float): number of seconds to wait for an answer from DNS
        retries (int): The number of times to retry on timeout or other transient errors
    Returns:
        dict: A dictionary with the following keys:

              - ``hostnames`` - A list of nameserver hostnames
              - ``warnings``  - A list of warnings

             If a DNS error occurs, the dictionary will have the following
             keys:

              - ``hostnames`` - An empty list
              - ``error``  - An error message
    """
    try:
        ns_results = get_nameservers(
            domain,
            approved_nameservers=approved_nameservers,
            nameservers=nameservers,
            resolver=resolver,
            timeout=timeout,
            retries=retries,
        )
    except DNSException as error:
        ns_error: NameserverResultError = {
            "hostnames": [],
            "error": error.__str__(),
        }
        return ns_error
    return ns_results


def results_to_json(
    results: DomainCheckResult | list[DomainCheckResult],
) -> str:
    """
    Converts a dictionary of results or list of results to a JSON string

    Args:
        results (dict or list): A dictionary of results, or a list of them

    Returns:
        str: Results in JSON format
    """
    return json.dumps(results, ensure_ascii=False, indent=2)


def results_to_csv_rows(
    results: DomainCheckResult | list[DomainCheckResult],
) -> list[dict]:
    """
    Converts a results dictionary or list of dictionaries to a
    list of CSV row dictionaries

    Args:
        results (dict or list): A dictionary of results, or a list of them

    Returns:
        list: A list of CSV row dictionaries
    """
    rows = []

    if isinstance(results, list):
        items: list[dict] = [dict(r) for r in results]
    else:
        items = [dict(results)]

    for result in items:
        row = {}
        ns = result["ns"]
        mx = result["mx"]
        _mta_sts = result["mta_sts"]
        _spf = result["spf"]
        _dmarc = result["dmarc"]
        row["domain"] = result["domain"]
        row["base_domain"] = result["base_domain"]
        row["dnssec"] = result["dnssec"]
        row["ns"] = "|".join(ns["hostnames"])
        _smtp_tls_reporting = result["smtp_tls_reporting"]
        if "error" in ns:
            row["ns_error"] = ns["error"]
        else:
            row["ns_warnings"] = "|".join(ns["warnings"])
        if "error" in _mta_sts:
            row["mta_sts_error"] = _mta_sts["error"]
            row["mta_sts_warnings"] = "|".join(_mta_sts.get("warnings", []))
        else:
            row["mta_sts_id"] = _mta_sts["id"]
            row["mta_sts_mode"] = _mta_sts["policy"]["mode"]
            row["mta_sts_max_age"] = _mta_sts["policy"]["max_age"]
            row["mta_sts_mx"] = "|".join(_mta_sts["policy"]["mx"])
            row["mta_sts_warnings"] = "|".join(_mta_sts["warnings"])
        if "bimi" in result:
            _bimi = result["bimi"]
            row["bimi_selector"] = _bimi["selector"]
            bimi_error = None
            if "error" in _bimi:
                bimi_error = _bimi["error"]
            row["bimi_error"] = bimi_error

            if "warnings" in _bimi:
                row["bimi_warnings"] = "|".join(_bimi["warnings"])
            if "error" in _bimi:
                row["bimi_error"] = _bimi["error"]
                if "tags" in _bimi:
                    if "l" in _bimi["tags"]:
                        row["bimi_l"] = _bimi["tags"]["l"]["value"]
                    if "a" in _bimi["tags"]:
                        row["bimi_a"] = _bimi["tags"]["a"]["value"]
        if "dkim" in result:
            # One row per domain, so each DKIM column lists one entry per
            # selector as "selector: value", joined with "|" like the other
            # multi-value columns
            _dkim = result["dkim"]
            row["dkim_selectors"] = "|".join(d["selector"] for d in _dkim)
            row["dkim_valid"] = all(d["valid"] for d in _dkim)
            row["dkim_key_types"] = "|".join(
                f"{d['selector']}: {d['key_type']}" for d in _dkim if d["valid"]
            )
            row["dkim_key_sizes"] = "|".join(
                f"{d['selector']}: {d['key_size']}" for d in _dkim if d["valid"]
            )
            row["dkim_testing"] = "|".join(
                d["selector"] for d in _dkim if d["valid"] and d["testing"]
            )
            row["dkim_cnames"] = "|".join(
                f"{d['selector']}: {d['cname']}" for d in _dkim if d["cname"]
            )
            row["dkim_errors"] = "|".join(
                f"{d['selector']}: {d['error']}" for d in _dkim if not d["valid"]
            )
            # DKIM2 results are reported for every key that parsed, including
            # keys only DKIM1 verifiers cannot use
            row["dkim2_usable"] = "|".join(
                f"{d['selector']}: {d['dkim2']['usable']}"
                for d in _dkim
                if "dkim2" in d
            )
            row["dkim2_warnings"] = "|".join(
                f"{d['selector']}: {warning}"
                for d in _dkim
                if "dkim2" in d
                for warning in d["dkim2"]["warnings"]
            )
            row["dkim_warnings"] = "|".join(
                f"{d['selector']}: {warning}"
                for d in _dkim
                for warning in d["warnings"]
            )
        row["mx"] = "|".join(
            [f"{r['preference']}, {r['hostname']}" for r in mx["hosts"]]
        )
        # Each column reports whether every MX host supports that protocol,
        # because a single host without it weakens delivery for the whole
        # domain. A missing key means the caller skipped the TLS tests, which
        # is reported as an empty column rather than as a failure.
        for column in ("tls", "starttls"):
            try:
                supported = [host[column] for host in mx["hosts"]]
            except KeyError:
                # The user might opt to skip the STARTTLS test
                row[column] = None
                continue
            row[column] = all(supported) if supported else None

        if "error" in mx:
            row["mx_error"] = mx["error"]
        else:
            row["mx_warnings"] = "|".join(mx["warnings"])
        row["spf_record"] = _spf["record"]
        row["spf_valid"] = _spf["valid"]
        if "error" in _spf:
            row["spf_error"] = _spf["error"]
            row["spf_warnings"] = "|".join(_spf.get("warnings", []))
        else:
            row["spf_warnings"] = "|".join(_spf["warnings"])

        row["dmarc_record"] = _dmarc["record"]
        row["dmarc_record_location"] = _dmarc["location"]
        row["dmarc_valid"] = _dmarc["valid"]
        if "error" in _dmarc:
            row["dmarc_error"] = _dmarc["error"]
            row["dmarc_warnings"] = "|".join(_dmarc.get("warnings", []))
        else:
            row["dmarc_adkim"] = _dmarc["tags"]["adkim"]["value"]
            row["dmarc_aspf"] = _dmarc["tags"]["aspf"]["value"]
            row["dmarc_fo"] = ":".join(_dmarc["tags"]["fo"]["value"])
            row["dmarc_p"] = _dmarc["tags"]["p"]["value"]
            row["dmarc_sp"] = _dmarc["tags"]["sp"]["value"]
            if "rua" in _dmarc["tags"]:
                addresses = _dmarc["tags"]["rua"]["value"]
                addresses = [
                    "{}:{}".format(u["scheme"], u["address"]) for u in addresses
                ]
                row["dmarc_rua"] = "|".join(addresses)
            if "ruf" in _dmarc["tags"]:
                addresses = _dmarc["tags"]["ruf"]["value"]
                addresses = [
                    "{}:{}".format(u["scheme"], u["address"]) for u in addresses
                ]
                row["dmarc_ruf"] = "|".join(addresses)
            row["dmarc_warnings"] = "|".join(_dmarc["warnings"])
        if "error" in _smtp_tls_reporting:
            row["smtp_tls_reporting_valid"] = False
            row["smtp_tls_reporting_error"] = _smtp_tls_reporting["error"]
            row["smtp_tls_reporting_warnings"] = "|".join(
                _smtp_tls_reporting.get("warnings", [])
            )
        else:
            row["smtp_tls_reporting_valid"] = True
            row["smtp_tls_reporting_rua"] = "|".join(
                _smtp_tls_reporting["tags"]["rua"]["value"]
            )
            row["smtp_tls_reporting_warnings"] = "|".join(
                _smtp_tls_reporting["warnings"]
            )
        rows.append(row)
    return rows


DKIM_CSV_FIELDS = [
    "dkim_selectors",
    "dkim_valid",
    "dkim_key_types",
    "dkim_key_sizes",
    "dkim_testing",
    "dkim_cnames",
    "dkim_errors",
    "dkim_warnings",
    "dkim2_usable",
    "dkim2_warnings",
]


def results_to_csv(
    results: DomainCheckResult | list[DomainCheckResult],
) -> str:
    """
    Converts a dictionary of results to CSV

    Args:
        results (dict or list): A dictionary of results, or a list of them

    Returns:
        str: A CSV of results
    """
    fields = [
        "domain",
        "base_domain",
        "dnssec",
        "spf_valid",
        "dmarc_valid",
        "dmarc_adkim",
        "dmarc_aspf",
        "dmarc_fo",
        "dmarc_p",
        "dmarc_rua",
        "dmarc_ruf",
        "dmarc_sp",
        "tls",
        "starttls",
        "spf_record",
        "dmarc_record",
        "dmarc_record_location",
        "mx",
        "mx_error",
        "mx_warnings",
        "mta_sts_id",
        "mta_sts_mode",
        "mta_sts_max_age",
        "smtp_tls_reporting_valid",
        "smtp_tls_reporting_rua",
        "mta_sts_mx",
        "mta_sts_error",
        "mta_sts_warnings",
        "spf_error",
        "spf_warnings",
        "dmarc_error",
        "dmarc_warnings",
        "ns",
        "ns_error",
        "ns_warnings",
        "bimi_selector",
        "bimi_error",
        "bimi_warnings",
        "smtp_tls_reporting_error",
        "smtp_tls_reporting_warnings",
    ]
    rows = results_to_csv_rows(results)
    if any("dkim_selectors" in row for row in rows):
        # DKIM is only checked when selectors are given, so its columns are
        # added only then, and last, so that output without DKIM checks is
        # unchanged and the other columns keep their positions
        fields += DKIM_CSV_FIELDS
    output = StringIO(newline="\n")
    writer = DictWriter(output, fieldnames=fields)
    writer.writeheader()
    writer.writerows(rows)
    output.flush()

    return output.getvalue()


def output_to_file(path: str, content: str):
    """
    Write given content to the given path

    Args:
        path (str): A file path
        content (str): JSON or CSV text
    """
    with open(
        path, "w", newline="\n", encoding="utf-8", errors="ignore"
    ) as output_file:
        output_file.write(content)
