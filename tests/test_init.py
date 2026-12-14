"""Tests for the top-level checkdmarc package"""

import json
import os
import unittest
from typing import Any, cast
from unittest.mock import patch

import dns.resolver

import checkdmarc
import checkdmarc.utils

OFFLINE_MODE = os.environ.get("GITHUB_ACTIONS", "false").lower() == "true"

known_good_domains = ["fbi.gov", "pm.me", "ssa.gov"]

network_test = unittest.skipIf(
    OFFLINE_MODE, "Real-network test skipped on GitHub Actions"
)


class Test(unittest.TestCase):
    @network_test
    def testKnownGood(self):
        """Domains with known good, SPF and DMARC records"""

        results = checkdmarc.check_domains(known_good_domains)
        if not isinstance(results, list):
            results = [results]
        for result in results:
            spf_result = cast(Any, result["spf"])
            dmarc_result = result["dmarc"]
            spf_error = None
            dmarc_error = None
            if "error" in spf_result:
                spf_error = spf_result["error"]
            if "error" in dmarc_result:
                dmarc_error = dmarc_result["error"]
            self.assertEqual(
                spf_result["valid"],
                True,
                "Known good domain {} failed SPF check:\n\n{}".format(
                    result["domain"], spf_error
                ),
            )
            self.assertEqual(
                dmarc_result["valid"],
                True,
                "Known good domain {} failed DMARC check:\n\n{}".format(
                    result["domain"], dmarc_error
                ),
            )

    def testResultsToJson(self):
        """results_to_json produces valid JSON"""
        results = cast(
            checkdmarc.DomainCheckResult,
            {"domain": "example.com", "valid": True},
        )
        json_str = checkdmarc.results_to_json(results)
        parsed = json.loads(json_str)
        self.assertEqual(parsed["domain"], "example.com")

    def testResultsToJsonList(self):
        """results_to_json handles list of results"""
        results = cast(
            list[checkdmarc.DomainCheckResult],
            [
                {"domain": "example.com"},
                {"domain": "example.org"},
            ],
        )
        json_str = checkdmarc.results_to_json(results)
        parsed = json.loads(json_str)
        self.assertEqual(len(parsed), 2)

    def testResultsToCsvRows(self):
        """results_to_csv_rows converts results to CSV row dicts"""
        results = cast(
            checkdmarc.DomainCheckResult,
            {
                "domain": "example.com",
                "base_domain": "example.com",
                "dnssec": False,
                "ns": {"hostnames": ["ns1.example.com"], "warnings": []},
                "mx": {"hosts": [], "warnings": []},
                "mta_sts": {"valid": False, "error": "not found"},
                "spf": {
                    "record": "v=spf1 -all",
                    "valid": True,
                    "warnings": [],
                },
                "dmarc": {
                    "record": "v=DMARC1; p=reject",
                    "location": "example.com",
                    "valid": True,
                    "tags": {
                        "adkim": {"value": "r"},
                        "aspf": {"value": "r"},
                        "fo": {"value": ["0"]},
                        "p": {"value": "reject"},
                        "pct": {"value": 100},
                        "rf": {"value": ["afrf"]},
                        "ri": {"value": 86400},
                        "sp": {"value": "reject"},
                    },
                    "warnings": [],
                },
                "smtp_tls_reporting": {
                    "valid": False,
                    "error": "not found",
                },
            },
        )
        rows = checkdmarc.results_to_csv_rows(results)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["domain"], "example.com")

    def testCheckNsSuccess(self):
        """check_ns returns nameservers on success"""
        with patch("checkdmarc.get_nameservers") as mock_ns:
            mock_ns.return_value = {
                "hostnames": ["ns1.example.com"],
                "warnings": [],
            }
            result = checkdmarc.check_ns("example.com")
            self.assertIn("hostnames", result)
            self.assertEqual(len(result["hostnames"]), 1)

    def testCheckNsError(self):
        """check_ns returns error on DNS failure"""
        with patch("checkdmarc.get_nameservers") as mock_ns:
            mock_ns.side_effect = checkdmarc.utils.DNSException("DNS error")
            result = checkdmarc.check_ns("example.com")
            self.assertIn("error", result)


def _full_result(
    domain="example.com", *, with_bimi=False, with_errors=False, with_dkim=False
):
    """Build a richly-populated DomainCheckResult covering CSV row branches."""
    result = {
        "domain": domain,
        "base_domain": domain,
        "dnssec": True,
        "ns": {"hostnames": ["ns1.example.com", "ns2.example.com"], "warnings": []},
        "mx": {
            "hosts": [
                {
                    "preference": 10,
                    "hostname": "mail.example.com",
                    "addresses": ["192.0.2.1"],
                    "starttls": True,
                    "tls": True,
                }
            ],
            "warnings": [],
        },
        "mta_sts": {
            "valid": True,
            "id": "20240101T010101",
            "policy": {
                "mode": "enforce",
                "max_age": 86400,
                "mx": ["mail.example.com"],
            },
            "warnings": [],
        },
        "spf": {
            "record": "v=spf1 -all",
            "valid": True,
            "warnings": [],
        },
        "dmarc": {
            "record": "v=DMARC1; p=reject; rua=mailto:rua@example.com; ruf=mailto:ruf@example.com",
            "location": domain,
            "valid": True,
            "tags": {
                "adkim": {"value": "r"},
                "aspf": {"value": "r"},
                "fo": {"value": ["0"]},
                "p": {"value": "reject"},
                "pct": {"value": 100},
                "rf": {"value": ["afrf"]},
                "ri": {"value": 86400},
                "sp": {"value": "reject"},
                "rua": {"value": [{"scheme": "mailto", "address": "rua@example.com"}]},
                "ruf": {"value": [{"scheme": "mailto", "address": "ruf@example.com"}]},
            },
            "warnings": [],
        },
        "smtp_tls_reporting": {
            "valid": True,
            "tags": {
                "rua": {"value": ["mailto:tlsrpt@example.com"]},
            },
            "warnings": [],
        },
    }
    if with_bimi:
        result["bimi"] = {
            "valid": True,
            "selector": "default",
            "warnings": ["a bimi warning"],
            "tags": {
                "l": {"value": "https://example.com/logo.svg"},
                "a": {"value": "https://example.com/cert.pem"},
            },
        }
    if with_dkim:
        result["dkim"] = [
            {
                "selector": "google",
                "valid": True,
                "record": "v=DKIM1; p=KEY",
                "cname": None,
                "tags": {},
                "key_type": "rsa",
                "key_size": 1024,
                "testing": True,
                "warnings": ["small key", "testing mode"],
                "dkim2": {"usable": True, "warnings": ["t= ignored"]},
            },
            {
                "selector": "s1",
                "valid": True,
                "record": "v=DKIM1; k=ed25519; p=KEY",
                "cname": "s1.domainkey.esp.example.net",
                "tags": {},
                "key_type": "ed25519",
                "key_size": 256,
                "testing": False,
                "warnings": [],
                "dkim2": {"usable": False, "warnings": ["bad exponent"]},
            },
            {
                "selector": "old",
                "valid": False,
                "error": "revoked",
                "record": "v=DKIM1; p=",
                "cname": None,
                "warnings": [],
            },
            {
                "selector": "pq",
                "valid": False,
                "error": "DKIM2 only",
                "record": "v=DKIM1; k=mldsa44; p=KEY",
                "cname": None,
                "warnings": [],
                "dkim2": {"usable": True, "warnings": []},
            },
        ]
    if with_errors:
        result["ns"] = {"hostnames": [], "error": "DNS error"}
        result["mx"] = {"hosts": [], "error": "no MX"}
        result["mta_sts"] = {"valid": False, "error": "not found"}
        result["spf"] = {
            "record": "",
            "valid": False,
            "error": "spf error",
            "warnings": [],
        }
        result["dmarc"] = {
            "record": "",
            "location": "",
            "valid": False,
            "error": "dmarc error",
            "warnings": [],
        }
        result["smtp_tls_reporting"] = {"valid": False, "error": "not found"}
    return result


class TestCheckMxTlsEndToEnd(unittest.TestCase):
    """check_mx_tls must flow through the public check_domains path down to
    the per-host TLS probe, and stay off by default."""

    def _check(self, **kwargs):
        from contextlib import ExitStack

        with ExitStack() as stack:
            # Silence the checks that are not under test with minimal
            # results; check_mx and get_mx_hosts run for real.
            for name, value in [
                ("check_dnssec", False),
                ("check_soa", {}),
                ("check_ns", {"hostnames": [], "warnings": []}),
                ("check_mta_sts", {"valid": False, "error": "none"}),
                ("check_spf", {"valid": False, "error": "none"}),
                ("check_dmarc", {"valid": False, "error": "none"}),
                ("check_smtp_tls_reporting", {"valid": False, "error": "none"}),
                ("check_bimi", {"warnings": []}),
            ]:
                stack.enter_context(patch(f"checkdmarc.{name}", return_value=value))
            stack.enter_context(
                patch(
                    "checkdmarc.smtp.get_mx_record_set",
                    return_value={
                        "hosts": [{"preference": 10, "hostname": "mail.example.com"}],
                        "warnings": [],
                        "null_mx": False,
                        "record_count": 1,
                    },
                )
            )
            stack.enter_context(
                patch("checkdmarc.smtp.check_dnssec", return_value=False)
            )
            stack.enter_context(
                patch("checkdmarc.smtp.get_a_records", return_value=["192.0.2.1"])
            )
            stack.enter_context(
                patch(
                    "checkdmarc.smtp.get_reverse_dns",
                    return_value=["mail.example.com"],
                )
            )
            stack.enter_context(
                patch("checkdmarc.smtp.get_tlsa_records", return_value=[])
            )
            stack.enter_context(
                patch(
                    "checkdmarc.smtp.query_dns",
                    side_effect=dns.resolver.NoAnswer(),
                )
            )
            stack.enter_context(
                patch("checkdmarc.smtp.test_starttls", return_value=True)
            )
            return checkdmarc.check_domains(["example.com"], **kwargs)

    def testEnabledReachesTlsProbe(self):
        """check_domains(check_mx_tls=True) produces per-host TLS results"""
        result = cast(Any, self._check(check_mx_tls=True))
        host = result["mx"]["hosts"][0]
        self.assertTrue(host["starttls"])
        self.assertTrue(host["tls"])

    def testDefaultLeavesTlsUntested(self):
        """By default no TLS probe runs and no tls/starttls keys appear"""
        result = cast(Any, self._check())
        host = result["mx"]["hosts"][0]
        self.assertNotIn("starttls", host)
        self.assertNotIn("tls", host)


class TestSkipTlsDeprecation(unittest.TestCase):
    def testSkipTlsDeprecatedNoOp(self):
        """check_domains warns that skip_tls is a no-op and ignores it"""
        with self.assertWarns(DeprecationWarning):
            results = checkdmarc.check_domains([], skip_tls=True)
        self.assertEqual(results, [])


class TestResultsToCsvRowsBranches(unittest.TestCase):
    def testFullSuccessRow(self):
        rows = checkdmarc.results_to_csv_rows(
            cast(checkdmarc.DomainCheckResult, _full_result())
        )
        row = rows[0]
        self.assertEqual(row["domain"], "example.com")
        self.assertEqual(row["mta_sts_id"], "20240101T010101")
        self.assertEqual(row["mta_sts_mode"], "enforce")
        # DMARC rua / ruf flattened
        self.assertEqual(row["dmarc_rua"], "mailto:rua@example.com")
        self.assertEqual(row["dmarc_ruf"], "mailto:ruf@example.com")
        # TLS / STARTTLS extracted from mx hosts
        self.assertEqual(row["tls"], True)
        self.assertEqual(row["starttls"], True)
        self.assertEqual(row["smtp_tls_reporting_valid"], True)

    def testDmarcErrorRowKeepsWarnings(self):
        """A DMARC error result's warnings land in the dmarc_warnings column"""
        result = _full_result(with_errors=True)
        result["dmarc"]["warnings"] = ["one", "two"]
        rows = checkdmarc.results_to_csv_rows(
            cast(checkdmarc.DomainCheckResult, result)
        )
        self.assertEqual(rows[0]["dmarc_error"], "dmarc error")
        self.assertEqual(rows[0]["dmarc_warnings"], "one|two")

    def testTlsrptWarningsAreJoinedLikeTheOtherColumns(self):
        """smtp_tls_reporting_warnings is |-joined on success and error rows"""
        result = _full_result()
        result["smtp_tls_reporting"]["warnings"] = ["one", "two"]
        rows = checkdmarc.results_to_csv_rows(
            cast(checkdmarc.DomainCheckResult, result)
        )
        self.assertEqual(rows[0]["smtp_tls_reporting_warnings"], "one|two")
        result = _full_result(with_errors=True)
        result["smtp_tls_reporting"]["warnings"] = ["one", "two"]
        rows = checkdmarc.results_to_csv_rows(
            cast(checkdmarc.DomainCheckResult, result)
        )
        self.assertEqual(rows[0]["smtp_tls_reporting_warnings"], "one|two")

    def testFullSuccessRowWithBimi(self):
        rows = checkdmarc.results_to_csv_rows(
            cast(checkdmarc.DomainCheckResult, _full_result(with_bimi=True))
        )
        row = rows[0]
        self.assertEqual(row["bimi_selector"], "default")
        self.assertIn("bimi_warnings", row)

    def testErrorBranches(self):
        """When sub-checks are in error state, the corresponding _error fields appear"""
        rows = checkdmarc.results_to_csv_rows(
            cast(checkdmarc.DomainCheckResult, _full_result(with_errors=True))
        )
        row = rows[0]
        self.assertEqual(row["ns_error"], "DNS error")
        self.assertEqual(row["mx_error"], "no MX")
        self.assertEqual(row["mta_sts_error"], "not found")
        self.assertEqual(row["spf_error"], "spf error")
        self.assertEqual(row["dmarc_error"], "dmarc error")
        self.assertFalse(row["smtp_tls_reporting_valid"])
        self.assertEqual(row["smtp_tls_reporting_error"], "not found")

    def testListOfResults(self):
        """A list input produces one row per result"""
        rows = checkdmarc.results_to_csv_rows(
            cast(
                list[checkdmarc.DomainCheckResult],
                [_full_result("a.example"), _full_result("b.example")],
            )
        )
        self.assertEqual(len(rows), 2)


class TestResultsToCsv(unittest.TestCase):
    def testDkimCsvColumns(self):
        """Each DKIM column lists one "selector: value" entry per selector"""
        row = checkdmarc.results_to_csv_rows(
            cast(checkdmarc.DomainCheckResult, _full_result(with_dkim=True))
        )[0]
        self.assertEqual(row["dkim_selectors"], "google|s1|old|pq")
        self.assertFalse(row["dkim_valid"])
        self.assertEqual(row["dkim_key_types"], "google: rsa|s1: ed25519")
        self.assertEqual(row["dkim_key_sizes"], "google: 1024|s1: 256")
        self.assertEqual(row["dkim_testing"], "google")
        self.assertEqual(row["dkim_cnames"], "s1: s1.domainkey.esp.example.net")
        self.assertEqual(row["dkim_errors"], "old: revoked|pq: DKIM2 only")
        self.assertEqual(row["dkim_warnings"], "google: small key|google: testing mode")
        # Keys that fail only DKIM1 (pq) still report their DKIM2 result, and
        # keys that never parsed (old) report none
        self.assertEqual(row["dkim2_usable"], "google: True|s1: False|pq: True")
        self.assertEqual(row["dkim2_warnings"], "google: t= ignored|s1: bad exponent")

    def testDkimCsvAllValid(self):
        result = _full_result(with_dkim=True)
        result["dkim"] = result["dkim"][:2]
        row = checkdmarc.results_to_csv_rows(
            cast(checkdmarc.DomainCheckResult, result)
        )[0]
        self.assertTrue(row["dkim_valid"])
        self.assertEqual(row["dkim_errors"], "")

    def testNoDkimColumnsWithoutSelectors(self):
        row = checkdmarc.results_to_csv_rows(
            cast(checkdmarc.DomainCheckResult, _full_result())
        )[0]
        self.assertNotIn("dkim_selectors", row)

    def testDkimCsvHeaderAndValues(self):
        """The DKIM columns are in the CSV header and filled in the row"""
        import csv
        import io

        csv_text = checkdmarc.results_to_csv(
            cast(checkdmarc.DomainCheckResult, _full_result(with_dkim=True))
        )
        rows = list(csv.DictReader(io.StringIO(csv_text)))
        self.assertEqual(rows[0]["dkim_selectors"], "google|s1|old|pq")
        self.assertEqual(rows[0]["dkim_valid"], "False")
        self.assertEqual(rows[0]["dkim2_usable"], "google: True|s1: False|pq: True")

    def testCsvHeaderUnchangedWithoutDkim(self):
        """Without DKIM selectors, the CSV header has no DKIM columns"""
        header = checkdmarc.results_to_csv(
            cast(checkdmarc.DomainCheckResult, _full_result())
        ).splitlines()[0]
        columns = header.split(",")
        self.assertFalse(any(c.startswith(("dkim_", "dkim2_")) for c in columns))
        self.assertTrue(header.endswith("smtp_tls_reporting_warnings"))

    def testDkimCsvColumnsAddedLast(self):
        """With DKIM selectors, the DKIM columns follow every existing column,
        so the existing columns keep their positions"""
        without = checkdmarc.results_to_csv(
            cast(checkdmarc.DomainCheckResult, _full_result())
        ).splitlines()[0]
        with_dkim = checkdmarc.results_to_csv(
            cast(checkdmarc.DomainCheckResult, _full_result(with_dkim=True))
        ).splitlines()[0]
        self.assertEqual(
            with_dkim, without + "," + ",".join(checkdmarc.DKIM_CSV_FIELDS)
        )

    def testDkimInJson(self):
        output = json.loads(
            checkdmarc.results_to_json(
                cast(checkdmarc.DomainCheckResult, _full_result(with_dkim=True))
            )
        )
        self.assertEqual(output["dkim"][1]["key_type"], "ed25519")

    def testCsvHeaderAndRow(self):
        csv_text = checkdmarc.results_to_csv(
            cast(checkdmarc.DomainCheckResult, _full_result())
        )
        # Header row is present and the example.com row follows
        self.assertIn("domain", csv_text.splitlines()[0])
        self.assertIn("example.com", csv_text)


class TestCheckDomainsBranches(unittest.TestCase):
    @staticmethod
    def _patch_checks(stack, *, wait=0.0):
        check_returns = {
            "checkdmarc.test_dnssec": False,
            "checkdmarc.check_soa": {"valid": True, "values": {}},
            "checkdmarc.check_ns": {
                "hostnames": ["ns1.example.com"],
                "warnings": [],
            },
            "checkdmarc.check_mta_sts": {"valid": False, "error": "not found"},
            "checkdmarc.check_mx": {"hosts": [], "warnings": []},
            "checkdmarc.check_spf": {
                "record": "v=spf1 -all",
                "valid": True,
                "warnings": [],
            },
            "checkdmarc.check_dmarc": {
                "record": "v=DMARC1; p=reject",
                "valid": True,
                "warnings": [],
                "tags": {},
            },
            "checkdmarc.check_smtp_tls_reporting": {
                "valid": False,
                "error": "not found",
            },
            "checkdmarc.check_bimi": {"valid": True, "warnings": []},
        }
        for target, return_value in check_returns.items():
            stack.enter_context(patch(target, return_value=return_value))

    def testSingleDomainUnwrap(self):
        """A single-domain input returns a single dict (not a list)"""
        from contextlib import ExitStack

        with ExitStack() as stack:
            self._patch_checks(stack)
            result = checkdmarc.check_domains(["example.com"])
        self.assertIsInstance(result, dict)
        self.assertEqual(cast(Any, result)["domain"], "example.com")

    def testDomainWithoutDotFilteredOut(self):
        """Inputs that don't contain a '.' are filtered out before any checks"""
        from contextlib import ExitStack

        with ExitStack() as stack:
            self._patch_checks(stack)
            # Passing only an entry without '.' means the domains list ends up empty
            result = checkdmarc.check_domains(["localhost"])
        # An empty list returns an empty list (not unwrapped)
        self.assertEqual(result, [])

    def testWaitInvokesSleep(self):
        """wait > 0 calls time.sleep between domains"""
        from contextlib import ExitStack

        with ExitStack() as stack:
            self._patch_checks(stack)
            with patch("checkdmarc.sleep") as mock_sleep:
                checkdmarc.check_domains(["a.example", "b.example"], wait=0.1)
        # Sleep is called once per domain when wait > 0
        self.assertEqual(mock_sleep.call_count, 2)

    def testDkimSkippedWithoutSelectors(self):
        """No dkim key in the result unless selectors are given"""
        from contextlib import ExitStack

        with ExitStack() as stack:
            self._patch_checks(stack)
            mock_dkim = stack.enter_context(patch("checkdmarc.check_dkim"))
            result = cast(Any, checkdmarc.check_domains(["example.com"]))
        self.assertNotIn("dkim", result)
        mock_dkim.assert_not_called()

    def testDkimSelectorsReachDnsLookup(self):
        """dkim_selectors flows from check_domains to the DKIM lookup, and
        the parsed result lands under the dkim key"""
        import base64
        from contextlib import ExitStack

        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ed25519

        raw = (
            ed25519.Ed25519PrivateKey.generate()
            .public_key()
            .public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        )
        record = f"v=DKIM1; k=ed25519; p={base64.b64encode(raw).decode()}"

        def fake_query_dns(name, record_type, **kwargs):
            if (name, record_type) == ("s1._domainkey.example.com", "TXT"):
                return [record]
            raise dns.resolver.NXDOMAIN()

        with ExitStack() as stack:
            self._patch_checks(stack)
            stack.enter_context(patch("checkdmarc.dkim.query_dns", new=fake_query_dns))
            result = cast(
                Any,
                checkdmarc.check_domains(
                    ["example.com"], dkim_selectors=["s1", "missing"]
                ),
            )
        self.assertEqual([d["selector"] for d in result["dkim"]], ["s1", "missing"])
        self.assertTrue(result["dkim"][0]["valid"])
        self.assertEqual(result["dkim"][0]["key_type"], "ed25519")
        self.assertFalse(result["dkim"][1]["valid"])


class TestCheckDomainsInputFiltering(unittest.TestCase):
    """Edge cases in check_domains' input list normalization"""

    @staticmethod
    def _patch_all_checks(stack):
        from contextlib import ExitStack  # noqa: F401

        check_returns = {
            "checkdmarc.test_dnssec": False,
            "checkdmarc.check_soa": {"valid": True, "values": {}},
            "checkdmarc.check_ns": {
                "hostnames": ["ns1.example.com"],
                "warnings": [],
            },
            "checkdmarc.check_mta_sts": {"valid": False, "error": "not found"},
            "checkdmarc.check_mx": {"hosts": [], "warnings": []},
            "checkdmarc.check_spf": {
                "record": "v=spf1 -all",
                "valid": True,
                "warnings": [],
            },
            "checkdmarc.check_dmarc": {
                "record": "v=DMARC1; p=reject",
                "valid": True,
                "warnings": [],
                "tags": {},
            },
            "checkdmarc.check_smtp_tls_reporting": {
                "valid": False,
                "error": "not found",
            },
            "checkdmarc.check_bimi": {"valid": True, "warnings": []},
        }
        for target, return_value in check_returns.items():
            stack.enter_context(patch(target, return_value=return_value))

    def testEmptyStringsStripped(self):
        """Empty-string domains are filtered out before any checks"""
        from contextlib import ExitStack

        with ExitStack() as stack:
            self._patch_all_checks(stack)
            result = checkdmarc.check_domains(["", "example.com", ""])
        # Result is the single example.com (unwrapped)
        self.assertEqual(cast(Any, result)["domain"], "example.com")

    def testMtaStsValidPolicyPropagatesMxPatterns(self):
        """A valid MTA-STS policy's mx patterns are forwarded to check_mx"""
        from contextlib import ExitStack

        check_returns = {
            "checkdmarc.test_dnssec": False,
            "checkdmarc.check_soa": {"valid": True, "values": {}},
            "checkdmarc.check_ns": {
                "hostnames": ["ns1.example.com"],
                "warnings": [],
            },
            "checkdmarc.check_mta_sts": {
                "valid": True,
                "id": "20240101T010101",
                "policy": {
                    "mode": "enforce",
                    "max_age": 86400,
                    "mx": ["mail.example.com"],
                },
                "warnings": [],
            },
            "checkdmarc.check_spf": {
                "record": "v=spf1 -all",
                "valid": True,
                "warnings": [],
            },
            "checkdmarc.check_dmarc": {
                "record": "v=DMARC1; p=reject",
                "valid": True,
                "warnings": [],
                "tags": {},
            },
            "checkdmarc.check_smtp_tls_reporting": {
                "valid": False,
                "error": "not found",
            },
            "checkdmarc.check_bimi": {"valid": True, "warnings": []},
        }
        with ExitStack() as stack:
            for target, return_value in check_returns.items():
                stack.enter_context(patch(target, return_value=return_value))
            check_mx_mock = stack.enter_context(
                patch(
                    "checkdmarc.check_mx",
                    return_value={"hosts": [], "warnings": []},
                )
            )
            checkdmarc.check_domains(["example.com"])
        # check_mx was called with the patterns extracted from the MTA-STS policy
        self.assertEqual(
            check_mx_mock.call_args.kwargs["mta_sts_mx_patterns"],
            ["mail.example.com"],
        )


class TestResultsToCsvRowsExtraBranches(unittest.TestCase):
    """Branches in results_to_csv_rows not covered by the existing tests"""

    @staticmethod
    def _base_result_with_bimi(error=False):
        result = {
            "domain": "example.com",
            "base_domain": "example.com",
            "dnssec": True,
            "ns": {"hostnames": [], "warnings": []},
            "mx": {"hosts": [], "warnings": []},
            "mta_sts": {"valid": False, "error": "not found"},
            "spf": {"record": "v=spf1 -all", "valid": True, "warnings": []},
            "dmarc": {
                "record": "v=DMARC1; p=reject",
                "location": "example.com",
                "valid": True,
                "tags": {
                    "adkim": {"value": "r"},
                    "aspf": {"value": "r"},
                    "fo": {"value": ["0"]},
                    "p": {"value": "reject"},
                    "pct": {"value": 100},
                    "rf": {"value": ["afrf"]},
                    "ri": {"value": 86400},
                    "sp": {"value": "reject"},
                },
                "warnings": [],
            },
            "smtp_tls_reporting": {"valid": False, "error": "not found"},
            "bimi": {
                "valid": not error,
                "selector": "default",
                "warnings": [],
                "tags": {
                    "l": {"value": "https://example.com/logo.svg"},
                    "a": {"value": "https://example.com/cert.pem"},
                },
            },
        }
        if error:
            result["bimi"]["error"] = "fetch failed"
        return result

    def testBimiErrorFlattensTagValues(self):
        """When the BIMI result is in error and tags are present, l/a tag
        values land as bimi_l / bimi_a columns"""
        rows = checkdmarc.results_to_csv_rows(
            cast(checkdmarc.DomainCheckResult, self._base_result_with_bimi(error=True))
        )
        row = rows[0]
        self.assertEqual(row["bimi_error"], "fetch failed")
        self.assertEqual(row["bimi_l"], "https://example.com/logo.svg")
        self.assertEqual(row["bimi_a"], "https://example.com/cert.pem")

    def testTlsKeyErrorPath(self):
        """When MX hosts lack 'starttls'/'tls' keys (e.g., skip_tls=True),
        the KeyError handler leaves tls/starttls as None"""
        result = self._base_result_with_bimi(error=False)
        del result["bimi"]
        # Add an MX host without starttls/tls keys
        result["mx"] = {
            "hosts": [
                {
                    "preference": 10,
                    "hostname": "mail.example.com",
                    "addresses": ["192.0.2.1"],
                }
            ],
            "warnings": [],
        }
        rows = checkdmarc.results_to_csv_rows(
            cast(checkdmarc.DomainCheckResult, result)
        )
        row = rows[0]
        # KeyError on starttls -> tls and starttls remain None
        self.assertIsNone(row["tls"])
        self.assertIsNone(row["starttls"])

    def _row_for_hosts(self, hosts: list[dict]) -> dict:
        result = self._base_result_with_bimi(error=False)
        del result["bimi"]
        result["mx"] = {"hosts": hosts, "warnings": []}
        return checkdmarc.results_to_csv_rows(
            cast(checkdmarc.DomainCheckResult, result)
        )[0]

    def testTlsColumnsReportTheirOwnField(self):
        """The tls column reports tls and the starttls column reports starttls

        The two are independent: a host can support implicit TLS without
        supporting STARTTLS, and the columns must not be read off the same
        field.
        """
        row = self._row_for_hosts(
            [
                {
                    "preference": 10,
                    "hostname": "mail.example.com",
                    "tls": True,
                    "starttls": False,
                }
            ]
        )
        self.assertEqual(row["tls"], True)
        self.assertEqual(row["starttls"], False)

    def testOneUnsupportedHostFailsTheColumn(self):
        """A single host without support decides the column for the domain

        The failing host is deliberately first, so a rewrite that keeps only
        the last host's value would not pass.
        """
        row = self._row_for_hosts(
            [
                {
                    "preference": 10,
                    "hostname": "a.example.com",
                    "tls": False,
                    "starttls": False,
                },
                {
                    "preference": 20,
                    "hostname": "b.example.com",
                    "tls": True,
                    "starttls": True,
                },
            ]
        )
        self.assertEqual(row["tls"], False)
        self.assertEqual(row["starttls"], False)

    def testAllSupportedHostsPassTheColumn(self):
        """Every host supporting a protocol reports it as supported"""
        row = self._row_for_hosts(
            [
                {
                    "preference": 10,
                    "hostname": "a.example.com",
                    "tls": True,
                    "starttls": True,
                },
                {
                    "preference": 20,
                    "hostname": "b.example.com",
                    "tls": True,
                    "starttls": True,
                },
            ]
        )
        self.assertEqual(row["tls"], True)
        self.assertEqual(row["starttls"], True)

    def testNoMxHostsLeavesTlsColumnsEmpty(self):
        """With no MX hosts there is nothing to report, rather than success"""
        row = self._row_for_hosts([])
        self.assertIsNone(row["tls"])
        self.assertIsNone(row["starttls"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
