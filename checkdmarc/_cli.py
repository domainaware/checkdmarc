"""Validates and parses email-related DNS records"""

from __future__ import annotations

import logging
import os
from argparse import ArgumentParser

from checkdmarc import (
    __version__,
    check_domains,
    output_to_file,
    results_to_csv,
    results_to_json,
)
from checkdmarc._constants import (
    DEFAULT_DNS_MAX_RETRIES,
    DEFAULT_DNS_TIMEOUT,
    RECOMMENDED_DNS_NAMESERVERS,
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


def _main():
    """Called when the module in executed"""
    arg_parser = ArgumentParser(description=__doc__)
    arg_parser.add_argument(
        "domains",
        metavar="domain",
        nargs="+",
        help="one or more domains, or a single path to a "
        "file containing a list of domains",
    )
    arg_parser.add_argument(
        "-p",
        "--parked",
        help="indicate that the domains are parked",
        action="store_true",
        default=False,
    )
    arg_parser.add_argument(
        "--ns",
        "--approved-ns",
        nargs="+",
        action="extend",
        help="approved nameserver substrings",
    )
    arg_parser.add_argument(
        "--mx",
        "--approved-mx",
        nargs="+",
        action="extend",
        help="approved MX hostname substrings",
    )
    arg_parser.add_argument(
        "-d",
        "--descriptions",
        action="store_true",
        help="include descriptions of tags in the JSON output",
    )
    arg_parser.add_argument(
        "-f",
        "--format",
        default="json",
        help="specify JSON or CSV screen output format (default json)",
    )
    arg_parser.add_argument(
        "-o",
        "--output",
        nargs="+",
        help="one or more file paths to output to "
        "(must end in .json or .csv) "
        "(silences screen output)",
    )
    arg_parser.add_argument(
        "-n",
        "--nameserver",
        "--nameservers",
        nargs="+",
        action="extend",
        help=(
            "nameservers to query: IP addresses, https:// URLs (DNS over "
            "HTTPS), and/or tls://ip[:port][#hostname] (DNS over TLS) "
            "(default: the system-configured resolvers). "
            "For reliability, passing a mix of public resolvers is recommended, "
            f"e.g. {' '.join(RECOMMENDED_DNS_NAMESERVERS)}"
        ),
    )
    arg_parser.add_argument(
        "-t",
        "--timeout",
        help=(
            "number of seconds to wait for an answer from DNS "
            f"(default {DEFAULT_DNS_TIMEOUT})"
        ),
        type=float,
        default=DEFAULT_DNS_TIMEOUT,
    )
    arg_parser.add_argument(
        "--retries",
        help=(
            "number of times to retry on timeout or other transient errors "
            f"(default {DEFAULT_DNS_MAX_RETRIES})"
        ),
        type=int,
        default=DEFAULT_DNS_MAX_RETRIES,
    )

    arg_parser.add_argument(
        "-b",
        "--bimi-selector",
        default="default",
        help='the BIMI selector to use (default "default")',
    )
    arg_parser.add_argument(
        "-s",
        "--dkim",
        "--dkim-selector",
        "--dkim-selectors",
        dest="dkim_selectors",
        metavar="SELECTOR",
        nargs="+",
        action="extend",
        help="one or more DKIM selectors to check on each domain "
        "(DKIM is not checked unless selectors are given)",
    )
    arg_parser.add_argument("-v", "--version", action="version", version=__version__)
    arg_parser.add_argument(
        "-w",
        "--wait",
        type=float,
        help="number of seconds to wait between checking domains (default 0.0)",
        default=0.0,
    )
    arg_parser.add_argument(
        "--check-mx-tls",
        action="store_true",
        help="test MX hosts for STARTTLS and TLS support",
    )
    arg_parser.add_argument(
        "--skip-tls",
        action="store_true",
        help="deprecated, no effect: TLS testing is off unless --check-mx-tls is given",
    )
    arg_parser.add_argument(
        "--debug", action="store_true", help="enable debugging output"
    )

    args = arg_parser.parse_args()

    logging_format = "%(asctime)s - %(levelname)s: %(message)s"
    logging.basicConfig(level=logging.WARNING, format=logging_format)

    if args.debug:
        logging.getLogger().setLevel(logging.DEBUG)
        logger.debug("Debug output enabled")
    domains = args.domains
    if len(domains) == 1 and os.path.exists(domains[0]):
        with open(domains[0]) as domains_file:
            domains = sorted(
                {d.rstrip(".\r\n").strip().lower().split(",")[0] for d in domains_file}
            )
            not_domains = []
            for domain in domains:
                if "." not in domain:
                    not_domains.append(domain)
            for domain in not_domains:
                domains.remove(domain)

    if args.skip_tls:
        logger.warning(
            "--skip-tls is deprecated and has no effect; "
            "TLS testing is off unless --check-mx-tls is given"
        )
    results = check_domains(
        domains,
        check_mx_tls=args.check_mx_tls,
        parked=args.parked,
        approved_nameservers=args.ns,
        approved_mx_hostnames=args.mx,
        include_tag_descriptions=args.descriptions,
        nameservers=args.nameserver,
        timeout=args.timeout,
        retries=args.retries,
        bimi_selector=args.bimi_selector,
        dkim_selectors=args.dkim_selectors,
        wait=args.wait,
    )

    if args.output is None:
        output = results
        if args.format.lower() == "json":
            output = results_to_json(results)
        elif args.format.lower() == "csv":
            output = results_to_csv(results)
        print(output)
    else:
        for path in args.output:
            json_path = path.lower().endswith(".json")
            csv_path = path.lower().endswith(".csv")

            if not json_path and not csv_path:
                logger.error(f"Output path {path} must end in .json or .csv")
            else:
                if path.lower().endswith(".json"):
                    output_to_file(path, results_to_json(results))
                elif path.lower().endswith(".csv"):
                    output_to_file(path, results_to_csv(results))


if __name__ == "__main__":
    _main()
