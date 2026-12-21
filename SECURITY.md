# Security policy

## Supported versions

Only the latest release of checkdmarc receives security fixes. The latest
release is the one marked "Latest" on the
[GitHub releases page](https://github.com/domainaware/checkdmarc/releases) and
the newest version on [PyPI](https://pypi.org/project/checkdmarc/). Fixes are
not backported to earlier versions: a fix ships only in a new release, so
upgrade to the latest release before reporting a problem.

| Version                | Supported |
| ---------------------- | --------- |
| Latest release         | Yes       |
| Any earlier release    | No        |

## Reporting a vulnerability

Please do not report security vulnerabilities in public issues or pull
requests.

Report them privately through GitHub instead:

1. Open the
   [private vulnerability report form](https://github.com/domainaware/checkdmarc/security/advisories/new).
   You can also reach it from the repository's **Security and quality** tab by
   selecting **Report a vulnerability**.
2. Fill in the form. It asks for a summary, details, a proof of concept, and
   the impact.

In the details, please include:

- the checkdmarc version you tested, which should be the latest release
- the affected module or function, and the input that triggers the problem
  (a domain name, DNS record, MTA-STS policy, BIMI certificate, or command-line
  arguments)
- what happens, and what you expected to happen

Keep the proof of concept minimal: the smallest input that shows the problem.

## What happens next

Expect a reply acknowledging your report within one week. The maintainer will
then review the report, confirm whether it is a vulnerability, and, if it is,
work on a fix in a private fork linked to the advisory. The advisory is
published together with the release that contains the fix. Every published
advisory credits the reporter who filed it, unless they ask not to be credited.
