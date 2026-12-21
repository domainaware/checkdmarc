# Security policy

## Supported versions

Only the latest release of checkdmarc receives security fixes. The latest
release is the one marked "Latest" on the
[GitHub releases page](https://github.com/domainaware/checkdmarc/releases) and
the newest version on [PyPI](https://pypi.org/project/checkdmarc/). Fixes are
not backported to earlier versions, so check that a problem still happens in
the latest release before reporting it.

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
- the affected module or function
- what happens, and what you expected to happen

For the proof of concept, give the smallest input that shows the problem: a
domain name, DNS record, MTA-STS policy, BIMI certificate, or command-line
arguments.

## What happens next

Expect a reply acknowledging your report within one week. If your report is
confirmed as a vulnerability, its advisory is published together with the
release that contains the fix, and the advisory credits you unless you ask not
to be credited.
