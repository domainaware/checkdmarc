# Security policy

## Supported versions

Only the latest release of checkdmarc receives security fixes. The latest
release is the one marked "Latest" on the
[GitHub releases page](https://github.com/domainaware/checkdmarc/releases) and
the newest version on [PyPI](https://pypi.org/project/checkdmarc/). Fixes are
not backported to earlier versions, so upgrade to the latest release before
reporting a problem, and to pick up a fix once it ships.

| Version                | Supported |
| ---------------------- | --------- |
| Latest release         | Yes       |
| Any earlier release    | No        |

## Reporting a vulnerability

Please do not report security vulnerabilities in public issues, pull requests,
or discussions.

Report them privately through GitHub instead:

1. Go to the repository's
   [Security tab](https://github.com/domainaware/checkdmarc/security).
2. Select **Report a vulnerability**.
3. Fill in the form.

Please include:

- the checkdmarc version you tested, which should be the latest release
- the affected module or function, and the input that triggers the problem
  (a domain name, DNS record, MTA-STS policy, BIMI certificate, or command-line
  arguments)
- what happens, and what you expected to happen
- a minimal proof of concept, if you have one

## What happens next

Expect a reply acknowledging your report within one week. The maintainer will
then review the report, confirm whether it is a vulnerability,
and, if it is, work on a fix in a private fork linked to the advisory. Once a
fixed release is published, the advisory is published with it, crediting the
reporter unless they ask not to be credited.
