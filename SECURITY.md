# Security policy

mailcow-mcp handles mailbox logins and mail, so reports of security problems are very welcome.

## Reporting a vulnerability

Please do not open a public issue. Use
[private vulnerability reporting](https://github.com/brian-maloney/mailcow-mcp/security/advisories/new)
on GitHub, which only the maintainers can read.

Helpful to include:

- the version or image tag, and how it is deployed (add-on, local stdio)
- what an attacker needs, and what they gain
- steps to reproduce it, or a proof of concept

Please test only against servers and mailboxes of your own, and leave real passwords, tokens and
other people's mail out of the report.

Problems in mailcow itself belong to the
[mailcow project](https://github.com/mailcow/mailcow-dockerized/security).

## Supported versions

Fixes go into the latest release. Please upgrade to it before reporting, if you can.

## What to expect from the design

[DESIGN.md](DESIGN.md) describes the security model. Some behaviour is known and documented, for example
that mailcow's per-mailbox ACLs do not apply to the quarantine and alias tools (see the
[README](README.md#optional-mailcow-api-features)). Reports that show such a limit to be worse than
described are welcome too.

Email can contain text written to manipulate an AI assistant. The server labels mail as untrusted and
limits what an assistant may do, but cannot prevent this completely. Ways around the permissions a user
granted are vulnerabilities.
