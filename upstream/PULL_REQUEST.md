# Draft pull request for mailcow-dockerized

CONTRIBUTING.md asks that larger changes be proposed in an issue before a
pull request. Open the issue first (the "Short description" and "Security
model" sections below work as its text), then open the PR from a
`feat/mcp-server` branch against `staging`, made with `upstream/apply.sh`.

---

## Contribution Guidelines

* [ ] I've read the [contribution guidelines](https://github.com/mailcow/mailcow-dockerized/blob/master/CONTRIBUTING.md) and wholeheartedly agree them

## What does this PR include?

### Short Description

Adds an optional MCP (Model Context Protocol) server, `mcp-mailcow`, so that
AI assistants (Claude, ChatGPT connectors, IDE agents, ...) can work with a
user's mailbox at `https://${MAILCOW_HOSTNAME}/mcp`: search and read mail,
organise it, save drafts and, if allowed, send. Today this needs third-party
bridges to which users hand their mailbox password.

It is disabled by default (`SKIP_MCP=y`).

How it fits mailcow:

* Users connect with an **app password**. The server checks it with an IMAP
  login to Dovecot, so `mailcowauth.php` decides as for any client:
  inactive mailboxes, `imap_access`/`smtp_access`, app-password protocol
  restrictions, identity providers and "Last logins" all apply. Deleting the
  app password disconnects the assistant within about two minutes (pooled
  IMAP sessions log in again every two minutes, and token refreshes re-check
  the password).
* Mail goes over IMAP to Dovecot and SMTP submission to Postfix with the
  user's own login: no master user, no direct maildir access, all sender and
  rate-limit checks apply.
* OAuth 2.1 (PKCE, dynamic client registration, RFC 9728/8414 discovery) is
  served by the container itself, as MCP clients require. mailcow's OAuth2
  server only issues `profile` tokens, so it cannot grant mailbox access.
* Users choose what the assistant may do on the consent page: read; modify
  (move, flag, move to Trash, drafts); delete for good; send. Admins choose
  which of these are offered with `MCP_PERMISSIONS` (default
  `read,modify,send`: permanent deletion is off, so anything an assistant
  deletes stays in Trash), and which clients may connect with
  `MCP_REDIRECT_URI_ALLOWLIST`.
* Optional, with an API key: quarantine (list/release own items), temporary
  aliases, and read-only admin tools (status, domains, mailboxes, queue,
  logs, netfilter) for mailboxes listed in `MCP_ADMIN_USERS`, behind a
  separate `mailcow.admin` permission they must tick. The API cannot read a
  user's ACL, so with the read-write key the quarantine and alias ACLs are
  not applied; the docs say so.

### Security model

* Tokens are random; Redis keys are HMACs of them (`MCP_` prefix). The app
  password is stored only AES-GCM encrypted under a key derived from the
  token, so a Redis dump, even with `MCP_SECRET`, holds no usable credential.
* Failed logins are limited per client address (IPv6 per /64) and, higher,
  per mailbox, so one address can neither spray passwords nor lock a user
  out. Anonymous client registration is size- and rate-limited, and unused
  registrations expire after a day. Dovecot gets the
  client address via IMAP `ID` (`login_trusted_networks` for the container
  only), so failed logins reach netfilter under the attacker's address.
* Codes and refresh tokens are redeemed atomically; a reused one revokes the
  whole grant.
* Every tool acts on the mailbox from the token; API-backed tools check that
  items belong to it (same rule as the `user` role).
* Every tool call is logged (user, client, tool, result, folders and UIDs; no subjects, bodies or
  recipients).
* The consent page names the client and its redirect host, sets
  `frame-ancestors 'none'`, and uses a CSRF cookie.

### Affected Containers

- mcp-mailcow (new, `data/Dockerfiles/mcp`)
- nginx-mailcow (template vars `SKIP_MCP`, `MCPHOST`; image tag bumped)
- dovecot-mailcow (generates `mcp_trusted_ip.conf`; image tag bumped)

Also: `generate_config.sh`, `_modules/scripts/new_options.sh`, the image
build workflow and its build override.

## Did you run tests?

### What did you tested?

* 132 automated tests in the mailcow-mcp repository, on Python 3.12 and 3.14 (the
  image's version): unit tests; redirect URI checks; the OAuth flow
  and HTTP transport; every mail tool against `ghcr.io/mailcow/dovecot:2.3.21.1-6`
  with mailcow's `dovecot.folders.conf`; tokens in Redis 7.4; the API tools
  against a mocked mailcow API.
* End to end: the built image behind nginx with the location block from
  this PR, driven by the MCP Python SDK's own OAuth client (discovery,
  registration, PKCE, consent, token, tool calls).
* `nginx -t` on the config rendered by `bootstrap.py` from
  `ghcr.io/mailcow/nginx:1.30.9-1`, with `SKIP_MCP=n` and `SKIP_MCP=y`.

### What were the final results? (Awaited, got)

All tests pass. With `SKIP_MCP=y` (default) nginx renders no MCP location and
the container idles. Dovecot logs MCP logins with the client's address
(`rip=`), not the container's.
