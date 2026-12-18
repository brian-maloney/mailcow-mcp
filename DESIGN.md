# mailcow-mcp design

This document records how the server is put together and why. `README.md`
covers installation and use.

## Goal

Give MCP clients (Claude, IDE agents, the MCP Inspector, ...) access to a
mailcow mailbox through a component that runs **inside the mailcow stack**,
authenticates against mailcow itself, and respects every policy mailcow
already enforces. It replaces generic IMAP bridges that need a
mailbox password pasted into a third-party service.

Non-goals: being a general IMAP/MCP bridge for arbitrary providers, or a
replacement for the mailcow admin UI.

## Shape

```
 MCP client ──HTTPS──▶ nginx-mailcow ──HTTP──▶ mcp-mailcow ──IMAP/STARTTLS──▶ dovecot-mailcow
                       /mcp, /.well-known/…     (this project) ─SMTP/587──────▶ postfix-mailcow
                                                     │      ──HTTPS API──────▶ nginx-mailcow (optional)
                                                     └──────────────────────▶ redis-mailcow (token store)
```

* One container, `mcp-mailcow`, on `mailcow-network`. It publishes no ports;
  mailcow's nginx proxies `https://MAILCOW_HOSTNAME/mcp` to it.
* Mail access is plain IMAP and SMTP submission against the internal Dovecot
  and Postfix, **as the user**. Nothing reads maildirs directly, uses the
  Dovecot master user, or bypasses Dovecot auth.
* The mailcow REST API is optional. When an API key is configured it adds
  mailcow-specific tools (quarantine, spam aliases, account details) and
  read-only admin tools.
* Tokens live in mailcow's Redis (keys prefixed `MCP_`), or in memory for a
  single-process development server.

## Authentication

MCP's HTTP transport uses OAuth 2.1 with PKCE, Dynamic Client Registration
(RFC 7591) and protected-resource metadata (RFC 9728). mailcow ships an OAuth2
server, but it cannot be used here as-is: it has no authorization-server
metadata, no dynamic registration, and its tokens only grant the `profile`
scope, so the MCP server would still need some way to open the user's mailbox.
Bridging that gap would mean the Dovecot master user, which grants access to
every mailbox and is not enabled by default.

So `mcp-mailcow` is its own authorization server, and the credential it asks
for is a **mailcow app password** (the normal mailbox password also works if
the admin allows it):

1. The client discovers metadata, registers itself, and sends the user to
   `/mcp/authorize`.
2. The user sees a login page naming the requesting client and its redirect
   host, and enters their address and app password.
3. `mcp-mailcow` verifies them with an IMAP `LOGIN` to Dovecot. Dovecot asks
   `mailcowauth.php`, so mailcow's rules apply unchanged: inactive mailboxes,
   per-protocol access (`imap_access`), app-password protocol restrictions,
   identity providers, and logging into the "Last logins" view.
4. On success the server issues an authorization code, then an access token
   (1 h) and a rotating refresh token (30 d).

Permissions are OAuth scopes, and the consent page lets the user choose:

| Scope | Allows | On the consent page |
|---|---|---|
| `mail.read` | searching and reading | always granted |
| `mail.modify` | moving, flagging, moving to Trash, folders, drafts, quarantine release, temporary aliases | ticked |
| `mail.delete` | deleting for good, including from Trash | unticked |
| `mail.send` | sending and forwarding | ticked |

IMAP deletion (`\Deleted` + `EXPUNGE`) is final, so it is kept apart from
`mail.modify`: with `mail.modify` alone nothing is ever expunged, and
everything an assistant removes can be restored from Trash.

Admins set which scopes the server offers with `MCP_PERMISSIONS` (default
`read,modify,send`, so permanent deletion is off), and which clients may
register with `MCP_REDIRECT_URI_ALLOWLIST`. Tools are checked against both the
token's scopes and the current `MCP_PERMISSIONS`, so narrowing it takes effect
for tokens issued earlier.

Redirect URIs decide where authorization codes go, so they are parsed strictly
(`redirects.py`): URIs with user info (`http://localhost:1@attacker.example/`),
fragments, backslashes, whitespace or unusual host characters are refused
outright, because browsers may read them differently from Python. Allowlist
patterns compare scheme, host, port and path separately rather than as one
glob. Registered clients are re-checked on every use, so tightening the
allowlist also locks out clients registered before.

### Credential storage

The server must replay the password to Dovecot and Postfix on later requests,
so it has to keep it. It does so without storing anything that can be used
on its own:

* Each token is 256 random bits. The store key is
  `HMAC-SHA256(MCP_SECRET, token)`, so a store dump does not reveal tokens.
* The password is sealed with AES-256-GCM under a key derived by
  `HKDF-SHA256(token, salt=MCP_SECRET)`. Only someone presenting the token
  can unseal it; a dump of Redis plus `MCP_SECRET` is still not enough.
* Authorization codes, access tokens and refresh tokens each carry their own
  sealed copy, and all belong to one *grant* so that they can be revoked
  together.

Revocation follows mailcow: delete or change the app password and the next
IMAP login fails. The server then revokes the whole grant, so the client gets
`401` and starts a fresh login. Clients can also revoke explicitly through
the RFC 7009 endpoint.

### Brute-force protection

The login form is rate limited per client IP and per username in the store.
Dovecot sees connections from the container's private address, which
mailcow's netfilter never bans, so the server limits attempts itself. It also
sends the real client address in an IMAP `ID` command (`x-originating-ip`).
Dovecot honours it only for networks listed in `login_trusted_networks`;
adding the container's address there (see README) makes failed logins appear
in mailcow's logs and netfilter under the attacker's address.

## Tools

All mail tools act only on the authenticated mailbox. Identities come from the
token, never from tool arguments.

| Group | Tools | Needs |
|---|---|---|
| Mail (read) | `list_folders`, `search_messages`, `get_message`, `get_attachment`, `get_thread` | IMAP |
| Mail (write) | `move_messages`, `set_flags`, `delete_messages` (to Trash), `create_folder`, `save_draft` | IMAP |
| Permanent deletion | `delete_messages_permanently` | IMAP, `mail.delete` |
| Sending | `send_message` (new, reply, reply-all), `forward_message` | SMTP + IMAP (copy to Sent) |
| mailcow account | `get_account`, `list_quarantine`, `release_quarantine`, `list_spam_aliases`, `create_spam_alias`, `delete_spam_alias` | API key |
| Admin (read-only) | `admin_status`, `admin_list_domains`, `admin_list_mailboxes`, `admin_list_aliases`, `admin_mail_queue`, `admin_logs`, `admin_quarantine`, `admin_netfilter_bans` | read-only API key and `MCP_ADMIN_USERS` |

Design rules:

* Tool annotations mark read-only, destructive and open-world tools so that
  clients can ask before deleting or sending.
* `delete_messages` only moves to Trash and refuses messages already there.
  `save_draft` with `replace_draft_uid` moves the old draft to Trash too.
* Expunging always uses `UID EXPUNGE` on the chosen messages. Without UIDPLUS
  the server refuses, because a plain `EXPUNGE` would also remove messages
  another client had flagged `\Deleted`.
* Sending goes through Postfix submission with the user's own SASL login, so
  sender-login checks, rate limits, footers and DKIM apply as for any client.
  The message is then appended to the user's Sent folder, as SOGo does.
* Message content is untrusted third-party data. Server instructions say so,
  and HTML bodies are turned into plain text rather than passed through.
* Tools are hidden from users who cannot call them: API tools when no key is
  configured, admin tools for mailboxes not in `MCP_ADMIN_USERS`.
* mailcow API calls that act for a user check ownership first (for example a
  quarantine item's recipient must be the authenticated mailbox, the same rule
  mailcow applies to the `user` role).

## Transports

* **Streamable HTTP** with OAuth (the in-stack deployment).
* **stdio** for a local install: credentials come from
  `MAILCOW_USERNAME` / `MAILCOW_PASSWORD` and the server talks to the public
  IMAP/SMTP ports. Useful for desktop clients and for development.

## IMAP details

* Folder names are modified UTF-7 on the wire and UTF-8 in tools.
* Non-ASCII search terms use `CHARSET UTF-8` with `LITERAL+`, which Dovecot
  supports. Full-text search uses mailcow's Dovecot FTS when enabled.
* Results are newest first (`SORT (REVERSE ARRIVAL)` when available).
* Each user gets one pooled connection, serialised by a lock, closed after a
  few idle minutes. The pool key includes a hash of the password, so a changed
  password never reuses an old session.

## Upstream integration

`deploy/` works with an unmodified mailcow through the supported extension
points: `docker-compose.override.yml` and
`data/conf/nginx/site.*.custom`. `upstream/` holds a patch that adds the
service to mailcow-dockerized itself: a `mcp-mailcow` compose service
disabled by default (`SKIP_MCP=y`), nginx template blocks, and
`generate_config.sh` entries.
