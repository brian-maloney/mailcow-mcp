# mailcow-mcp design

This document records how the server is put together and why. `README.md`
covers installation and use.

## Goal

Give MCP clients (Claude, IDE agents, the MCP Inspector, ...) access to a
mailcow mailbox through a component that runs **inside the mailcow stack**,
authenticates against mailcow itself, and respects the policies mailcow
already enforces (for mail access completely, since that goes through
Dovecot and Postfix as the user; for the optional API tools see the
exception under Tools). It replaces generic IMAP bridges that need a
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
| `mailcow.admin` | the read-only `admin_*` tools | unticked, offered only when `MCP_ADMIN_USERS` is set |

IMAP deletion (`\Deleted` + `EXPUNGE`) is final, so it is kept apart from
`mail.modify`: with `mail.modify` alone nothing is ever expunged, and
everything an assistant removes can be restored from Trash.

The admin tools read server-wide data (every mailbox's quarantine, logs), so
they have a scope of their own rather than riding on `mail.read`: an admin
who connects an assistant to their own mailbox has to tick it, and it is
dropped after sign-in for mailboxes not listed in `MCP_ADMIN_USERS`. The
consent page labels also name the mailcow API tools a scope unlocks on this
server (quarantine release and temporary aliases under `mail.modify`).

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
glob. Plain `http` is accepted only for loopback hosts (native apps).
Registered clients are re-checked on every use, so tightening the
allowlist also locks out clients registered before.

Registration is anonymous and writes to mailcow's Redis, which has no memory
limit, so it is bounded: a 16 KiB request body, a 100-character printable
client name, at most 10 redirect URIs, a per-address and a server-wide rate
limit, and a 24-hour lifetime for registrations nobody has signed in with
(the first sign-in extends it to 180 days). The consent page quotes the
client name and says it is unverified; the redirect host is the reliable
part.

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
`401` and starts a fresh login. Because Dovecot never re-checks the password
of a session that is already logged in, the server makes sure such a login
happens often enough:

* pooled IMAP sessions are replaced by a fresh login after two minutes, even
  when they are in constant use;
* tools that use only the mailcow API check the login through the same pool;
* every refresh-token exchange checks the password with a fresh login.

Clients can also revoke explicitly through the RFC 7009 endpoint.

Codes and refresh tokens are redeemed with an atomic get-and-delete, so two
concurrent requests cannot both succeed. A redeemed value leaves a tombstone;
presenting it again revokes the grant (RFC 9700 §4.14.2), because one of the
two parties holding it should not. Revocation marks the grant before deleting
its tokens, and issuing checks the mark after recording new ones, so tokens
issued during a revocation do not escape it.

### Brute-force protection

The login form limits failed attempts in the store: per client address
(`MCP_LOGIN_RATE_LIMIT`, IPv6 counted per /64) and, at five times that, per
mailbox from all addresses. Successful sign-ins do not count and do not reset
anything, so a valid login of one's own cannot clear the address's counter,
and one address cannot lock another user out. Refused attempts are not
counted, so hammering at the limit does not extend it. Dovecot sees
connections from the container's private address, which mailcow's netfilter
never bans, so the server limits attempts itself. It also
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
| Sending | `send_message` (new, reply, reply-all), `send_draft`, `forward_message` | SMTP + IMAP (copy to Sent) |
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
* Replies come from the address the original was sent to, and never go to the user's own
  addresses. Aliases come from the mailcow API (`goto`, and `sender_allowed`, the field Postfix's
  sender check uses). When replying would reveal the main address to someone who wrote to another
  one, or might because aliases cannot be looked up, `send_message` refuses until `from_address`
  is given; `save_draft` only warns, because a draft can still be corrected.
* `send_draft` sends the stored message, not arguments repeated by the model, so what the user
  reviewed is what goes out: IMAP messages never change under their UID, and an edited draft gets a
  new one. Only the date and draft-only headers differ. `Sender` and `Resent-*` are removed, so
  Postfix's sender check applies to the visible From address. The draft moves to Trash only after
  Postfix accepted it, so a failed one can be sent again and a retry after success finds no draft.
  If that move fails, the result says not to send it again.
* Quotes in HTML replies contain the original's text, escaped, never its HTML.
* Attachments are named by message and index, so files do not pass through the model.
* Every tool call is written to the audit log (`audit.py`) from a fixed list of fields (identity,
  tool, outcome, folders, UIDs, counts), so no subject, body, search term or address can get in by
  accident. It matters most for quarantine release, which mailcow itself only sees as the API key.
* Message content is untrusted third-party data. Server instructions say so,
  and HTML bodies are turned into plain text rather than passed through.
* Tools are hidden from users who cannot call them: API tools when no key is
  configured, admin tools for mailboxes not in `MCP_ADMIN_USERS` or without
  the `mailcow.admin` scope.
* mailcow API calls that act for a user check ownership first (for example a
  quarantine item's recipient must be the authenticated mailbox, the same rule
  mailcow applies to the `user` role).
* Exception: mailcow also gates quarantine handling and temporary aliases on
  the mailbox's ACL. The API offers no way to read a user's ACL, and API-key
  sessions always act as admin, so these tools cannot honour it. The README
  says so next to the API key setup: without `MCP_API_KEY` the write tools
  are off.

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
  few idle minutes and replaced by a fresh login after two minutes (see
  Credential storage). The pool key includes a hash of the password, so a
  changed password never reuses an old session.
* Every command argument is checked for NUL, CR and LF before it is sent,
  whatever the Python version's `imaplib` checks; keywords must match
  `\$?[A-Za-z0-9_.-]{1,64}` in full.

## Upstream integration

`deploy/` works with an unmodified mailcow through the supported extension
points: `docker-compose.override.yml` and
`data/conf/nginx/site.*.custom`. `upstream/` holds a patch that adds the
service to mailcow-dockerized itself: a `mcp-mailcow` compose service
disabled by default (`SKIP_MCP=y`), nginx template blocks, and
`generate_config.sh` entries.
