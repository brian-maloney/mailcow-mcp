# mailcow-mcp

A [Model Context Protocol](https://modelcontextprotocol.io) server that runs inside the
[mailcow](https://mailcow.email) stack and gives AI assistants (Claude, IDE agents, the MCP
Inspector, ...) access to a mailcow mailbox: search and read mail, organise it, save drafts, and,
if allowed, send.

* **mailcow authentication.** Users sign in with a mailcow **app password**. The server checks it
  with an IMAP login to Dovecot, so mailcow decides exactly as for any mail client: inactive
  mailboxes, protocol access, app-password restrictions, identity providers. Deleting the app
  password disconnects the assistant within about two minutes.
* **No privileged access.** Mail is read over IMAP and sent over SMTP submission *as the user*.
  No master user, no maildir access; Postfix sender checks and rate limits apply.
* **Standard MCP OAuth.** OAuth 2.1 with PKCE, dynamic client registration and discovery, so
  clients like Claude connect with just the URL `https://mail.example.com/mcp`.
* **User-chosen permissions.** The consent page lets the user allow reading only, or also
  changes (move, flag, Trash, drafts), sending, and, only if ticked, permanent deletion.
  Without that, anything the assistant deletes can be restored from Trash.
* **mailcow extras** (optional, with an API key): quarantine, temporary aliases, account details,
  and read-only admin tools (status, domains, mailboxes, queue, logs, netfilter bans), which need a
  separate permission that only listed admins can grant.

See [DESIGN.md](DESIGN.md) for the architecture and security model.

## Tools

| Tool | Permission | What it does |
|---|---|---|
| `list_folders` | read | Folders with special use and unread counts |
| `search_messages` | read | Search one folder or all (`"*"`): text, sender, recipient, subject, dates, unread, flagged, tag |
| `get_message` | read | Headers, text body (HTML converted), attachment list; optional raw HTML and all headers |
| `get_attachment` | read | An attachment as text, image or binary resource |
| `get_thread` | read | The conversation a message belongs to, including your replies in Sent |
| `move_messages` | modify | Move to another folder |
| `set_flags` | modify | Read/unread, flagged, answered, keywords (tags) |
| `delete_messages` | modify | Move to Trash |
| `delete_messages_permanently` | delete | Delete for good, including from Trash |
| `create_folder` | modify | Create (and subscribe to) a folder |
| `save_draft` | modify | Save a draft, optionally as a reply or reply-all, with attachments, optionally replacing an older draft (moved to Trash) |
| `send_message` | send | Send, reply or reply-all, with attachments; copy saved to Sent, original marked answered |
| `send_draft` | send | Send a saved draft exactly as it is; copy saved to Sent, draft moved to Trash |
| `forward_message` | send | Forward inline with attachments |
| `get_account` | read + API | Quota, protocol access, last logins, aliases |
| `list_quarantine` / `release_quarantine` | read / modify + API | Your quarantined mail |
| `list_spam_aliases` / `create_spam_alias` / `delete_spam_alias` | read / modify + API | Temporary aliases |
| `admin_*` | `mailcow.admin` + API key | `admin_status`, `admin_list_domains`, `admin_list_mailboxes`, `admin_list_aliases`, `admin_mail_queue`, `admin_logs`, `admin_quarantine`, `admin_netfilter_bans` |

Tools a user cannot use are not listed for them. Tools carry MCP annotations (read-only,
destructive, open-world), so clients can ask before deleting or sending.

**Replies** come from the address the original was sent to and leave out your own addresses. The
server learns your aliases through the mailcow API (the read-only key is enough). Without it, or if
mailcow does not let you send from that alias, a reply that could reveal your main address is not
sent until the assistant names the sender explicitly.

**Attachments** can be taken from messages in the mailbox (`attach_from_messages`) or written as text
files (`attach_text_files`). `MCP_MAX_ATTACHMENT_BYTES` limits each file taken from a message, and
`MCP_MAX_MESSAGE_BYTES` limits them together.

## Install as an add-on to mailcow

This works with an unmodified mailcow-dockerized, through its supported extension points.

1. Get this repository's files at the [release](https://github.com/brian-maloney/mailcow-mcp/releases)
   you want to run, for example with
   `git clone --branch v0.1.0 https://github.com/brian-maloney/mailcow-mcp`.

2. In your mailcow directory:

   ```bash
   cp /path/to/mailcow-mcp/deploy/site.mcp.custom data/conf/nginx/site.mcp.custom
   cp /path/to/mailcow-mcp/deploy/docker-compose.override.yml docker-compose.override.yml
   ```

   If you already have a `docker-compose.override.yml`, merge the `mcp-mailcow` service into it.

3. Append the settings from [deploy/mailcow.conf.example](deploy/mailcow.conf.example) to
   `mailcow.conf`, then set `MCP_SECRET`:

   ```bash
   cat /path/to/mailcow-mcp/deploy/mailcow.conf.example >> mailcow.conf
   echo "MCP_SECRET=$(LC_ALL=C </dev/urandom tr -dc A-Za-z0-9 | head -c 48)" >> mailcow.conf
   ```

   `MCP_IMAGE` selects the published image to run (see [Container images](#container-images)). To run
   your own build instead, set it to `mailcow-mcp:local` and build that with
   `docker build -t mailcow-mcp:local /path/to/mailcow-mcp`.

4. Optional but recommended: append [deploy/dovecot-extra.conf](deploy/dovecot-extra.conf) to
   `data/conf/dovecot/extra.conf`, so failed MCP logins are logged and banned under the client's
   address.

5. Start it and reload nginx:

   ```bash
   docker compose up -d mcp-mailcow
   docker compose restart nginx-mailcow dovecot-mailcow
   ```

6. Check: `https://mail.example.com/.well-known/oauth-authorization-server/mcp` returns JSON.

The container uses the fixed address `IPV4_NETWORK.247` (`172.22.1.247` by default), so it can be
named in `API_ALLOW_FROM` and Dovecot's `login_trusted_networks`.

### Upgrading

1. Read the [changelog](CHANGELOG.md) for the versions in between. It says when settings or the files
   in `deploy/` changed; copy those again if so.
2. If `MCP_IMAGE` names a full version, change it in `mailcow.conf`.
3. Fetch the image and restart the container:

   ```bash
   docker compose pull mcp-mailcow && docker compose up -d mcp-mailcow
   ```

Connected apps stay signed in as long as `MCP_SECRET` is unchanged. To go back, set `MCP_IMAGE` to
the earlier version and repeat step 3.

### Optional: mailcow API features

Create an API key under **System > Configuration > Access > API**, allowing access from
`172.22.1.247`, and set it in `mailcow.conf`:

* `MCP_API_KEY_READ_ONLY`: enables `get_account`, `list_quarantine`, `list_spam_aliases`, and the
  admin tools for the mailboxes in `MCP_ADMIN_USERS`.
* `MCP_API_KEY` (read-write): also enables `release_quarantine` and creating/deleting temporary
  aliases. Admin tools stay read-only either way.

The API key is admin-level. The server only ever uses it for the signed-in mailbox, and checks
ownership before changing anything, but treat the container accordingly. Consider starting
without API keys, then adding the read-only key, and the read-write key only if you need it.

**mailcow's per-mailbox ACLs do not apply to these tools.** mailcow decides whether a user may
handle their quarantine or create temporary aliases from the mailbox's ACL (*Edit mailbox >
ACL*), but its API has no way to read that ACL, and API-key requests always act as admin. With
the read-write key, every mailbox can release its own quarantined mail and manage its own
temporary aliases through MCP, even where the ACL denies it in the mailcow UI. If you rely on
those ACLs, do not set `MCP_API_KEY`; with only the read-only key, users can list but not change.

### Before exposing it

* **Real client addresses.** Login rate limits and netfilter bans need the client's real IP.
  mcp-mailcow believes the `X-Real-IP` that mailcow's nginx sets from `$remote_addr`. If another
  reverse proxy (Traefik, Caddy, a load balancer) sits in front of mailcow, `$remote_addr` is that
  proxy, and all sign-ins share one rate limit. Configure nginx's real IP module for it, for example
  in `data/conf/nginx/site.real-ip.custom` (included in every server block):

  ```nginx
  set_real_ip_from 172.22.1.1;        # the proxy's address as mailcow sees it
  real_ip_header X-Forwarded-For;
  ```

  Then check that Dovecot's log shows the client address (`rip=`) for MCP sign-ins.
* **A new sign-in page.** `/mcp/login` on your mail hostname accepts mailbox credentials, like
  SOGo does. Failed attempts are limited per client address (an IPv6 /64 counts as one) and, at
  five times that, per mailbox (`MCP_LOGIN_RATE_LIMIT`), so a single address can neither try many
  passwords nor lock a user out. With [deploy/dovecot-extra.conf](deploy/dovecot-extra.conf) failed
  attempts also count towards mailcow's netfilter bans under the client's address. Dovecot accepts
  the mailbox password there as well as app passwords; ask users to use an app password, which can
  be limited to IMAP/SMTP and revoked.
* **Which clients may connect (recommended).** By default any MCP client can register, and
  registering is anonymous, so anyone can send your users a link to a genuine sign-in page on your
  mail hostname that names an app of their choosing and returns to their own site. The page shows
  where it returns to, but an allowlist removes the risk. Set `MCP_REDIRECT_URI_ALLOWLIST` to the
  clients you use, e.g. `https://claude.ai/api/mcp/auth_callback,http://127.0.0.1:*,http://localhost:*`.
  Plain `http://` redirect URIs are only accepted for the user's own machine (localhost).
  Registration is rate limited per address (`MCP_REGISTRATION_RATE_LIMIT`) and for the server, and
  registrations nobody signs in with expire after a day.

### Container images

CI publishes multi-arch images (amd64, arm64) to `ghcr.io/brian-maloney/mailcow-mcp`, after the
tests pass:

| Tag | Built from |
|---|---|
| `X.Y.Z`, `X.Y`, `X` (from 1.0), `latest` | release tag `vX.Y.Z` |
| `X.Y.Z-rc.N` | pre-release tag `vX.Y.Z-rc.N` (does not move `latest` or `X.Y`) |
| `main`, `<branch>` | the latest commit on that branch |
| `sha-<commit>` | that commit |

Use a release tag in production. Branch tags move with every push.

### Upstream integration

[upstream/](upstream/) contains everything for proposing this as part of mailcow itself:
a patch adding the service to mailcow-dockerized (off by default, `SKIP_MCP=y`), nginx and Dovecot
integration, `mailcow.conf` options and the CI build entry, plus `apply.sh` to apply it to a
`staging` checkout and a draft pull request text.

## Connecting a client

Users first create an app password in the mailcow UI (sign in as the mailbox user, **App passwords**
tab) with IMAP access, and SMTP access if the assistant should send mail.

* **Claude** (claude.ai, Desktop, mobile): Settings > Connectors > Add custom connector, URL
  `https://mail.example.com/mcp`. A mailcow sign-in page opens; enter the address and app password
  and choose what to allow.
* **Claude Code**: `claude mcp add --transport http mailcow https://mail.example.com/mcp`
* **Other clients**: any MCP client with Streamable HTTP and OAuth support, using the same URL.

### Local (stdio) mode

Without a server-side install, the same tools can run locally and talk to mailcow's public IMAP
and SMTP ports. Example for Claude Desktop's `claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "mailcow": {
      "command": "uvx",
      "args": ["--from", "/path/to/mailcow-mcp", "mailcow-mcp", "stdio"],
      "env": {
        "MCP_IMAP_HOST": "mail.example.com",
        "MAILCOW_USERNAME": "you@example.com",
        "MAILCOW_PASSWORD_FILE": "/path/to/app-password.txt"
      }
    }
  }
}
```

stdio mode uses IMAPS (993) and SMTPS (465) with certificate verification by default.

## Configuration

All settings are environment variables. In the add-on and upstream setups they come from
`mailcow.conf` through the compose file, which sets `MCP_STORE` and the IMAP and SMTP servers itself.
`MCP_STATE_DIR` and the `_FILE` variants need a volume, so they are for other setups.

| Variable | Default | Meaning |
|---|---|---|
| `MCP_PUBLIC_URL` | `https://${MAILCOW_HOSTNAME}/mcp` | External URL of the MCP endpoint; also the OAuth issuer |
| `MCP_SECRET` / `_FILE` | (required) | 32+ characters; keys token lookup and encryption |
| `MCP_STATE_DIR` | | Alternative to `MCP_SECRET`: generate and keep a secret here |
| `MCP_STORE` | `memory` | `redis` in the stack (`MCP_REDIS_HOST`, `MCP_REDIS_PORT`, `REDISPASS`) |
| `MCP_IMAP_HOST` / `_PORT` / `_SECURITY` | `dovecot` / `143` / `starttls` | stdio: your host / `993` / `tls` |
| `MCP_SMTP_HOST` / `_PORT` / `_SECURITY` | `postfix` / `587` / `starttls` | stdio: IMAP host / `465` / `tls` |
| `MCP_TLS_VERIFY` | `n` in the stack, `y` in stdio | Verify IMAP/SMTP certificates (inside the stack the internal names do not match the certificate, as for SOGo) |
| `MCP_TLS_SERVER_NAME` | | Name to verify certificates against |
| `MCP_PERMISSIONS` | `read,modify,send` | What users may grant: `read`, `modify`, `delete`, `send` (see below) |
| `MCP_REDIRECT_URI_ALLOWLIST` | | Comma-separated `scheme://host[:port][/path]` patterns; only clients whose redirect URIs match may connect. Host and scheme match exactly (`*.example.com` for subdomains); port `*` means any port, no port the default one; the path may use `*`, and no path allows any path |
| `MCP_ADMIN_USERS` | | Mailboxes that get the admin tools |
| `MAILCOW_API_URL` | `https://nginx-mailcow:${HTTPS_PORT}` when a key is set | mailcow API base URL |
| `MAILCOW_API_KEY` / `MAILCOW_API_KEY_READ_ONLY` (`_FILE`) | | API keys (from `MCP_API_KEY` / `MCP_API_KEY_READ_ONLY`) |
| `MCP_TRUSTED_PROXIES` | `127.0.0.1/32,::1/128` | Peers whose `X-Real-IP` is believed |
| `MCP_ACCESS_TOKEN_TTL` / `MCP_REFRESH_TOKEN_TTL` | `3600` / `2592000` | Token lifetimes in seconds (`0` disables refresh tokens) |
| `MCP_LOGIN_RATE_LIMIT` | `10` | Failed sign-ins per client address per 15 minutes; a mailbox accepts five times as many from all addresses together |
| `MCP_REGISTRATION_RATE_LIMIT` | `20` | Client registrations per address per hour; the server accepts ten times as many in total |
| `MCP_MAX_MESSAGE_BYTES` / `MCP_MAX_ATTACHMENT_BYTES` | 50 MiB / 10 MiB | Size limits for reading |
| `MAILCOW_USERNAME` / `MAILCOW_PASSWORD` (`_FILE`) | | stdio mode credentials |
| `MCP_LOG_LEVEL` | `INFO` | Log level; the audit log needs `INFO` or `DEBUG` |
| `SKIP_MCP` | `n` | `y` keeps the container idle |

### Permissions

Each permission is an OAuth scope (`mail.<name>`). `MCP_PERMISSIONS` decides which ones the
server offers; each user then chooses on the sign-in page.

| Permission | Allows | Sign-in page |
|---|---|---|
| `read` | Search and read mail, account details | always granted |
| `modify` | Move, flag, move to Trash, create folders, save drafts, release quarantine, temporary aliases | ticked |
| `delete` | Delete mail for good, including emptying it from Trash | unticked |
| `send` | Send, reply and forward, send drafts | ticked |
| `mailcow.admin` | The read-only `admin_*` tools | unticked; offered when `MCP_ADMIN_USERS` is set, granted only to those mailboxes |

IMAP deletion cannot be undone, so it is a permission of its own and is not offered by default.
Add it with `MCP_PERMISSIONS=read,modify,delete,send`. Removing a permission also takes effect
for apps that were already connected.

The sign-in page describes what each permission covers on your server, including the mailcow API
tools it unlocks (with the read-write key, `modify` includes releasing quarantined mail).

### Audit log

Every tool call is logged as one JSON line by the `mailcow_mcp.audit` logger, so
`docker compose logs mcp-mailcow | grep mailcow_mcp.audit` shows what assistants did:

```
2026-12-20 10:21:31,259 INFO mailcow_mcp.audit: {"user": "you@example.com", "client": "3f1c...", "grant": "kX82hPqa", "tool": "delete_messages", "result": "ok", "ms": 41, "target": {"folder": "INBOX", "uids": [812, 813]}, "done": {"moved_to_trash": 2, "not_found": 0}}
```

* `client` is the OAuth client ID. The `authorized client` line logged at sign-in shows the name that
  goes with it (as the client gave it, unverified). In stdio mode it is `stdio`.
* `result` is `ok`, `error`, `denied` (missing permission) or `cancelled`.
* `target` and `done` hold folder names, UIDs, quarantine IDs, the Message-ID of sent mail and counts.
  Subjects, bodies, search terms, filenames, recipients and error texts are left out; find recipients
  in Postfix's log by the Message-ID. (Lines from other loggers can quote error messages.)
* Entries have level INFO: setting `MCP_LOG_LEVEL` to `WARNING` or higher turns the audit log off.

## Development

```bash
uv venv && uv pip install -e ".[dev]"
.venv/bin/pytest                      # unit tests, OAuth flow, mocked mailcow API
.venv/bin/ruff check src tests && .venv/bin/ruff format --check src tests
```

Integration tests use mailcow's own Dovecot build and Redis:

```bash
docker compose -f tests/integration/docker-compose.yml -p mailcow-mcp-it up -d
MAILCOW_MCP_IT=1 .venv/bin/pytest tests/integration
```

End to end through nginx with the MCP SDK's OAuth client:

```bash
docker compose -f tests/integration/docker-compose.stack.yml -p mailcow-mcp-stack up -d --build
MAILCOW_MCP_STACK=http://localhost:18080 .venv/bin/pytest tests/integration/test_stack.py
```

### Releasing

The version lives only in `src/mailcow_mcp/__init__.py`. To release:

1. Set `__version__` (e.g. `"0.2.0"`, or `"0.2.0-rc.1"` for a pre-release) and describe the release in
   [CHANGELOG.md](CHANGELOG.md) under `## 0.2.0`. For a new minor version, also update `MCP_IMAGE` in
   `deploy/mailcow.conf.example`. Commit and push.
2. Tag that commit `v` + the version, and push the tag:

   ```bash
   git tag -a v0.2.0 -m "mailcow-mcp 0.2.0" && git push origin v0.2.0
   ```

CI then runs the tests, publishes the images, and creates the GitHub release with the changelog entry
as its notes. Release candidates are marked as pre-releases and use the entry of the version they lead
to, unless they have their own. CI refuses to publish a tag that does not match `__version__` or has no
changelog entry.

## Security

Please report vulnerabilities privately; see [SECURITY.md](SECURITY.md).

## Known limitations

* Sieve filters (ManageSieve), contacts and calendars (SOGo/DAV) are not covered yet.
* mcp 2.3's revocation endpoint requires a `client_secret` form field even for public clients, so
  revocation requests from clients that omit it are rejected; their tokens still expire normally.
* A single container keeps per-user IMAP connections in memory; it is not meant to be scaled to
  several replicas.
* Refresh tokens are single use. If one is presented again after it was exchanged (for example a
  client that retries a refresh whose response it lost), the server assumes it leaked and revokes
  the whole connection, and the user signs in again.

## License

GPL-3.0, like mailcow.
