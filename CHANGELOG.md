# Changelog

Each release has an entry here, which is also used as the notes of its GitHub release. Entries say when
settings or the files in `deploy/` changed and need attention when upgrading.

Versions follow [Semantic Versioning](https://semver.org). Before 1.0, a new minor version (0.x) may
change settings or tools in incompatible ways.

## 0.1.0

The first release: an MCP server that runs inside the mailcow stack and gives AI assistants access to
a mailbox, with the permissions its user chooses.

- **Sign-in:** OAuth 2.1 with a mailcow app password, checked by Dovecot. Deleting the app password
  disconnects the assistant within about two minutes.
- **Permissions:** users choose between reading, changes, sending and permanent deletion. Permanent
  deletion is not offered by default.
- **Reading:** list folders, search, read messages, conversations and attachments.
- **Organising:** move, flag and tag messages, move them to Trash, create folders.
- **Writing:** send, reply, reply to all and forward, with attachments. Drafts can be saved for review
  and then sent exactly as they were saved.
- **mailcow features** (optional, with an API key): account details, quarantine, temporary aliases, and
  read-only admin tools for the mailboxes you list.
- **Audit log:** one line per tool call, without message content.
- **Local mode:** the same tools over stdio, against any mailcow's public IMAP and SMTP ports.

Known limitations are listed in the [README](README.md#known-limitations).
