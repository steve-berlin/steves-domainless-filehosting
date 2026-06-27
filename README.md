# dfs — minimal user-host file host

A tiny, single-binary file host with **user accounts**, like a stripped-down
Google Drive. Users sign in, upload, download, delete, and share their own
files. Files are **encrypted at rest**: a thief who steals the server's disk
gets ciphertext only.

It is the user-host sibling of
[steves-p2p-filehosting](https://github.com/steve-berlin/steves-p2p-filehosting)
(`sfs`), which hands a single file to one recipient peer-to-peer. `dfs` keeps the
same philosophy — **one static binary, zero external dependencies, pure Go
standard library** — but adds accounts and a web UI.

- **Accounts.** Username + password (PBKDF2-HMAC-SHA256), server-side sessions.
- **Server-side encryption at rest.** Every blob is sealed with the data dir's
  master key (AES-256-GCM, the `DFS1` framed container). The key lives in
  `dfs-data/master.key`, never in the manifest.
- **Web UI *and* REST API.** A logged-in user gets a drag-and-drop file list in
  the browser; the same JSON API drives the CLI or any client.
- **Public share links.** Flip a file to a public `/s/<token>` URL anyone can
  download, no account needed. Flip it back off to revoke.
- **Self-signed TLS, no domain required.** `serve` auto-generates a cert and
  prints its SHA-256 fingerprint to relay out-of-band.

## How it works

```
   operator (CLI, local disk)            user (browser / API)
 ┌────────────────────────────┐       ┌──────────────────────────┐
 │ dfs useradd alice          │       │ sign in (password)        │
 │ dfs serve --public host:443│ ────► │  → session cookie          │
 │   (encrypts blobs at rest) │       │ upload / list / download   │
 │ dfs ls / get / rm (admin)  │       │ share → /s/<token>         │
 └────────────────────────────┘       └──────────────────────────┘
        dfs-data/  (master.key + manifest.json + blobs/ + cert)
```

The **operator** runs on the host machine and uses the CLI (which touches the
data dir directly — no login, it already has disk access). **End users** never
touch the CLI; they use the web UI or REST API and only ever see their own
files.

## Quick start

```sh
go build -o dfs .

# 1. Create an account (password via prompt or $DFS_PASSWORD).
DFS_PASSWORD='a-strong-passphrase' ./dfs useradd alice

# 2. Run the host (HTTPS, self-signed cert auto-generated on first run).
./dfs serve --public 203.0.113.5:8443 &

# 3. Open https://203.0.113.5:8443/ in a browser, sign in as alice,
#    and drag a file in. Or drive it from the CLI / API.
```

For a quick local trial without TLS warnings, use `--http` on `localhost`:

```sh
./dfs serve --addr 127.0.0.1:8443 --http &
# browse http://127.0.0.1:8443/
```

## Commands

| Command | Purpose |
|---|---|
| `dfs serve [--addr :8443] [--public host:port] [--data DIR] [--http]` | Run the host (web UI + REST API). |
| `dfs useradd <name> [--data DIR]` | Create an account. Password from `$DFS_PASSWORD` or stdin. |
| `dfs userdel <name> [--data DIR]` | Delete an account and all its files. |
| `dfs users [--data DIR]` | List accounts. |
| `dfs put <file> --user <name> [--data DIR]` | Encrypt + store a file for a user (admin upload). |
| `dfs get <id> [-o out] [--data DIR]` | Decrypt a stored file to disk (or `-o -` for stdout). |
| `dfs ls [--user name] [--data DIR]` | List files — all, or one user's. |
| `dfs rm <id> [--data DIR]` | Delete a file and its blob. |

Passwords must be at least 8 characters. The CLI has no terminal echo masking
(stdlib has no portable way to do it); prefer `$DFS_PASSWORD` or piping in
scripts.

## REST API

All endpoints are same-origin and gated by the `dfs_session` cookie (set by
`POST /api/login`). The session cookie is `HttpOnly`, `Secure` over HTTPS, and
`SameSite=Strict` — that strict policy is the CSRF defense.

| Method & path | Body | Purpose |
|---|---|---|
| `POST /api/login` | form `user`, `password` | Sign in; sets session cookie. |
| `POST /api/logout` | — | Invalidate the session. |
| `GET /api/files` | — | List the caller's files (JSON). |
| `POST /api/files` | multipart `file` | Upload (encrypted at rest). |
| `GET /api/files/{id}` | — | Download (decrypted) — owner only. |
| `DELETE /api/files/{id}` | — | Delete a file — owner only. |
| `POST /api/files/{id}/share` | JSON `{"enable":bool}` | Toggle a public link. |
| `GET /s/{token}` | — | Public download, no auth. |

## Security model

**What's protected.** File *contents* are encrypted at rest with AES-256-GCM.
Steal the disk and you get ciphertext plus the master key file — so protect the
data dir's filesystem permissions (it is created `0700`, key `0600`). Passwords
are stored only as salted PBKDF2 hashes (600k iterations).

**What's not.** This is server-side encryption, not end-to-end: the running
server can read files (it must, to serve previews/downloads to logged-in users).
If you need the server to be unable to read contents, use the peer-to-peer
sibling `sfs` instead. Filenames and content-types are stored in plaintext
metadata in the manifest.

**TLS.** The cert is self-signed (there is no domain), so `serve` prints its
SHA-256 fingerprint — relay it out-of-band so users can verify it on first use.
Use `--http` only on a trusted LAN. A reverse proxy with a real cert also works.

## Data directory

Everything lives under `./dfs-data/` (override with `--data`):

```
dfs-data/
  blobs/<id>       encrypted file containers (DFS1 format)
  manifest.json    users (password hashes) + file records
  master.key       32-byte at-rest encryption key  ← never commit
  cert.pem key.pem self-signed TLS material
```

This directory contains the master key and password hashes — it is git-ignored
and must not be committed or shared. Sessions are in memory only; restarting the
server logs everyone out.

## Development

```sh
go vet ./...
go test ./...      # crypto round-trip/tamper/truncation, password + store logic
go build -o dfs .
```

No third-party modules — `go.mod` has no `require` block. Requires Go 1.24+
(for `crypto/pbkdf2`); developed against Go 1.26.
