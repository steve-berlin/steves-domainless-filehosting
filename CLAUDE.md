# CLAUDE.md — dfs project notes

Working notes for agents/developers on this repo. User-facing docs are in
[README.md](README.md). Keep both current as the code changes (project rule).

## What this is

`dfs` is a minimal, single-binary **user-host** file host in **Go, standard
library only (zero external dependencies)** — the Google-Drive-like sibling of
the peer-to-peer `steves-p2p-filehosting` (`sfs`). It keeps `sfs`'s philosophy
and even reuses its framed-AEAD crypto and self-signed-cert code, but adds user
accounts, sessions, a web UI, and server-side encryption at rest. Decisions made
deliberately — do not reverse without asking the user:

- **Language:** Go stdlib only. `go.mod` must stay free of a `require` block.
  Requires Go 1.24+ for `crypto/pbkdf2`.
- **Structure:** user-host (accounts), not peer-to-peer. Operator drives the host
  via the CLI (direct data-dir access, no auth); end users use the web UI / REST
  API and only see their own files.
- **Encryption:** server-side **at rest** (not E2E). Blobs sealed under a
  per-data-dir master key. The server can read files by design — that's what
  makes it Drive-like. If you ever need E2E, that's `sfs`, not this.
- **Auth:** username + password (PBKDF2-HMAC-SHA256), in-memory sessions via an
  `HttpOnly; Secure; SameSite=Strict` cookie.

## Layout

| File | Responsibility |
|---|---|
| `crypto.go` | `DFS1` chunked AES-256-GCM streaming `Encrypt`/`Decrypt`. Same scheme as `sfs`'s SFS1, magic renamed `DFS1`; no browser re-implementation needed (server decrypts). |
| `auth.go` | PBKDF2 password `hashPassword`/`verifyPassword` (format `pbkdf2$iter$salt$hash`), constant-time compare. |
| `store.go` | `Store`: flock-guarded JSON `manifest.json` (users + files), atomic writes, `master.key` load/generate, in-memory sessions, share-token lookup. Holds `User`/`File`/`session` + `randToken`. |
| `server.go` | HTTP: routes (method+path `ServeMux`), session cookie, security headers/CSP, upload(encrypt)/download(decrypt)/list/delete/share/public handlers, self-signed cert auto-gen. Embeds `web/*.html`. |
| `web/login.html` | Sign-in page (posts to `/api/login`). |
| `web/app.html` | File list: drag-drop upload, download, delete, share toggle. Talks only to the same-origin JSON API. |
| `main.go` | CLI dispatch: `serve`, `useradd`, `userdel`, `users`, `put`, `get`, `ls`, `rm`. `parseArgs` allows flags interleaved with positionals. |
| `crypto_test.go`, `auth_test.go` | Crypto round-trip/tamper/truncation/wrong-key; password round-trip/salt/malformed; store auth + file/share/ownership lifecycle. |

## DFS1 container format (the load-bearing invariant)

```
header = magic "DFS1"[4] | noncePrefix[8] | plaintextSize[8 big-endian]
frame* = ctLen[4 big-endian] | ciphertext(ctLen)   // AES-256-GCM, tag appended
```

Per frame: nonce = `noncePrefix || counter[4 BE]`; AAD = `counter[4 BE]`;
plaintext chunk ≤ 64 KiB. Identical in mechanics to `sfs`'s SFS1 (header size in
plaintext detects truncation/extension; per-frame counter blocks
reorder/duplicate). Unlike SFS1 the key never leaves the server — blobs are
sealed with `store.master`. There is no browser-side decryptor to keep in sync.

## Request flow

- `GET /` → redirect to `/login` unless a live session cookie resolves; else
  serves `web/app.html`.
- `POST /api/login` → `Store.Authenticate` (PBKDF2 verify) → mints in-memory
  session, sets `dfs_session` cookie.
- `GET /api/files` → owner's records (JSON). `POST /api/files` → multipart
  upload, `Encrypt` to `blobs/<id>`, record in manifest.
- `GET /api/files/{id}` → owner check → `Decrypt` blob to the response.
  `DELETE` → owner check → remove record + blob.
- `POST /api/files/{id}/share` `{enable}` → toggle a random public token.
- `GET /s/{token}` → constant-time token lookup → `Decrypt` to anyone (no auth).

Ownership failures and unknown ids both return 404 (don't leak existence).
Unauthenticated API calls return 401.

## Auth & sessions

- Passwords: `crypto/pbkdf2` (stdlib, Go 1.24+), 600k iterations, 16-byte salt,
  SHA-256. bcrypt/argon2 are not in stdlib; PBKDF2 is the accepted substitute.
  `verifyPassword` returns `errBadCreds` (not which field was wrong).
- Sessions are **in memory only** (`Store.sessions`), so they are never written
  to disk and a restart logs everyone out — acceptable, and avoids persisting
  bearer tokens. TTL is 24h.
- CSRF defense is `SameSite=Strict` on the session cookie. There is no separate
  CSRF token; keep the API same-origin (the CSP sets `connect-src 'self'`,
  `form-action 'self'`).

## Conventions / gotchas

- IDs, session/share tokens are random bytes via `randToken`, encoded
  `base64.RawURLEncoding`. Token/password comparisons use
  `subtle.ConstantTimeCompare`.
- The data dir holds `master.key` (at-rest key) and password hashes — git-ignored
  via `dfs-data/`, `*.pem`, `master.key`. Never commit it. Tests use `t.TempDir`.
- CLI vs API ownership: `Store.RemoveFile(id, "")` with empty owner is the
  admin/CLI force-delete; the API always passes the logged-in user.
- `main.go`'s `parseArgs` (copied from `sfs`) is required because Go's `flag`
  stops at the first positional — without it `dfs put file --user x` drops the
  flag.
- Self-signed cert means browser/`curl` need to trust or `--insecure`; `serve`
  prints the SHA-256 fingerprint to relay out-of-band.

## Verify

```sh
go vet ./... && go test ./... && go build -o dfs .
# end-to-end (plaintext, local):
DFS_PASSWORD=testpass1 ./dfs useradd alice --data /tmp/d
./dfs serve --addr 127.0.0.1:8443 --http --data /tmp/d &
curl -c jar -d 'user=alice&password=testpass1' localhost:8443/api/login
curl -b jar -F file=@README.md localhost:8443/api/files
curl -b jar localhost:8443/api/files            # list
```

## Backup

Remote Git backup is required for this project. Remote `origin` is
`github.com/steve-berlin/steves-domainless-filehosting`. Push there after
substantive changes. Commits are authored **solely as steve-berlin** (no
co-author trailer) per the user's instruction. Never commit `dfs-data/`,
`master.key`, or `*.pem`.

## Roadmap

Done: accounts + sessions, server-side encryption at rest, web UI + REST API,
public share links, CLI admin. Deferred, by design: per-user (vs per-server)
keys, encrypted filename/metadata, folders/hierarchy, quotas, multi-file/folder
upload, share expiry/limits, password reset, Tor transport (see `sfs` for the
Tor + per-recipient-key precedents).
