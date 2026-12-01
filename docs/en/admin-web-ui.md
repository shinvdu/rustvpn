# Admin Web UI

**English** | [中文](../zh/admin-web-ui.md) | [Русский](../ru/admin-web-ui.md)

> Status: implemented as a standalone admin process on branch `feature/admin-web-ui`
> Design rationale: [`admin-web-ui-plan.md`](../dev/admin-web-ui-plan.md) (§0.2 is the target architecture)

The admin side consists of two **independent programs** that share only low-level libraries:

```text
Browser ──TLS──▶ Caddy/Nginx ──▶ rustvpn-admind
                                  ├─ HTTP API + static UI
                                  ├─ Argon2id login / CSRF / roles
                                  ├─ SQLite history / audit
                                  └─ config validation / backups / write peers.yaml
                                           │
                                           │ /run/rustvpn/control.sock
                                           │ length-prefixed JSON + peer credentials
                                  rustvpn-server
                                  ├─ UDP/TCP/TAP data plane
                                  └─ status/sessions/kick/reload/subscribe
```

- `rustvpn-server` does not link axum/SQLite/static assets and does not exit when the admin side fails.
- `rustvpn-admind` runs as a dedicated user and **does not need `CAP_NET_ADMIN`**; it kicks sessions and triggers hot reload only through the control socket, and reads/writes configuration through the filesystem.
- With `-control` disabled the server behaves exactly as before; admind can still start, but stays in "server offline" mode (read-only view of configuration/backups/history, configuration cannot be applied).

## Features

- **Client list**: every client in the configuration (enabled/disabled) plus currently online sessions, showing name, id, address, UDP/TCP, mode, MTU, rate, current-month usage, cumulative traffic and last activity.
- **Traffic statistics**: sampled every 10 seconds; 1h/24h/7d/30d line charts; session history; per-identity lifetime totals and monthly usage; wire bytes and TAP payload bytes are shown separately.
- **Client management**: create (generate a passphrase or import a long-form verifier), edit, disable/enable, delete, rotate passphrase, disconnect immediately (control command, no 60-second wait).
- **Operations**: service status, recent events, configuration YAML preview/apply/backup/restore, audit log, Prometheus `/metrics`, health checks, SSE live refresh.
- **Authentication**: Argon2id admin passphrase, in-memory session cookie, CSRF, login rate limiting, `admin`/`viewer` roles.

## Build

```bash
# Data plane (without admin dependencies)
cargo build --release -p rustvpn-server

# Admin daemon + initialization tool
cargo build --release -p rustvpn-admin --bins
# Produces: rustvpn-admind, rustvpn-admin-passwd

# Static musl (server and admind can each be built alone)
cargo build --release --target x86_64-unknown-linux-musl -p rustvpn-server
cargo build --release --target x86_64-unknown-linux-musl -p rustvpn-admin --bins
```

A plain `cargo build` still contains only the original CLI/server members; the admin dependencies (axum, hyper, rust-embed, bundled rusqlite) go only into `rustvpn-admind`.

## Initializing the administrator

The admin side does not offer a "set a passphrase on first visit" window; when the database has no administrator, `rustvpn-admind` refuses to start and the data-plane VPN is unaffected.

```bash
# The directory belongs to the admin user
sudo install -d -m 0750 -o rustvpn-admin -g rustvpn-adm /var/lib/rustvpn
sudo rustvpn-admin-passwd -db /var/lib/rustvpn/admin.db -user admin
# Enter the passphrase twice interactively; non-interactive use -password-file PATH (file contains only the passphrase, delete it after use)
```

The database is created with mode `0600` and contains the passphrase hash and audit data; protect it like a credential.

## Starting

```bash
# 1) Data plane: enable the control socket
sudo rustvpn-server -proto all -bind 0.0.0.0:1194 \
    -conf /etc/rustvpn/peers.yaml \
    -stats 127.0.0.1:1294 \
    -control /run/rustvpn/control.sock \
    -control-group rustvpn-adm \
    -script-dir /etc/rustvpn/scripts

# 2) Admin side: standalone process, no capabilities
sudo rustvpn-admind -listen 127.0.0.1:8080 \
    -control /run/rustvpn/control.sock \
    -db /var/lib/rustvpn/admin.db \
    -conf /etc/rustvpn/peers.yaml \
    -disabled-conf /etc/rustvpn/peers.disabled.yaml \
    -backup-dir /var/lib/rustvpn/backups
```

New `rustvpn-server` flags:

| Flag | Default | Meaning |
|---|---|---|
| `-control PATH` | empty (disabled) | Local control socket; once enabled, the admin side can read live sessions / kick / reload immediately |
| `-control-group GROUP` | empty | Socket group (name or numeric gid); sets mode `0660`, otherwise `0600` |
| `-script-dir PATH` | empty (unrestricted) | Repeatable; **server-side** up/down path allowlist. With `-control` enabled **at least one** is required, otherwise the server refuses to start |

`rustvpn-admind` flags:

| Flag | Default | Meaning |
|---|---|---|
| `-listen ADDR` | `127.0.0.1:8080` | HTTP listen; loopback only is recommended |
| `-control PATH` | `/run/rustvpn/control.sock` | server control socket |
| `-db PATH` | `/var/lib/rustvpn/admin.db` | accounts, history, audit |
| `-conf PATH` | `/etc/rustvpn/peers.yaml` | enabled configuration |
| `-disabled-conf PATH` | `peers.disabled.yaml` next to `-conf` | disabled configuration |
| `-backup-dir PATH` | `backups/` next to `-db` | configuration backups |
| `-cookie-secure` | off | Set `Secure` and `__Host-` cookies; enable behind a TLS reverse proxy |
| `-script-dir PATH` | empty | Repeatable; used for UI-side prefix validation; the server's `validate_config` preflight is authoritative |

The old `-admin*` flags have been removed; embedded mode is no longer offered.

## systemd and permissions

Templates ship in the repository: [`packaging/systemd/rustvpn-server.service`](../../packaging/systemd/rustvpn-server.service), [`packaging/systemd/rustvpn-admind.service`](../../packaging/systemd/rustvpn-admind.service) and [`packaging/README.md`](../../packaging/README.md). The equivalent explanation follows.

Recommended: two system users plus one shared group:

| Object | User/group | Permissions |
|---|---|---|
| `rustvpn-server` | `rustvpn`, group `rustvpn-adm` | `CAP_NET_ADMIN`/`CAP_NET_RAW`; read-only configuration |
| `rustvpn-admind` | `rustvpn-admin`, **primary group** `rustvpn-adm` | **no capabilities**; read/write configuration directory and its own database |
| Control socket | `rustvpn:rustvpn-adm` `0660` | only admind can connect |
| Configuration directory | `root:rustvpn-adm` `2770` | server reads; admind writes via atomic rename |
| Script directory | `root:root` `0755`, files owned by root | not writable by the admin group; server validates against `-script-dir` |

```ini
# /etc/systemd/system/rustvpn-server.service
[Unit]
Description=RustVPN server
After=network-online.target
Wants=network-online.target

[Service]
User=rustvpn
Group=rustvpn-adm
SupplementaryGroups=rustvpn
RuntimeDirectory=rustvpn
RuntimeDirectoryMode=0750
ExecStart=/usr/local/bin/rustvpn-server -proto all -bind 0.0.0.0:1194 \
    -conf /etc/rustvpn/peers.yaml -stats 127.0.0.1:1294 \
    -control /run/rustvpn/control.sock -control-group rustvpn-adm \
    -script-dir /etc/rustvpn/scripts
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW
NoNewPrivileges=yes
ProtectSystem=full
PrivateTmp=yes

# /etc/systemd/system/rustvpn-admind.service
[Unit]
Description=RustVPN admin daemon
After=rustvpn-server.service
Wants=rustvpn-server.service

[Service]
User=rustvpn-admin
Group=rustvpn-adm
ExecStart=/usr/local/bin/rustvpn-admind -listen 127.0.0.1:8080 \
    -control /run/rustvpn/control.sock \
    -db /var/lib/rustvpn/admin.db \
    -conf /etc/rustvpn/peers.yaml \
    -disabled-conf /etc/rustvpn/peers.disabled.yaml \
    -backup-dir /var/lib/rustvpn/backups
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=/etc/rustvpn /var/lib/rustvpn
PrivateTmp=yes
```

Directories:

```bash
sudo groupadd --system rustvpn-adm
sudo useradd --system --no-create-home --shell /usr/sbin/nologin -G rustvpn-adm rustvpn-admin
sudo chgrp rustvpn-adm /etc/rustvpn
sudo chmod 2770 /etc/rustvpn          # atomic rename needs directory write permission
sudo chmod 0640 /etc/rustvpn/peers.yaml /etc/rustvpn/peers.disabled.yaml
sudo install -d -m 0755 -o root -g root /etc/rustvpn/scripts
sudo install -d -m 0750 -o rustvpn-admin -g rustvpn-adm \
    /var/lib/rustvpn /var/lib/rustvpn/backups
```

Scripts must be owned by root or the server user, not writable by group/others, and must already exist; **every directory component on the script path** must satisfy the same ownership/permission requirements. The admin user must not be able to write to the script directory. If `-control` is enabled without any `-script-dir`, the server refuses to start. On violation the server refuses to load the configuration and keeps the last valid one; it re-validates before every up/down execution to prevent a script from being swapped after load. Restoring a backup must also satisfy the allowlist; if a script in the backup is no longer allowlisted the server will not load it, and the configuration must be fixed first.

## Exposure

Default `127.0.0.1:8080`; access it through an SSH tunnel or a reverse proxy on the same host. The control socket **never leaves the host**.

Caddy:

```caddyfile
vpn-admin.example.com {
    encode gzip
    reverse_proxy 127.0.0.1:8080
}
```

When using a TLS reverse proxy add `-cookie-secure` and restrict source IPs / VPN subnets. Never listen on the admin port directly on the public internet.

## Security notes

- Login passphrases use Argon2id (m=65536, t=3, p=1); session cookies are HttpOnly + SameSite=Strict; all write operations require a CSRF token.
- `rustvpn-admind` has no `CAP_NET_ADMIN` and cannot touch TAP/routes directly; kicking and reload are done through controlled commands.
- The control socket accepts only the admind user/group; the server additionally verifies with `SO_PEERCRED` (root or the socket's owning group). It does not listen on TCP.
- The admin side **cannot** edit/upload up/down script contents, only path values; the server-side `-script-dir` plus ownership/permission checks are the final line of defense.
- Configuration writes: render → validate with the same `ConfigSet` as the server → call the server's `validate_config` for script/path preflight → back up → temp file in the same directory → fsync → rename → call `reload`. No step writes to disk on failure; when the server is offline the preflight fails, so nothing is written.
- Configuration writes use an ETag optimistic lock; if someone edits the file manually in the meantime the API returns 409.
- YAML comments are lost when the admin side writes; keep manual comments in a separate document or a notes field.
- `/metrics` and `/healthz` are unauthenticated; they are exposed only on the admin listen address, loopback by default.
- Rotating a passphrase keeps the identity id unchanged (only the derived public key changes), so historical traffic stays attributed to the same client; old sessions are revoked on configuration reload.

## Usage highlights

1. After login the "Overview" shows online count, live rate, today's payload traffic, configuration state and recent events; when the server is offline this is clearly indicated.
2. The "Clients" page supports search/filter, create, disable/enable, rotate and disconnect; the "Details" page has 1h/24h/7d/30d traffic charts and session history.
3. After creating a client the **passphrase and short verifier are shown only once**; copy them immediately. The server does not store passphrases and can only rotate them.
4. "System settings" lets you edit both YAML files directly, preview the diff/revocation list, apply, and view/restore backups.
5. viewers are read-only; write operations require the `admin` role.

## Data and statistical definitions

| Data | Location/owner |
|---|---|
| Enabled configuration (source of truth) | `/etc/rustvpn/peers.yaml` |
| Disabled configuration | `/etc/rustvpn/peers.disabled.yaml` (not read by the server) |
| Accounts/history/audit | `/var/lib/rustvpn/admin.db` (WAL, admind-exclusive) |
| Configuration backups | `/var/lib/rustvpn/backups/` (all kept by default, manual cleanup required) |
| Control socket | `/run/rustvpn/control.sock` (local) |

- Sampling period 10 seconds: admind pulls active sessions through the control plane and subscribes to `session_started`/`session_ended` (with final counters).
- Restarting admind alone does not end online sessions: on reconnect it reconciles with the server's active sessions and most recent end events, marking only open records the server no longer knows as `server_restart`.
- The server keeps the most recent 1024 end events for reconnection reconciliation; if admind is down longer than that window, that history is lost, but active sessions resume recording once it reconnects.
- Each server start generates a random 52-bit `server_instance` used as the base for in-process session numbers, avoiding collisions with historical rows after a restart; `/api/system/status` returns it.
- `BytesIn/Out` are wire bytes (including heartbeat, noise/CPR padding, encless expansion); `BytesPayloadIn/Out` are TAP payload. Be explicit about which you bill on.
- Run only one admind instance; SQLite WAL allows concurrent reads, but two instances would double-sample and overwrite each other's event state.
- Session ids start from the 52-bit random base of each server start, guaranteeing positive SQLite primary keys and avoiding precision loss when the frontend/external consumers treat them as JS Numbers.

## API summary

All `/api/*` (except `/api/login`) require a cookie; write operations require `X-CSRF-Token`. The protocol shape is unchanged.

```text
POST /api/login                      login
GET  /api/me                         current user + CSRF
POST /api/logout
GET  /api/peers                      list + summary
POST /api/peers                      create (one-time credentials)
GET  /api/peers/{id}
PATCH /api/peers/{id}
DELETE /api/peers/{id}?purge_history=
POST /api/peers/{id}/disable|enable|rotate|kick
GET  /api/peers/{id}/traffic?range=1h|24h|7d|30d
GET  /api/peers/{id}/sessions
GET  /api/sessions
GET  /api/system/status|events|config|backups
POST /api/system/config/preview
PUT  /api/system/config
POST /api/system/backups/restore
GET  /api/audit
GET  /api/events                     SSE tick
GET  /metrics                        Prometheus text
GET  /healthz /readyz
```

`id` is the 32-character hex of the 16-byte verifier id. `/api/system/status` additionally returns `server_online` and `server_instance`.

## Known limitations

- The control plane is a local Unix socket; cross-host server management is not supported (a remote browser can still reach admind through a reverse proxy, but the control channel must be local).
- **Configuration cannot be applied/restored while the server is offline**: admind must first call the server's `validate_config` preflight; offline it can still view configuration, preview diffs, and view backups/history/audit. This avoids leaving a configuration the server would refuse on next start.
- No sampling while admind is down; end events outside the server's ring buffer are lost.
- Quotas are display-only; automatic disable/rate limiting and bandwidth shaping are not implemented.
- TOTP is not implemented; roles are only admin/viewer.
- Admin writes normalize the YAML (field order, empty values, comments).
- The static page has no build step and uses vanilla JS + Canvas; no visual customization beyond dark/light.

## Troubleshooting

| Symptom | Action |
|---|---|
| `admin endpoint ... no admin user` | Run `rustvpn-admin-passwd` first |
| Page shows "server offline" / `control unavailable` | server not running, started without `-control`, or path mismatch |
| Connecting to the socket reports `Permission denied` | admind's primary group must be the socket group; check socket `0660` and directory permissions |
| Applying configuration reports `server config preflight failed` | server offline or control plane unreachable; configuration was not written, retry after the server recovers |
| Applying configuration returns `applied:false` + warning | preflight passed and the file was written, but the server went offline after commit; the server loads it within 60 seconds of recovery |
| Server start reports `-control requires at least one -script-dir` | a script allowlist must be configured when enabling the admin side |
| Server start reports `script directory ... writable by group or others` | some directory component on the script path is writable by the admin group; make it root/server-owned and `0755` |
| Server rejects configuration: `script ... outside ...` | adjust `-script-dir` or the script location; scripts must be root/server-owned and not group-writable |
| Applying configuration returns 409 | the file was modified externally during editing; reload and retry |
| Traffic chart is empty | no 10-second sample yet or the session has no payload; keep it running for a while |
| Event shows `control_lagged` | admind fell behind and reconciled automatically; if frequent, check control-plane latency |

## Rollback

- Shut down the admin side: stop `rustvpn-admind`; the server data plane keeps running.
- Remove the control plane entirely: drop `-control` from the server; it behaves as before.
- Configuration rollback: use the admin "Backups" page, or manually `cp` a backup to `peers.yaml` and wait for the 60-second hot reload.
- Database corruption: stop admind, delete/move `admin.db*`, re-run `rustvpn-admin-passwd`; traffic history and audit are lost, `peers.yaml` is unaffected.