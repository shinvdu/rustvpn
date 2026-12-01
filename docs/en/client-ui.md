# Desktop client UI (Linux / Tauri 2)

**English** | [中文](../zh/client-ui.md) | [Русский](../ru/client-ui.md)

> Status: Linux MVP implemented (branch `feature/client-ui`)
> Research and cross-platform plan: [`client-ui-plan.md`](../dev/client-ui-plan.md)
> Updated: 2026-11-26

## Architecture

The GUI holds no privileges and does not link tunnel/crypto code. The tunnel is
owned by a separate `rustvpn-clientd` running with minimal privileges; the GUI
controls it through a local Unix socket.

```text
rustvpn-client-ui (Tauri 2 + static HTML/JS)
        │  /run/rustvpn-client/client.sock
        │  4B BE length + JSON, protocol v2, SO_PEERCRED
rustvpn-clientd (TAP, routes, DNS, reconnect)
        │
rustvpn-client-core (Profile, Engine, sessions, Linux network configuration)
        │
rustvpn-crypto / proto / net (existing data-plane libraries)
```

| crate | Purpose | Default build |
|---|---|---|
| `rustvpn-client-core` | Profile validation, single session, reconnect state machine, TAP/routes/DNS | no |
| `rustvpn-client-ipc` | IPC DTOs, frame codec, GUI client | no |
| `rustvpn-clientd` | privileged daemon | no |
| `rustvpn-client-gui` | Tauri 2 shell (`rustvpn-client-ui`) | no |
| `rustvpn-client` | original CLI, stays standalone, no daemon/GUI/IPC dependency | **yes** |

## Quick start (deb / rpm)

Installing the distribution packages is recommended: they provide the CLI, daemon, GUI, systemd unit and desktop file:

```bash
packaging/linux/build-packages.sh              # build deb + rpm
sudo apt install ./dist/rustvpn-client_*.deb    # Debian/Ubuntu
# or: sudo dnf install ./dist/rustvpn-client-*.rpm
sudo systemctl enable --now rustvpn-clientd
sudo usermod -aG rustvpn "$USER"               # GUI has permission only after re-login
rustvpn-client-ui
```

First use:

1. Open "Profiles", fill in server, verifier and address; for full tunnel also fill in gateway and IPv4 DNS;
2. Go back to "Connect", choose a profile and connect;
3. In "Settings" choose the UI language (中文 / English / Русский); login autostart can be enabled;
4. Enter the passphrase directly, or check "save to system keychain".

If you only want to run from source, skip this section and follow "Build dependencies" and "Development run" below.

## Build dependencies (Ubuntu 24.04)

The GUI crate's MSRV is **Rust 1.90** (required by Tauri 2.12); the CLI/core remains at the workspace's 1.85. CI uses stable.

```bash
sudo apt install libwebkit2gtk-4.1-dev libgtk-3-dev \
    libayatana-appindicator3-dev librsvg2-dev libxdo-dev libssl-dev \
    build-essential pkg-config libdbus-1-dev
# Optional runtime dependencies: tray hints and keychain
sudo apt install libayatana-appindicator3-1 gnome-keyring
```

```bash
cargo build --release -p rustvpn-client         # CLI (default build)
cargo build --release -p rustvpn-clientd        # daemon
cargo build --release -p rustvpn-client-gui     # GUI (artifact: rustvpn-client-ui)
```

The Tauri frontend is the static `ui/` in the repository; no Node/npm needed. `ui/tauri-bridge.js`
is a bundled minimal bridge for `@tauri-apps/api` (MIT/Apache-2.0; sources in
`ui/vendor/tauri-api/`).

## Development run

```bash
# 1) daemon (needs TAP/route permissions; during development you can run as root or with caps)
sudo target/debug/rustvpn-clientd \
    -socket /run/rustvpn-client/client.sock \
    -socket-group "$(id -gn)"

# 2) GUI (normal user)
RUSTVPN_CLIENTD_SOCKET=/run/rustvpn-client/client.sock \
    target/debug/rustvpn-client-ui
```

For non-root development you can omit `-socket`; both sides then default to
`$XDG_RUNTIME_DIR/rustvpn/client.sock` (socket mode `0600`).

## Configuration

GUI profiles are stored in `~/.config/rustvpn/profiles/*.yaml`, format:

```yaml
name: office
remote: vpn.example.com:1194
proto: udp                 # udp | tcp; forced to tcp when proxy is set
verifier: $argon2d$m=4096,t=128,p=1$<id>
mtu: 1515                  # required numeric = the same wire MTU on both sides; auto/0 rejected in v1
mss_clamp: auto            # optional: nftables TCP MSS clamp (cleaned up on disconnect)
kill_switch: false         # optional: full-tunnel nftables kill switch (off by default)
keepalive: 25              # optional: idle keepalive seconds (0 off; plain min 10, noise min 25)
rekey_time: 1800           # optional: time-driven rekey seconds (0 off; new profiles default 1800)
rekey_jitter: 30           # optional: rekey random jitter seconds
timeout: 60
timesync: 0
noise: false
encless: false             # TCP only
cpr: 0
proxy: ""
proxy_auth: ""
iface: rsvpn-gui
address: 10.88.0.2/24      # required for GUI/daemon
gateway: 10.88.0.1
dns: [10.88.0.1]
routes: [default]          # default or CIDR
ipv6: false                # not supported yet
```

- `mtu` is the **two-sided wire MTU** (v1's two-sided wire contract): the daemon never
  rewrites it based on the local path; `auto`/`0` are explicitly rejected and path-MTU
  negotiation is deferred to v2. Only the numeric value is used to derive the TAP
  interface IP MTU and MSS: `inner = Mode::max_payload(wire) - 14`, IPv4 MSS =
  `inner - 40`, IPv6 MSS = `inner - 60` (plain 1515 → inner 1500; noise 1515 →
  inner 1476), and it is logged. encless needs the outer layer to carry ~4128 B of
  per-packet expansion; when capacity is insufficient only a warning is printed.
- `kill_switch: true` is allowed only for full tunnel (routes include default), using a
  table named per daemon instance `inet rustvpn_killswitch_<hash>`; it filters only host
  `output` (not forward/LAN/NAT), and without `nft` it fails closed and refuses to
  connect. A normal disconnect/stop deletes the table and restores connectivity; after
  a crash the next start **keeps** the table (fail-closed), cleans up only MSS, and on
  connect first allows the outer endpoint through the retained `drop` chain, installing
  the full rules only after the handshake succeeds (deleting the table if the new profile
  does not enable it). For IPv6 outer endpoints, ND/MLD/DHCPv6 (UDP 546/547) is allowed
  on the physical interface to avoid a broken link after the neighbor cache expires.
- `rustvpn-client status --json` emits a stable `rustvpn.status.v1` document (no
  passphrase/key), adding `mss_applied`, `kill_switch`/`kill_switch_applied`,
  `mtu_source`, `rates_available`/`rate_window_sec`; the GUI home shows MTU (wire/interface)
  and kill-switch/MSS/rekey status.

- The passphrase is **not written to YAML**; on each connection the GUI passes it to the
  daemon in memory and releases it after key derivation.
- The profile directory is `0700`, files `0600`; `proxy_auth` is a credential — do not share these files.
- The passphrase may optionally be stored in the system keychain (Secret Service); if the
  keychain is unavailable or saving fails, connection is not blocked and there is no fallback to plaintext storage.
- The daemon re-validates every field; address/routes are applied by the built-in Linux
  configuration, and `up`/`down` scripts are not accepted.
- GUI/daemon configuration must have `address`; full tunnel (`routes` containing `default`
  or `0.0.0.0/0`) must also provide `gateway` and at least one IPv4 `dns`.
- **Routes/DNS are installed only after the first handshake succeeds**: if the server is
  unreachable or the passphrase is wrong, the host default route is not pointed at an
  unestablished tunnel, avoiding "can't connect and also lost the internet".
- The default route is installed with metric 50; before installing, a `/32` anti-loop route
  is added for the server/proxy address, and it is cleaned up in reverse order on disconnect.
  The remote address is resolved once when needed and reused on reconnect.
- During a full-tunnel connection a tagged IPv6 blackhole route is added
  `ip -6 route add blackhole default proto 66 metric 50` to block the IPv6 default route
  and avoid leaks; it is removed on disconnect. IPv6 itself is still not tunneled.
- DNS is set via `resolvectl` with `domain ~.`; in a full-tunnel configuration a missing
  `resolvectl` refuses the connection instead of silently leaking DNS. A non-standard path
  can be given with `RUSTVPN_RESOLVECTL_BIN=/path/to/resolvectl`.
- If the system already has a default route with metric 50 for the same target, installation
  **fails closed**, rather than showing "connected" when the default route was not actually taken over.

## systemd and permissions

Repository template: [`packaging/systemd/rustvpn-clientd.service`](../../packaging/systemd/rustvpn-clientd.service).

```bash
sudo groupadd --system rustvpn
sudo useradd --system --no-create-home --shell /usr/sbin/nologin -g rustvpn rustvpn
sudo usermod -aG rustvpn "$USER"     # add the GUI user to the shared group; takes effect after re-login

sudo install -m 0755 target/release/rustvpn-clientd /usr/local/bin/
sudo install -m 0644 packaging/systemd/rustvpn-clientd.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now rustvpn-clientd
```

- The daemon runs as the `rustvpn` user with only `CAP_NET_ADMIN`/`CAP_NET_RAW`.
- Hosts using kill-switch/MSS clamp need the `nftables` package; the unit no longer does a
  global `nft delete` in `ExecStopPost` (it would conflict with other RustVPN instances in
  the same netns and depend on a fixed path). If the daemon crashes the rules are kept
  (fail-closed); when the clean-shutdown marker is missing the next start cleans up only MSS,
  keeps the kill-switch and lets the next connection bootstrap/replace it. When automatic
  recovery is impossible, follow `docs/en/configuration.md` to delete only this instance's
  `rustvpn_killswitch_<hash>` table.
- The socket is `rustvpn:rustvpn 0660`; `SO_PEERCRED` checks the uid, and users whose primary
  or supplementary groups include `rustvpn` can connect.
- The GUI's tray/autostart/keychain all live in the user's desktop session; when the tray is
  unavailable, closing the window exits normally.
- The GUI process has no capabilities; even if the WebView is compromised it can only use
  that local control interface.
- CLI and daemon share the `flock` tunnel lock: root uses `/run/rustvpn-client/tunnel.lock`;
  non-root prefers the runtime directory (`$XDG_RUNTIME_DIR/rustvpn` or `/run/rustvpn-client`).
  When the lock is held the daemon returns an error and the UI shows the holder; it can be
  overridden with `RUSTVPN_TUNNEL_LOCK=/path`.
- The CLI can still run standalone; there is only one active tunnel at a time. If you also
  deploy the `rustvpn-client` service, give it `RuntimeDirectory=rustvpn-client` as well so
  the lock directory exists before the daemon.
- IPC idle timeouts: `-hello-timeout` (default 5 seconds) limits the wait before Hello completes;
  `-idle-timeout` (default 300 seconds) limits idle time between two requests on a handshaked
  connection; event subscriptions are unaffected by the idle timeout. Set `0` to disable the
  corresponding timeout; the systemd template writes the defaults explicitly.

### deb / rpm packages

Official packages install the CLI, daemon, GUI, systemd unit, desktop file and icons together,
and create the `rustvpn` system user/group:

```bash
packaging/linux/build-packages.sh          # deb + rpm
packaging/linux/build-packages.sh deb      # build deb only
sudo apt install ./dist/rustvpn-client_*.deb
sudo systemctl enable --now rustvpn-clientd
sudo usermod -aG rustvpn "$USER"          # GUI can access the socket only after re-login
```

Build dependencies are in [`packaging/linux/README.md`](../../packaging/linux/README.md). RPM needs
`rpmbuild`; both packages have had their files and dependencies checked, but installation/startup
acceptance should still be done on the target distribution. The packages do not write user-level
profiles, autostart or keychain entries.

## Features

- Connect / disconnect, exponential-backoff reconnect, cancel.
- Status, server, protocol/mode, interface, duration.
- Down/up rate and wire bytes, TAP payload bytes, 60-second Canvas curve.
- Profile create/edit/delete; generated YAML profiles can also be imported from the Profiles page
  together with an optional same-name `.pass` file.
- The passphrase is entered each time and may optionally be saved to the system keychain
  (Linux Secret Service).
- Tray menu: open main window, disconnect, quit; closing the window hides to the tray.
- Single instance: launching again raises the existing window.
- Login autostart: the settings page writes `~/.config/autostart/rustvpn-client.desktop`; it only
  starts the GUI, `rustvpn-clientd` still needs `systemctl enable`.
- The keychain entry is the `rustvpn-client` service plus the profile name; deleting/renaming a
  profile cleans up the old entry.
- UI language: 中文 / English / Русский, switched live on the settings page and synced to the tray
  menu; the choice is stored locally.
- Software updates: the settings page offers check/install, but only works when the `updater`
  feature is enabled and a signing public key and update endpoint are configured (see below).
- Daemon logs (SSE/event stream + 2000-line ring buffer).
- When the daemon is offline the UI shows offline and automatically retries the subscription.

### UI language, autostart and keychain

- On first start it follows the system `LANG` (`zh*` / `ru*` / otherwise English); afterwards it
  uses the choice saved on the settings page, stored in WebView local storage, not in the profile.
- Switching language updates the page and tray menu immediately; daemon errors/logs remain English diagnostic text.
- Login autostart starts only the GUI, writing `~/.config/autostart/rustvpn-client.desktop`; it does
  not start the daemon.
- After checking "save to system keychain", the passphrase is stored in Secret Service (service name
  `rustvpn-client`, account is the profile name); deleting or renaming a profile cleans up the old entry.

### Importing profiles and passphrases

**Import profiles** on the Profiles page accepts a YAML profile generated by
`rustvpn-verifier` or `quickstart.sh`, plus an optional same-name `<name>.pass`
file:

- The YAML is validated (required fields and numeric MTU) and written atomically with
  `0700`/`0600` profile directory/file permissions; the file name comes from the profile name.
- If the profile already exists, the UI asks before replacing it. Replacing clears the old
  keychain passphrase so it cannot be reused with a new verifier; a `.pass` selected in the
  same batch is saved afterwards.
- `.pass` files are matched by file name against imported or existing profiles (and against the
  YAML `name`). The passphrase is stored only in the system keychain; it is never written back
  to the YAML or the logs.
- Importing only the YAML still prompts for the passphrase when connecting.

### Optional: signed updates

The Tauri updater is disabled by default to avoid accidental releases without a signing key. To enable:

1. Generate/store the updater signing key and put the public key in
   `crates/rustvpn-client-gui/tauri.conf.json` under `plugins.updater.pubkey`;
2. Set the HTTPS update endpoint in `plugins.updater.endpoints` (supports
   `{{target}}`/`{{arch}}`/`{{current_version}}` templates):

   ```json
   "plugins": {
     "updater": {
       "pubkey": "RW...",
       "endpoints": ["https://updates.example.com/{{target}}/{{arch}}/{{current_version}}"]
     }
   }
   ```
3. Build with `cargo build --release -p rustvpn-client-gui --features updater`, or run the Tauri CLI
   packaging with `TAURI_SIGNING_PRIVATE_KEY` set (keep the private key only in the build environment);
4. Publish the `.sig` and update artifacts. Update packages are verified with the public key; losing the
   private key means no more trusted updates can be published.

In ordinary builds without that feature the "Check for updates" button is disabled. On Linux the Tauri
updater is for AppImage self-update; copies installed via this repository's deb/rpm should be upgraded
with the package manager, not by having the updater replace system files.

## Known limitations

- Linux only; Windows/macOS need an L3 adapter + Ethernet shim, not yet implemented.
- `mtu: auto`/path-MTU autodetection is currently **not implemented** (deferred to v2 MTU negotiation);
  v1 must use the same numeric MTU on both sides. When upgrading old profiles, change `mtu: auto`/`0` to
  `1515` (or the server's actual value). Unparsable profiles no longer silently disappear: `list_profiles`
  still returns only usable profiles, but the GUI surfaces the file path and migration method via
  `profile_errors`, and logs to stderr.
- The `rustvpn://profile` URI generated by `rustvpn-verifier` is informational only; there is **no
  automatic URI importer**; the docs no longer claim "scan to connect". Use **Import profiles** on
  the Profiles page to import the generated YAML (optionally with its `.pass`), or fill in the
  format manually.
- kill-switch protects only the host's own `output` traffic; it does not protect forward/container/ICS/LAN
  forwarding and cannot be used as a gateway-level leak prevention. Without `nft` the connection is refused
  (fail-closed).
- IPv6 is not supported yet; `ipv6: true` in a profile is rejected. Full tunnel blocks the IPv6 default route;
  more specific IPv6 link routes may still exist. Split tunnel (no `default` route) does not block IPv6 or
  system DNS, so confirm there is no leak before use.
- Full tunnel must configure DNS; split mode with an empty `dns` still uses system DNS.
- i18n covers the UI and tray menu; `rustvpn-clientd` error text and logs remain English diagnostics for
  searchability and compatibility.
- The Tauri updater is optional: the default build has no update plugin and needs its own signing key and
  update endpoint; the repository provides neither a private key nor a hosted update service. Linux self-update
  targets AppImage; deb/rpm users should upgrade via the package manager.
- deb and rpm have both been built on this machine (Ubuntu + `rpmbuild`) with files/dependencies checked;
  installation and startup acceptance on the target distributions (Fedora/openSUSE) is still recommended.
  The packages do not include user profiles, autostart or keychain entries.
- The keychain relies on Linux Secret Service (GNOME Keyring/KWallet); when the service is unavailable,
  save/read reports failure, but passphrase entry and connection are unaffected.
- The GUI uses the bundled `@tauri-apps/api` (`withGlobalTauri` is off), and the CSP still allows only local resources.
- No TOTP/multi-user isolation; users in the same group on the host share the same tunnel control.

## Testing

```bash
cargo test -p rustvpn-client-core -p rustvpn-client-ipc -p rustvpn-clientd -p rustvpn-client-gui
node --test crates/rustvpn-client-gui/ui-tests/i18n.test.js
cargo check -p rustvpn-client-gui --features updater
bash -n packaging/linux/build-packages.sh
cargo clippy --workspace --all-targets -- -D warnings
```

Headless UI smoke test (run by CI; needs `webkit2gtk-driver`, `xvfb` and `cargo install tauri-driver`):

```bash
cargo build --release -p rustvpn-client-gui
xvfb-run -a -s "-screen 0 1280x900x24" dbus-run-session -- bash -c '
  export GDK_BACKEND=x11 WEBKIT_DISABLE_COMPOSITING_MODE=1
  tauri-driver --port 4444 & sleep 1
  node crates/rustvpn-client-gui/ui-tests/webdriver-smoke.js \
    target/release/rustvpn-client-ui
  kill %1
'
```

The JS tests check that the three-language dictionaries have consistent keys, that placeholders are preserved, and
that all static HTML/dynamic `t()` strings are translated; the WebDriver smoke test actually clicks through navigation,
switches zh/en/ru and opens the profile dialog; Rust tests cover language label parsing, tray text and IPC Hello/idle
timeouts. deb is checked with `dpkg-deb -I/-c` for files and dependencies; tray/keychain/autostart still need a real
desktop session and are listed as manual acceptance items.

End-to-end verification (local netns, no change to production):

1. Generate a temporary verifier with `rustvpn-verifier` and have a local `rustvpn-server` listen on a veth address;
2. Run `rustvpn-clientd` inside the netns with the profile pointing at the `10.x` server address;
3. `ping` the server TAP address and confirm the session is `connected` and traffic counters increase;
4. After disconnect, confirm the TAP is removed and routes/DNS are cleaned up.

> Measured: UDP plain, TAP L2, bidirectional traffic and final counters pass; the metric-50 default route for
> `routes: [default]`, the server `/32` anti-loop route, the IPv6 blackhole, and route recovery after disconnect all
> pass; GUI connect/disconnect/error states and event subscription work; running as a systemd transient unit
> (`User=rustvpn` + ambient `CAP_NET_ADMIN`/`CAP_NET_RAW`), TAP creation and SIGTERM cleanup work; daemon/CLI tunnel
> lock unit tests pass. The GUI has been manually verified for tray, close-to-tray, second-instance raising, keychain
> save/prefill/delete, the login autostart file and the daemon-offline UI. The three-language switch, tray text sync,
> updater-feature build and deb contents have been checked; deb/rpm have both been built, and target-distribution
> installation acceptance is still recommended.

## Upgrading from older versions

- Old profiles with an empty `address` are now rejected by the daemon. Edit the profile and fill in `address`
  (and `gateway`/`dns` for full tunnel).
- Old profiles still using `iface: rsvpn0` should be changed to `rsvpn-gui` or `rsvpn1` to avoid conflict with the
  local CLI service.
- Full-tunnel profiles must provide both `gateway` and at least one IPv4 `dns`.
- The daemon and CLI now share the tunnel lock. If you also deploy `rustvpn-client.service`, add
  `RuntimeDirectory=rustvpn-client` and `RuntimeDirectoryMode=0750` to it, otherwise the lock directory may be
  created by something other than the daemon.
- The socket and lock now default to `/run/rustvpn-client/`, no longer `/run/rustvpn`.
- The IPC protocol is raised to **v2** (adding keepalive/rekey/kill-switch/MSS and status fields). An old GUI
  connecting to a new daemon or vice versa gets a clear version-mismatch error instead of an obscure deserialization
  failure; the GUI and daemon must be upgraded together.

## Troubleshooting

| Symptom | Action |
|---|---|
| `profile has no address` | the profile must fill in the TAP `address`; both GUI and daemon reject it |
| `full-tunnel profile requires ...` | full tunnel needs `gateway` and IPv4 `dns` |
| `another RustVPN tunnel is already active` | close the other GUI/CLI; check the lock file metadata and confirm no leftover process |
| `default route metric 50 already exists` | another route already occupies it; stop the conflicting VPN/route before connecting |
| `resolvectl not found` / `resolvectl domain ~. failed` | install and enable systemd-resolved, or set `RUSTVPN_RESOLVECTL_BIN` |
| `Device or resource busy` | the profile `iface` conflicts with a host interface (commonly `rsvpn0`); rename it |
| Connection fails and the host loses network | re-check the daemon log; a correct implementation must not touch routes before the handshake succeeds. If the log shows network setup failed, check gateway/DNS |
| IPv6 blocked though the tunnel is disconnected | only when there is no active RustVPN tunnel, run `ip -6 route del blackhole default proto 66 metric 50` |
| GUI shows daemon offline, `Permission denied` | add the user to the `rustvpn` group and re-login; check the socket `0660` and `/run/rustvpn-client` directory permissions |
| Check-for-updates button is grey | the current build lacks the `updater` feature or has no public key/endpoint configured; see "Optional: signed updates" |
| Tray menu is still in the old language | tray unavailable or the language command failed; check the startup log and retry after restarting the GUI |

## Rollback / uninstall

```bash
sudo systemctl disable --now rustvpn-clientd
sudo rm /etc/systemd/system/rustvpn-clientd.service
sudo systemctl daemon-reload
```

The GUI and profiles are in the user directory; deleting `~/.config/rustvpn` is enough. The CLI and
`rustvpn-client.service` are unaffected. If the daemon exited abnormally before uninstalling, confirm there
is no leftover `ip -6 route ... proto 66` blackhole route.