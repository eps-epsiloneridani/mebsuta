# mebsuta

A [Gemini protocol](https://geminiprotocol.net/) origin server shipped as **one
statically linked Linux binary** — no shared libraries, no OpenSSL, no CA
bundle, no `/etc/mime.types`, no runtime tooling. TLS (rustls + ring),
self-signed certificate generation (rcgen), a bounded std-thread worker pool,
TOML-configured virtual hosts, and all of it linked into a single
`x86_64-unknown-linux-musl` executable.

Named for ε Geminorum. The build plan is [`PLAN.md`](PLAN.md); the working
conventions and maintenance contract are [`AGENTS.md`](AGENTS.md).

- Full Gemini v0.24.1 server conformance — 33/33 normative inventory rows
  reconciled (PLAN.md §3).
- TLS 1.2/1.3 via rustls + ring; per-vhost self-signed ECDSA P-256
  certificates, stable across restarts (TOFU-friendly).
- TOML virtual hosts with redirects, gone paths, client-certificate
  authorization, per-site MIME overrides, and rate limiting.
- Bounded worker pool with backpressure, whole-transaction deadlines, SIGHUP
  all-or-nothing reload, graceful SIGTERM drain (41).
- Single-line JSON logging (PLAN.md §10).
- 222 tests green on host and musl.

## Quick start

Build the static binary (needs `rustup target add x86_64-unknown-linux-musl`
and `musl-tools` on Debian):

```sh
cargo build --release --locked --target x86_64-unknown-linux-musl
# → target/x86_64-unknown-linux-musl/release/mebsuta
```

Install it, a config, and content:

```sh
install -m 0755 target/x86_64-unknown-linux-musl/release/mebsuta /usr/local/bin/mebsuta
install -d -m 0755 /etc/mebsuta
install -m 0644 packaging/config.toml.example /etc/mebsuta/config.toml
# edit /etc/mebsuta/config.toml; put content under the docroot, e.g. /srv/gemini
install -m 0644 packaging/mebsuta.service /etc/systemd/system/mebsuta.service
systemctl daemon-reload
systemctl enable --now mebsuta
```

Validate before starting:

```sh
mebsuta check --config /etc/mebsuta/config.toml   # exits 0 on a valid config
systemd-analyze verify /etc/systemd/system/mebsuta.service
```

Reload after a config/content change (listen-address changes need a restart):

```sh
systemctl restart mebsuta     # after editing the unit
```

Config changes hot-apply via SIGHUP:

```sh
systemctl reload mebsuta
```

## Systemd unit

`packaging/mebsuta.service` is the hardened unit **currently deployed** to
the deployment host (verified clean with `systemd-analyze verify`). It differs from the
§9.1 reference unit in PLAN.md in a few deliberate, live-validated ways:

| Directive | PLAN §9.1 | Deployed | Note |
|---|---|---|---|
| `ExecStart` | `/usr/bin/mebsuta` | `/usr/local/bin/mebsuta` | Installed path on the deployment host |
| `ExecReload` | `/bin/kill -HUP $MAINPID` | same | config hot-reload active |
| `RestrictAddressFamilies` | `AF_INET AF_INET6` | `AF_INET AF_INET6 AF_UNIX` | additionally allows AF_UNIX |
| `RestartSec` | `2s` | `3` | slightly slower restart backoff |
| Remaining §9.1 directives (`PrivateDevices`, `ProtectKernelLogs`, `ProtectProc`, `ProcSubset`, `RestrictRealtime`, `CapabilityBoundingSet`, `SystemCallFilter`, `SystemCallErrorNumber`, `UMask`, `TimeoutStopSec`) | set in §9.1 | set | aligned 2026-12-06 |

`StateDirectory=mebsuta`, `ConfigurationDirectory=mebsuta`, `DynamicUser=yes`,
`ProtectSystem=strict`, `ProtectHome=yes`, `NoNewPrivileges=yes`, and
`MemoryDenyWriteExecute=yes` are present in both. The deployed unit is the
source of truth for this milestone; the operator reviews and redeploys any
tightening of the missing directives.

## Configuration reference

See `packaging/config.toml.example` for a complete annotated example. All
fields are strict: unknown keys are rejected at startup and by
`mebsuta check`.

### `[server]`

| Field | Default | Meaning |
|---|---|---|
| `listen` | `["0.0.0.0:1965"]` | Socket addresses to bind (port 1965 is unprivileged). |
| `default_site` | *required* | Hostname served when SNI is absent/unknown. Must name a `[[sites]]` entry. |
| `state_dir` | `/var/lib/mebsuta` | Writable directory for auto-generated certificates (`<state_dir>/certs/<host>/`). |
| `workers` | `max(4, min(32, 2·cores))` | Worker-pool size (1..=1024). |
| `max_waiting` | `4 × workers` | Bound on the waiting-connection queue. |
| `handshake_timeout_secs` | `10` | TLS handshake deadline. |
| `request_timeout_secs` | `15` | Request-read deadline. |
| `response_timeout_secs` | `60` | Response-write deadline. |
| `log_level` | `"info"` | `error`/`warn`/`info`/`debug`. |
| `log_client_ip` | `true` | Include the client IP in request logs. |
| `rate_limit_per_ip_per_minute` | `0` (disabled) | Per-IP token-bucket rate; emits `44` when exceeded. |
| `rate_limit_burst` | `60` | Token-bucket burst capacity. |
| `rate_limit_max_entries` | `10000` | Hard cap on tracked client state. |

### `[[sites]]`

| Field | Default | Meaning |
|---|---|---|
| `hostname` | *required* | DNS name (lowercased, trailing dot stripped). IP literals allowed only for `default_site`. |
| `docroot` | *required* | Content root; served files are confined beneath it. |
| `index_files` | `["index.gmi", "index.gemini"]` | Directory index names, in order. |
| `serve_hidden` | `false` | Whether dotfile path components are served. |
| `follow_symlinks` | `false` | Whether symlinks (inside the docroot only) are followed. |
| `default_mime` | `"application/octet-stream"` | Media type for unknown extensions. |
| `gone` | `[]` | Paths that answer `52` (permanently gone). |
| `[sites.tls]` | `mode = "auto"` | `"auto"` generates a self-signed cert; `"files"` requires `cert_path` + `key_path`. |
| `[[sites.redirects]]` | `[]` | `from`/`to` (+ `permanent`): `31` permanent, `30` temporary. |
| `[[sites.protected]]` | `[]` | `prefix` (`/…/`) + `allowed_client_certificates` (`sha256:` fingerprints) → `60`/`61`/`62`/`20`. |
| `[[sites.mime]]` | `[]` | `extension` → `media_type` overrides. |

## Document root permissions

The service runs as a **dynamic system user** (`DynamicUser=yes`) with
`ProtectHome=yes` and `ProtectSystem=strict`. Two consequences for where you
point a site's `docroot`:

1. **Never serve from under `/home`** — `ProtectHome=yes` makes the entire
   tree invisible to the service, and every request will fail as 51/40 no
   matter how the file modes are set.
2. The service only needs **read on files and traverse (`x`) on directories**.
   It never writes to the docroot, so `UMask` in the unit does not affect your
   content.

### Option A — user-owned, world-readable (simplest)

```sh
sudo mkdir -p /srv/gemini/<hostname>
sudo chown -R $USER:$USER /srv/gemini
chmod -R u+rwX,go+rX /srv/gemini/<hostname>   # files 0644, dirs 0755
```

You keep ownership and write access; the service reads as "other". A normal
umask (022) keeps newly created files readable, so future uploads just work.

### Option B — shared group, no world access (private capsule bits)

```sh
sudo groupadd -r mebsuta-content
sudo usermod -a -G mebsuta-content $USER
# add to the unit:  SupplementaryGroups=mebsuta-content   (then daemon-reload + restart)
sudo chgrp -R mebsuta-content /srv/gemini/<hostname>
sudo chmod -R g+rX,o-rwx /srv/gemini/<hostname>
sudo find /srv/gemini/<hostname> -type d -exec chmod g+s {} +   # new files inherit the group
```

`SupplementaryGroups=` works with `DynamicUser` — the transient UID gets the
real group GID attached. With a default umask (022) new files keep `g+r`, so
the inheritance holds.

### Notes

- Content changes take effect immediately — docroots are read per request,
  nothing cached, no reload needed. Use `systemctl reload mebsuta` only for
  `config.toml` changes.
- Symlinks pointing outside the docroot are refused by design
  (`follow_symlinks = false` default; that is the confinement, not a
  permissions bug — set `follow_symlinks = true` per site if you want them).
- A `51 Not Found` for a file you know exists is the signature of a
  traverse-permission gap: check every parent directory for `o+x` (Option A)
  or group `x` (Option B). `journalctl -u mebsuta -f` shows the request and
  status live.

## Certificates and TOFU

In `auto` mode each site gets a stable, self-signed ECDSA P-256 certificate on
first run, written to `state_dir/certs/<hostname>/cert.pem` (mode 0644) and
`key.pem` (mode 0600, in a mode 0700 directory), with atomic writes. Existing
material is loaded and validated — **never silently replaced**. There is no
automatic renewal or rotation: changing a certificate before it expires is
exactly what a TOFU-pinning client warns about, so rotation is a deliberate
operator action.

Gemini clients pin the certificate they first see. The server's duty is to keep
the per-hostname certificate stable; fingerprint tooling and startup/reload
logging (hostname, SHA-256 fingerprint, expiry — never the key) let the
operator publish and compare fingerprints.

## Update / CVE contract

rustls and ring are **statically linked**, so distro security updates do not
patch this binary. The operator owns CVE response: advisory watch → bump the
pinned version in `Cargo.lock` → rebuild → re-run the conformance suite →
redeploy. See [`AGENTS.md` §Maintenance
contract](AGENTS.md#maintenance-contract--the-updatecve-requirement).

## Development

```sh
cargo test --locked            # 222 tests, host target
cargo test --locked --target x86_64-unknown-linux-musl
cargo fmt --check
cargo clippy --all-targets -- -D warnings
```

Release packaging lives in `packaging/` (`mebsuta.service`, `config.toml.example`,
`release.sh`); `./packaging/release.sh` produces the release artifact set.

## License

MIT — see [`LICENSE`](LICENSE). Copyright (c) 2026 epsiloneridani.io.
Dependency licences are those of the pinned crates in `Cargo.lock`
(rustls/ring: MIT/Apache-2.0/ISC/BSD-3-Clause per crate; rcgen: MIT/Apache-2.0;
x509-parser: MIT/Apache-2.0).
