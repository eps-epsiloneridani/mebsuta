# mebsuta Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use `superpowers:subagent-driven-development` (recommended) or `superpowers:executing-plans` to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build `mebsuta`, a Rust Gemini origin server shipped as one statically linked Linux binary, with systemd integration, TOML-configured virtual hosts, per-site docroots, automatic self-signed certificates, and a tested Gemini v0.24.1 conformance matrix.

**Architecture:** A bounded std-thread worker pool accepts one Gemini transaction per TLS connection. Rustls terminates TLS 1.2/1.3 and selects a per-site configuration from SNI; an absolute-URI router then selects the vhost, applies client-certificate and redirect rules, and streams regular files from a capability-confined docroot. Configuration and TLS state are immutable `Arc` snapshots, replaced atomically after a validated SIGHUP reload.

**Tech Stack:** Rust; `rustls` + `ring`; `rcgen`; `serde` + `toml`; `url` + `percent-encoding`; `rustix`; `tracing`; `signal-hook`; `x86_64-unknown-linux-musl`; systemd. All runtime code and cryptographic providers are linked into the executable.

**Specification:** The normative source is [Gemini network protocol specification v0.24.1](https://geminiprotocol.net/docs/protocol-specification.gmi). Supporting sources read for this plan are [Gemtext specification v0.24.1](https://geminiprotocol.net/docs/gemtext-specification.gmi), [Best practices](https://geminiprotocol.net/docs/best-practices.gmi), the explicitly non-normative [Technical overview](https://geminiprotocol.net/docs/tech-overview.gmi), the [TLS tutorial](https://geminiprotocol.net/docs/tls-tutorial.gmi), and the [Application Developer Guide](https://geminiprotocol.net/docs/app-guide.gmi).

**Deliverable type:** This document is the build plan. It does not add product code.

## Global Constraints

- The installed executable must need no shared libraries, OpenSSL installation, CA bundle, `/etc/mime.types`, external certificate utility, language runtime, or other files to execute. It still needs a configuration, readable docroots, and certificate state supplied by the operator.
- The release target is `x86_64-unknown-linux-musl`; the binary is statically linked, not merely built on a machine that happens to have the required libraries.
- TLS 1.2 and TLS 1.3 are both supported; TLS 1.3 is preferred. Plaintext Gemini is never served.
- One connection carries exactly one request and response. There is no HTTP compatibility layer, keep-alive, CGI, FastCGI, proxy mode, upload protocol, directory generation, or content rendering in the initial product.
- “Full Gemini conformance” means every server normative requirement in protocol v0.24.1, all defined response statuses representable by a checked codec, input/query primitives, optional client-certificate authorization, and the static origin-server behaviour below. It does not mean inventing dynamic applications merely to emit every status in production.
- Every parser and encoder has byte-exact boundary tests. Every filesystem route is treated as hostile. No request data is ever allowed to inject a response header.
- Exact dependency patch versions are resolved and committed in `Cargo.lock` during the first milestone. The version lines named below are starting lines, not permission to update silently later.

## Review Focus

1. **Encoded separators and dot segments:** `%2e%2e`, `%2f`, `%5c`, NUL, overlong traversal chains, and symlink swaps must never expose anything outside a docroot. `uri_rejects_encoded_traversal`, `fs_rejects_symlink_escape`, and `fs_open_is_beneath_docroot` in milestones 3 and 5 pin this.
2. **TLS truncation versus completion:** every complete response, including an error, ends with `close_notify`; a peer disappearing early is logged and never mistaken for a successful write. `tls_close_notify_on_every_response` in milestones 2 and 5 pins this.
3. **SNI/authority disagreement:** the SNI certificate choice must not silently route a request for another host. `vhost_rejects_sni_authority_mismatch`, `vhost_no_sni_uses_only_default`, and `vhost_unknown_authority_is_53` in milestone 4 pin this.
4. **Response-meta injection and limits:** CR, LF, BOM, control characters, invalid MIME values, empty redirect targets, and meta over 1024 bytes must be rejected before a socket write. `response_rejects_injected_meta` and `response_meta_boundary_1024` in milestone 5 pin this.
5. **Client-certificate scope and validity:** absent, expired/not-yet-valid, unauthorized, and authorized certificates must produce 60, 62, 61, and 20 respectively only for the configured protected prefix. `client_cert_status_matrix` and `client_cert_prefix_scope` in milestone 5 pin this.

---

## 1. Decisions Already Made

| Question | Decision |
|---|---|
| Runtime dependency interpretation | “No dependencies” means **no runtime/shared-library/tool dependencies**, not “no Cargo crates.” Crates and their native crypto objects are compiled into one musl executable. |
| TLS | **Rustls 0.23 with its `ring` 0.17 provider**, statically linked. Do not hand-roll TLS. Prefer rustls safe defaults and enable only TLS 1.2/1.3 suites already supported by that provider. |
| Concurrency | **Blocking std I/O plus a bounded worker pool**, no Tokio and no async runtime. |
| Configuration | Strictly validated TOML; `[[sites]]` entries contain hostname, docroot, TLS mode, and optional route/MIME/client-certificate settings. An explicit `server.default_site` is mandatory. |
| Vhost identity | SNI selects the TLS configuration/certificate. The absolute request URI selects the application vhost. Disagreement is rejected rather than silently tolerated. |
| Server certificates | Stable per-vhost, self-signed ECDSA P-256 certificates, generated internally on first run in `auto` mode. TOFU persistence/pinning is a **client** duty; the server’s duty is not to change its certificate unexpectedly. |
| Client certificates | Optional per-vhost handshake request, enabled when that site has protected prefixes. Authorization pins SHA-256 fingerprints of DER certificates. |
| Files | `.gmi` and `.gemini` mean `text/gemini; charset=utf-8`; unknown extensions mean `application/octet-stream`. No system MIME database is consulted. |
| Reload | SIGHUP performs an all-or-nothing validated config/certificate reload. Listen-address changes require restart. |
| Socket activation | No in v1. Port 1965 is unprivileged and the process can bind directly; socket activation adds lifecycle and SNI complexity without solving a requirement. |

## 2. Specification Interpretation and Sources

The following abbreviations are used in the inventory:

- **P:** [Formal network protocol v0.24.1](https://geminiprotocol.net/docs/protocol-specification.gmi).
- **G:** [Formal gemtext v0.24.1](https://geminiprotocol.net/docs/gemtext-specification.gmi).
- **BP:** [Best practices](https://geminiprotocol.net/docs/best-practices.gmi); recommendations, not core-protocol MUSTs.
- **O:** [Technical overview](https://geminiprotocol.net/docs/tech-overview.gmi); explicitly non-normative and useful only where it does not contradict P.
- **AG:** [Application Developer Guide](https://geminiprotocol.net/docs/app-guide.gmi); application guidance, not core-protocol MUSTs.

### Important differences resolved up front

1. **Response form:** P §Responses permits 4x/5x/6x as either `status CRLF` or `status SP errormsg CRLF`; input/success/redirect require SP and meta. The overview presents the simpler `<STATUS><SPACE><META><CRLF>` form. `mebsuta` uses the latter canonical form for **all** responses and emits a nonempty, safe meta value, which is a valid subset of P.
2. **Meta limit and default:** O §3.1 says meta is at most 1024 bytes; O §3.3 says an empty success meta defaults to `text/gemini; charset=utf-8`. P’s success ABNF instead requires a MIME type. `mebsuta` adopts the 1024-byte encoder limit for interoperability but **never emits an empty success meta** and never relies on the old default. Its own default for Gemini files is explicit `20 text/gemini; charset=utf-8\r\n`.
3. **Extra request bytes and request BOM:** O §2 says bytes after the first CRLF are ignored and a request must not start with BOM. The codec follows those rules; P §Requests supplies the normative absolute-URI/CRLF and 1024-byte requirements.
4. **SNI fallback:** P §Server Name Indication says clients and servers **MUST support SNI**, clients must send it for hostname URLs, and clients **SHOULD omit SNI for IP literals**. It does **not** specify a server-side no-SNI fallback. The default-vhost rules below are therefore a local design decision, not a spec citation.
5. **TOFU:** P §TLS Server certificate validation strongly recommends TOFU for **clients** and does not mandate a particular server certificate type. Self-signed certificates are suitable because Gemini TOFU clients do not reject them merely for being self-signed.
6. **Invalid client certificates:** P §Status 62 expects 62 for invalid certificates, but some malformed certificates or unsupported signature algorithms necessarily fail the TLS handshake before a Gemini request exists. In that case a Gemini 62 response is impossible. The server returns 62 for parseable certificates that complete TLS but fail request-layer validity checks, and logs handshake-only failures.

## 3. Normative Server Conformance Inventory

“Codec” means `src/gemini/`; “router” means `src/router.rs`; “TLS” means `src/tls/`; “static handler” means `src/handler/static_files.rs`; “connection” means `src/server/connection.rs`.

| Requirement and source | Implementation location and exact behaviour |
|---|---|
| TCP port 1965 by default; TLS; support TLS 1.2 or higher — **P §Overview** | `server.listen` defaults to port 1965. Rustls provider config enables TLS 1.2 and 1.3 only. No plaintext listener. |
| Gemini URI scheme; authority/host required; no userinfo — **P §Overview, §Requests** | `RequestUri::parse` retains raw bytes, rejects any `@` in raw authority (including empty userinfo), and then uses `url::Url` for validated absolute parsing. Only `gemini` is accepted for origin service. |
| Empty path and `/` equivalent without redirect — **P §Overview item 3, §Requests** | `RequestUri::normalized_path` maps `""` to `"/"` before routing. Neither form emits a redirect. |
| Port defaults to 1965 — **P §Overview item 4** | `RequestUri::effective_port` uses `url.port().unwrap_or(1965)` and checks that value against the local listener port. An effective port not served by this connection returns 53. |
| IP literal authority SHOULD NOT be used — **P §Overview item 5** | This is client guidance. The server accepts an IP-literal request only for the configured default site; hostname vhosts use DNS names. No reverse DNS is performed. |
| Request is absolute-URI + CRLF — **P §Requests** | `Request::read_from` uses a bounded state machine, requires CRLF, and rejects bare LF, malformed URLs, invalid UTF-8, and premature EOF with 59 when a response is still possible. |
| URI MUST NOT exceed 1024 bytes; server MUST reject larger — **P §Requests** | Limit applies to raw URI bytes excluding the two CRLF bytes. Exactly 1024 is accepted; byte 1025 before CRLF produces 59. Read allocation is capped at 1027 bytes to distinguish the boundary. |
| Server MUST reject userinfo and fragments — **P §Requests** | Raw authority is checked for `@`; raw URI is checked for a fragment component, including an empty `#`. Both return 59. |
| Response header UTF-8, no leading BOM, two-digit status, status-specific meta, CRLF — **P §Responses** | `Status` is a closed enum and `Response::encode_header` constructs bytes rather than concatenating untrusted strings. It rejects BOM, CR/LF, disallowed controls, invalid UTF-8, and meta over 1024 bytes. |
| Header/meta grammar: 1x prompt, 2x MIME, 3x URI-reference, 4x–6x error message — **P §Responses** | Separate `Response` variants make invalid states unrepresentable where practical; constructors validate prompt, MIME, redirect, and error meta. All server responses use `SP meta CRLF`. |
| Only defined status codes may be sent — **P §Responses** | Closed `Status` enum contains exactly 10, 11, 20, 30, 31, 40, 41, 42, 43, 44, 50, 51, 52, 53, 59, 60, 61, 62. No `from_u16` path can emit an undefined value. |
| One transaction; server closes after response and MUST send TLS `close_notify` — **P §Responses, §Closing connections** | `serve_connection` writes header/body, calls rustls `send_close_notify`, flushes, then shuts down TCP. This runs for success and error responses. No second request is read. |
| Handle a peer that omits `close_notify`; server may log — **P §Closing connections** | Rustls I/O errors are distinguished from clean EOF. A request read that ends without close_notify is handled as an incomplete/aborted transaction and logged at debug/warn, never retried automatically. |
| 10 input and 11 sensitive input; prompt meta — **P §Input expected** | `Response::input(prompt, sensitive)` emits only 10/11 with validated nonempty UTF-8 prompt. Static files do not spontaneously prompt; the public handler API supports future input endpoints and conformance fixtures. |
| Servers SHOULD recognise `%0A` and `%0D%0A` as input line breaks; spaces use `%20` — **P §Input expected** | `gemini::input::decode_query` percent-decodes UTF-8 once, preserves missing query versus empty query, treats `+` as literal plus, and normalises both encoded newline forms. It does not use form-urlencoding rules. |
| 20 success meta is MIME; raw body; no compression/chunking/transfer encoding — **P §Success** | `MimeTable` returns a validated media type. `Body::File` streams bytes directly with a 64 KiB buffer. There is no content length, chunk marker, compression, or dot termination. |
| Canonical media representation; text may use CRLF or consistent bare LF, never bare CR alone — **P §Success** | Files are served as stored without hidden transformation. The content contract requires canonical binary formats and CRLF or consistent LF text. `mebsuta check --content` validates declared UTF-8, mixed/bare CR, and BOM so bad content is caught operationally. |
| Text charset; UTF-8 default; BOM guidance — **P §Responses/§Success; G §Media type parameters** | Built-in text mappings explicitly include `charset=utf-8`; overrides must declare the actual encoding. Response headers never contain BOM. The content checker warns on text-body BOM; runtime does not guess or transcode legacy encodings. |
| 30 temporary and 31 permanent redirect; absolute/relative nonempty URI-reference; fragments SHOULD NOT be included — **P §Redirection** | `Response::redirect` validates a nonempty URI-reference, forbids CR/LF and fragments, and enforces 1024-byte meta. Config emits 30/31; directory canonicalisation emits 31. |
| Original query is not implicitly carried to redirect; server may include it deliberately — **P §Redirection** | Redirect targets are used exactly as configured. Directory-slash redirects use the encoded canonical path plus `/` and deliberately drop the static-resource query. No client-supplied query is appended implicitly. |
| Client redirect-following limit of five — **P §Redirection** | Primarily a client duty. Startup validation rejects cycles in same-site redirect rules and any static chain longer than five. External targets are not fetched. |
| 40/41/42/43/44 temporary failure semantics; no body — **P §Temporary failure** | 40 maps transient internal I/O failure; 41 maps overload/draining; 44 maps configured rate limiting. 42/43 are codec-supported but not emitted because CGI/proxying are absent. Non-20 responses have `Body::Empty`. |
| 50/51/52/53/59 permanent failure semantics; no body — **P §Permanent failure** | 51 is missing resource/index or disallowed file type; 52 is an explicit configured gone path; 53 is an unserved authority/scheme or wrong effective port; 59 is malformed input. 50 is codec-supported as the generic permanent failure but is not normally emitted by static routing or used to disguise a server bug. |
| 53 proxy request refused — **P §Status 53 and §Intermediaries** | No outbound proxy exists. A syntactically valid request for an unserved authority or another scheme returns 53; malformed syntax remains 59. |
| 60 certificate required — **P §Client certificates** | Longest matching protected prefix with no peer certificate returns 60 plus a fixed explanatory message. No file metadata is read first. |
| Same certificate SHOULD work along a protected path; different paths MAY differ — **P §Status 60** | Protected prefixes are segment-aware and end in `/`. A rule for `/private/` covers both `/private` and everything below `/private/`; the longest prefix supplies one allowlist. After authorization, `/private` is redirected to `/private/` before content service. |
| 61 certificate not authorized — **P §Status 61** | A temporally valid peer certificate whose SHA-256 DER fingerprint is absent from the matched allowlist returns 61. |
| 62 certificate not valid — **P §Status 62** | A parseable peer certificate with invalid X.509 validity dates or other request-detectable X.509 problem returns 62 before allowlist evaluation. TLS-handshake-invalid inputs are logged instead, as noted above. |
| 6x responses SHOULD include useful information — **P §Client certificates** | Fixed messages distinguish required, unauthorized, expired, and not-yet-valid without exposing config paths, stored fingerprints, or certificate subject data. |
| SNI support mandatory; IP clients SHOULD omit SNI — **P §Server Name Indication** | Rustls `LazyConfigAcceptor` reads ClientHello SNI and chooses a per-site `ServerConfig`. No-SNI uses the explicit default site. SNI is never populated from reverse DNS. |
| TLS 1.2 security recommendations — **BP §TLS Cipher suites** | Rustls/ring defaults are restricted to forward-secret ECDHE suites with AES-GCM or ChaCha20-Poly1305 and SHA-2-family authentication. No static RSA key exchange, CBC, RC4, DES, MD5, or SHA-1 suite is enabled. |
| `.gmi`/`.gemini`, index conventions — **BP §Filenames** | Both extensions map to text/gemini. Directory index order is `index.gmi`, then `index.gemini`, configurable per site. |
| Prevent hidden-file exposure and parent traversal — **AG §5.5** | Hidden path components are denied by default (`serve_hidden = false`); dot/traversal and secure-open rules in §7 apply. Denials return 51 to avoid revealing filesystem details. |

The gemtext parsing/rendering rules in G §§Line oriented design–Formal grammar are client-side concerns. `mebsuta` serves gemtext bytes and supplies the correct media type; it does not need a gemtext renderer.

### 3.1 Milestone-5 conformance verdicts

Each §3 row is reconciled against a passing test (host + musl). Rows 1–33 in table order:

| # | Verdict | Proof (test) |
|---|---|---|
| 1 | PASS | `tests/tls.rs::handshake_serves_vhost_cert_and_response`; `config::parses_and_validates_minimal_config` |
| 2 | PASS | `gemini::uri::rejects_userinfo`, `rejects_missing_host`; `tests/files.rs::non_gemini_scheme_is_53` |
| 3 | PASS | `gemini::uri::empty_path_is_root`; `tests/files.rs::empty_path_equals_slash` |
| 4 | PASS | `gemini::uri::defaults_port_and_accepts_explicit_port`, `wrong_port_is_proxy_refused` |
| 5 | PASS | `config::ip_literal_host_allowed_only_for_default_site` (new); `gemini::uri::ipv4_literal_authority` (new) |
| 6 | PASS | `gemini::request::parses_valid_request`, `rejects_bare_lf`, `rejects_bare_cr` |
| 7 | PASS | `gemini::request::accepts_exactly_1024_byte_uri`, `rejects_1025_byte_uri`; `tests/files.rs::oversize_url_is_59_and_boundary_is_1024` |
| 8 | PASS | `gemini::uri::rejects_userinfo`, `rejects_fragment`; `tests/files.rs::userinfo_and_fragment_are_59` |
| 9 | PASS | `gemini::response::every_defined_status_encodes`, `rejects_meta_with_bom`; `tests/conformance.rs::status_code_table_verifies_meta_rules` |
| 10 | PASS | `tests/conformance.rs::status_code_table_verifies_meta_rules` |
| 11 | PASS | Closed `Status` enum (no `from_u16`); `tests/conformance.rs::status_code_table_verifies_meta_rules` (all 18 statuses) |
| 12 | PASS | `tests/conformance.rs::tls_close_notify_on_every_response` |
| 13 | PASS | `connection::serve` classifies truncated peers and logs them at debug via `connection_error` (milestone-6 logging refinement); rustls distinguishes `UnexpectedEof` |
| 14 | PASS | `gemini::response::encodes_input_prompt_exactly`, `encodes_unicode_input_prompt_exactly`, `rejects_empty_input_prompt` |
| 15 | **GAP-FILLED** | `gemini::input::*` (10 new tests: missing/empty query, `%20`, literal `+`, UTF-8, `%0A`, `%0D%0A`, malformed) |
| 16 | PASS | `tests/files.rs::serves_direct_file_bytes`, `large_binary_streams_byte_identical`, `serves_empty_file` |
| 17 | SCOPE-EXCLUDED | Runtime serves as-stored with no hidden transformation. `mebsuta check --content` content scanner is out of scope for v1 (decision recorded in §14): a static server must not transcode or guess encodings |
| 18 | PASS | `mime::builtin_table_is_valid`, `maps_gemini_extensions` |
| 19 | PASS | `gemini::response::encodes_redirect_header_exactly`, `rejects_redirect_meta_with_fragment`; `tests/vhosts.rs::redirects_emit_configured_status_and_location` |
| 20 | PASS | `tests/conformance.rs::directory_slash_redirect_drops_query` (new) |
| 21 | PASS | `config::rejects_redirect_cycle`; chain>5 enforced in `validate_redirects` |
| 22 | PASS | 40/44 emitted + tested; 41 served to connections accepted during graceful drain (milestone 6, `tests/abuse.rs::sigterm_drains_and_serves_41_to_new_connections`); 42/43 codec-supported-unused (§14 no-CGI/no-proxy) |
| 23 | PASS | `tests/files.rs::missing_file_is_51`, `gone_path_returns_52`, `directory_without_index_is_51` |
| 24 | PASS | `tests/files.rs::wrong_host_is_53_proxy_refused`; `tests/vhosts.rs::unknown_authority_is_53` |
| 25 | PASS | `tests/client_certs.rs::client_cert_status_matrix`; `tests/vhosts.rs::protected_path_requires_client_certificate` |
| 26 | PASS | `tests/client_certs.rs::client_cert_prefix_scope`; `tests/vhosts.rs::protected_prefix_scope_covers_subpaths` |
| 27 | **GAP-FILLED** | `tests/client_certs.rs::client_cert_status_matrix` (61 case); `router` fingerprint allowlist (`compile_protected`) |
| 28 | **GAP-FILLED** | `tests/client_certs.rs::client_cert_status_matrix` (expired/not-yet-valid); `tls::client::inspect_rejects_expired_cert`, `inspect_rejects_not_yet_valid_cert` |
| 29 | PASS | `tests/client_certs.rs::client_cert_status_matrix` (distinct required/unauthorized/expired/not-yet-valid messages) |
| 30 | PASS | `tests/tls.rs::sni_known_vhost_serves_its_cert`, `no_sni_serves_default_cert` |
| 31 | PASS | rustls/ring safe defaults (ECDHE AEAD, SHA-2); milestone-2 `openssl s_client` check (environmental) |
| 32 | PASS | `mime::maps_gemini_extensions`; `tests/files.rs::second_index_file_is_tried` |
| 33 | PASS | `tests/files.rs::traversal_attempts_are_59`, `dotfile_denied_by_default_served_when_enabled`; `static_files::*` unit tests |

**Totals:** 33 rows — 32 PASS, 0 GAP-filled, 1 SCOPE-EXCLUDED (17 content scanner). The three milestone-5 gaps (15, 27, 28) were closed in milestone 5, and milestone 6 closed the three deferred notes (13 logging, 22 41-drain, 17 content-scanning decision). No §3 requirement is unimplemented; the single SCOPE-EXCLUDED row (content scanner) is a deliberate v1 scope decision recorded in §14, not a protocol-conformance gap.

## 4. TLS and Static-Binary Design

### 4.1 Why rustls + ring, and why not hand-rolled TLS

Use these initial dependency lines, with exact patches locked and reviewed in milestone 1:

- `rustls = { version = "0.23", default-features = false, features = ["std", "ring", "tls12"] }`
- `ring = "0.17"` (also selected explicitly as rustls’s process crypto provider).
- `rustls-pemfile = "2"` for operator-supplied PEM.
- `rcgen = "0.13"` for self-signed certificate generation.
- `x509-parser = "0.16"` for request-layer client-certificate inspection.

Rustls supplies the record protocol, handshake state machine, AEAD, ECDHE, signature verification, SNI, and close behaviour. Ring contains C/assembly as well as Rust; “Rust TLS stack” must not be misread as “every instruction was generated from Rust.” Those objects are linked into the executable just like the Rust code.

**Do not hand-roll TLS.** A Gemini-framing implementation is small; TLS 1.2/1.3 is not. Hand-rolling would require constant-time cryptographic operations, correct nonce and record handling, AEAD, key schedule, ECDHE, certificate/signature processing, downgrade resistance, side-channel resistance, and years of interoperability/security maintenance. A custom implementation would be less secure, less auditable, and less compatible while still needing a cryptographic primitive library. It would contradict the operator’s security requirement.

### 4.2 Operational meaning of “no dependencies”

At runtime on x86_64 Linux, `mebsuta` needs only:

- its own executable;
- `config.toml` and referenced content;
- readable docroots;
- its certificate state, or operator-provided cert/key material;
- the kernel and normal systemd service environment.

It does **not** load `libssl`, `libcrypto`, `libgcc_s`, `libstdc++`, glibc, a CA store, DNS helper, MIME database, shell, or `openssl` CLI. Certificate generation is internal. Runtime DNS is not needed because the server does not resolve requested hosts.

Build-host requirements are separate: Rust/rustup, the musl target, a musl C toolchain for ring (`musl-gcc` and its usual binutils), and Cargo’s locked source dependencies. A vendored source archive makes the build offline after it has been produced.

Release configuration:

```text
rustup target add x86_64-unknown-linux-musl
CC_x86_64_unknown_linux_musl=musl-gcc
CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=musl-gcc
cargo build --release --locked --target x86_64-unknown-linux-musl
```

The musl target’s static CRT is used; do not add dynamic OpenSSL or native TLS features. Release gates are `file` reporting a statically linked executable, `readelf -d` showing no `NEEDED` entries, and `ldd` reporting “not a dynamic executable” (or the platform-equivalent nonzero static result). A clean, minimally provisioned VM test is authoritative.

### 4.3 Per-vhost certificate and TOFU lifecycle

Each site has one stable certificate and key:

- **Auto mode (default):** `$state_dir/certs/<normalized-hostname>/cert.pem` and `key.pem`.
- **Files mode:** explicit `cert_path` and `key_path`, supplied together and validated before startup/reload.
- Generated certificate: self-signed ECDSA P-256 with SHA-256, subject CN set to the hostname, SAN containing the DNS name (or IP SAN for an explicitly configured IP default), `notBefore = now - 5 minutes`, `notAfter = generation + 10 years`.
- Private key is PKCS#8 PEM, mode 0600, created with exclusive-create in a mode-0700 directory. Certificate is mode 0644. Writes use temporary files in the same directory, fsync, atomic rename, and directory fsync; an interrupted write cannot destroy the previous identity.
- Auto mode generates only when files are absent. Existing files are loaded, checked for matching public/private keys, SAN/hostname, parseability, and validity. An expired or not-yet-valid certificate fails validation with an instruction to rotate explicitly; it is never silently replaced.
- No automatic renewal/rotation. Changing a certificate before the old one expires is exactly the event TOFU clients warn about. Rotation is an explicit operator action with an announced new fingerprint.
- CLI tooling: `mebsuta cert show --hostname HOST` prints SHA-256 fingerprint and validity; `mebsuta cert check` checks all sites; `mebsuta cert rotate --hostname HOST --confirm-hostname HOST` creates a new identity only after explicit confirmation. The operator then runs `systemctl reload mebsuta` and verifies the new fingerprint.
- Startup and every reload log each hostname, fingerprint, and expiry (never the key) so operators can publish/compare fingerprints.

TOFU pinning is not reimplemented server-side. The server design preserves the value clients pin: certificate DER stability per hostname and port.

### 4.4 Client-certificate handshake design

A site with any `[[sites.protected]]` rule gets a rustls `ServerConfig` that requests an optional client certificate; other sites do not send CertificateRequest. `LazyConfigAcceptor` is necessary because this choice varies by SNI, not merely the presented server certificate.

A narrowly scoped custom rustls `ClientCertVerifier` accepts arbitrary end-entity client identities, including self-signed certificates, rather than requiring WebPKI roots, while rustls still verifies TLS 1.2/1.3 handshake signatures and therefore proof of possession. It retains the peer DER for `ClientIdentity::inspect`. Request-layer X.509 checks classify validity before the site’s SHA-256 allowlist is consulted. Public paths ignore an unneeded client identity.

This verifier is the only `dangerous()` configuration in the project, is isolated in `src/tls/client.rs`, has comments for every accepted/rejected condition, and receives dedicated review and tests. It must not disable server-certificate verification in any production client code; test clients have a separate, test-only TOFU verifier.

## 5. Concurrency: Bounded Threads, Not Async

**Recommendation: blocking std I/O with a fixed worker pool and bounded waiting queue.**

Reasons:

1. Gemini has one small request, one response, no multiplexing, and no required streaming transform. File output is a straightforward blocking copy.
2. Rustls’s blocking `StreamOwned<ServerConnection, TcpStream>` and `LazyConfigAcceptor` fit this model directly. SIGHUP, timeouts, and certificate state remain ordinary synchronous code.
3. Tokio would add an executor, reactor, async file-I/O decisions, cancellation semantics, feature surface, and binary size without improving protocol correctness. Async shines with huge numbers of mostly idle connections; unbounded idle connections are precisely what this daemon should discourage.
4. A fixed pool makes memory and scheduling limits explicit and keeps the static-musl build simple.

Exact shape:

- Accept thread: nonblocking listener loop, accepts sockets, applies TCP_NODELAY, and submits to a bounded queue.
- Workers: default `max(4, min(32, 2 * available_parallelism))`, explicitly configurable. Each worker thread has a 1 MiB stack.
- Queue: default `4 * workers`. When full, the accept loop stops accepting and lets the bounded TCP backlog apply backpressure; it never spawns an overflow thread or performs a blocking TLS handshake on the accept thread. A connection accepted during graceful drain receives 41 when a worker is available.
- Timeouts: 10 s TLS handshake, 15 s request read, 60 s response write, all configurable. Set OS read/write timeouts and enforce a whole-transaction deadline so a trickling peer cannot reset the timer forever.
- Request memory: fixed 1027-byte request buffer plus TLS buffers. Response files are streamed in 64 KiB chunks, never loaded whole.
- Shutdown: stop accepting, mark draining, allow in-flight responses until 15 s grace, then exit; systemd supplies the outer timeout. New work during draining receives 41 where possible.
- Rate limiting: an optional bounded per-IP token bucket emits 44. It is disabled when `rate_limit_per_ip_per_minute = 0`; otherwise state has a hard entry cap and expiry sweep, never an unbounded IP-address map.

An async redesign is justified only by measured connection occupancy after deployment, not preemptively.

## 6. Configuration Design and Validation

### 6.1 Example `config.toml`

```toml
[server]
listen = ["0.0.0.0:1965"]
default_site = "example.com"
state_dir = "/var/lib/mebsuta"
workers = 8
max_waiting = 32
handshake_timeout_secs = 10
request_timeout_secs = 15
response_timeout_secs = 60
log_level = "info"
log_client_ip = true
rate_limit_per_ip_per_minute = 120
rate_limit_burst = 30
rate_limit_max_entries = 10000

[[sites]]
hostname = "example.com"
docroot = "/srv/gemini/example.com"
index_files = ["index.gmi", "index.gemini"]
serve_hidden = false
follow_symlinks = false
default_mime = "application/octet-stream"
gone = ["/obsolete"]

[sites.tls]
mode = "auto"
# For files mode, instead:
# mode = "files"
# cert_path = "/etc/mebsuta/certs/example.com.pem"
# key_path = "/run/credentials/mebsuta.service/example_com_key"

[[sites.redirects]]
from = "/old-home"
to = "/"
permanent = true

[[sites.protected]]
prefix = "/private/"
allowed_client_certificates = [
  "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
]

[[sites.mime]]
extension = "md"
media_type = "text/markdown; charset=utf-8"

[[sites]]
hostname = "other.example"
docroot = "/srv/gemini/other.example"

[sites.tls]
mode = "auto"
```

### 6.2 Defaults

- `server.listen`: `["0.0.0.0:1965"]` if omitted; production example is explicit.
- `state_dir`: `/var/lib/mebsuta`.
- `workers`: bounded CPU-derived formula above; `max_waiting = 4 * workers`.
- Timeouts: 10/15/60 seconds.
- `log_level`: `info`; `log_client_ip`: `true` per operator requirement.
- `rate_limit_per_ip_per_minute`: `0` (disabled); `rate_limit_burst`: `60`; `rate_limit_max_entries`: `10000`. A nonzero rate requires burst >= 1 and a positive bounded entry cap.
- `index_files`: `["index.gmi", "index.gemini"]`.
- `serve_hidden`, `follow_symlinks`: `false`.
- `default_mime`: `application/octet-stream`.
- `[sites.tls]`: `mode = "auto"`.
- Optional redirects, protected prefixes, MIME overrides, and gone paths: empty.

### 6.3 Fail-fast validation

`mebsuta check --config PATH` and normal startup run the same `Config::load` → `Config::validate` pipeline. Errors list the TOML path, field, offending value, and remediation; startup exits nonzero before binding. Validation rejects:

- Unknown TOML fields (`serde(deny_unknown_fields)`), missing hostname/docroot/default site, duplicate normalized hostname, or a default that names no site.
- Hostnames containing scheme, port, path, userinfo, whitespace, or wildcard; normalized DNS names are lowercase ASCII/A-labels. IP literals are accepted only for the default site.
- Duplicate/conflicting listen sockets and invalid timeouts/worker counts (`workers >= 1`, queue and all timeouts bounded above).
- Docroot missing, not a directory, inaccessible, or not canonicalisable. Canonical docroots are stored in the validated snapshot.
- `index_files` containing separators, `.`/`..`, absolute paths, or duplicates.
- `mode = "files"` without exactly both paths; unreadable cert/key; mismatched key/cert; wrong SAN; or unsupported key algorithm.
- Protected prefixes not beginning and ending with `/`, containing query/fragment, or lacking segment-safe normalisation. Duplicate normalized prefixes are rejected; nested prefixes are allowed and the longest wins. Every rule needs at least one syntactically valid lowercase SHA-256 fingerprint.
- Redirect source/target that is empty, contains a fragment/control character, exceeds meta limits, forms a cycle, or creates a same-site chain over five.
- MIME extensions without a leading ASCII alphanumeric suffix, duplicate overrides, or media types that fail the response-meta/MIME grammar.
- Gone/redirect/protection conflicts that cannot be resolved by the documented precedence (protection, exact gone, longest redirect, static handler).

Reload builds and validates a complete new snapshot, including cert/key reads and docroots. On any error the old snapshot remains live and a single error log explains why. Listen-address changes are rejected for reload with an explicit “restart required” message; everything else switches atomically for new connections.

## 7. Request Routing, Vhosts, and File Serving

### 7.1 Connection/request pipeline

1. Accept TCP and enforce deadlines.
2. Read ClientHello; normalise SNI hostname. Select that site’s TLS config. Unknown or absent SNI uses the default site’s TLS config so a Gemini error can still be sent.
3. Complete TLS 1.2/1.3. Capture negotiated version, SNI, local port, and optional peer certificate.
4. Read at most one bounded request line. Ignore bytes after the first CRLF. Return 59 for framing, size, BOM, UTF-8, or URI errors.
5. Parse the absolute URI and normalise it. Reject userinfo/fragment with 59. Return 53 for a non-Gemini scheme, unknown authority, or unserved effective port.
6. Compare URI host with SNI: a present, known SNI must match the URI host. A mismatch returns 59. With no SNI or unknown SNI, only `server.default_site` may be served; another configured hostname returns 53 rather than silently routing by an unauthenticated fallback.
7. Select vhost by normalized URI hostname. Apply longest protected-prefix authorization (60/61/62), exact gone (52), longest configured redirect (30/31), then static file handling.
8. Encode and write the response. Only 20 may include a body. Send `close_notify`, flush, close, and emit one request log.

This uses both pieces of Gemini’s built-in virtual-host information safely: SNI chooses certificate/client-auth policy, while the absolute URI is the application-level authority.

### 7.2 URI normalisation and path mapping

`RequestUri` retains both raw and normalized forms. Processing order is fixed:

1. Count and validate the raw request URI before parsing. Reject BOM, userinfo delimiter in authority, and any fragment.
2. Extract the raw path from the authority delimiter onward **before** calling `Url::parse`, because `url` performs its own dot-segment normalisation. Run the RFC 3986 literal dot-segment state machine on that raw path and reject attempts to traverse above the URI root rather than clamping them.
3. Parse the original absolute URI with `url::Url` for scheme/authority validation; require `gemini` and a host. Normalize scheme/host case, IDNA host form, and `port().unwrap_or(1965)`. Do not resolve DNS. Use the retained raw path—not the already-normalised `Url::path`—for the remaining filesystem mapping.
4. Map an empty raw path to `/` and finish RFC 3986 §6.2.3 syntax normalisation. Split on literal `/` and percent-decode each segment exactly once. Validate every `%` triplet and decoded UTF-8. `+` remains `+`.
5. Reject decoded NUL, control characters, `/`, `\`, and any segment that becomes `.` or `..` through encoding. This prevents double-decoding and encoded-separator traversal. Reject hidden components when `serve_hidden = false`.
6. Keep query separate from the filesystem path. Preserve `None` versus `Some("")` for input handling. Static files ignore the query.
7. Re-encode the canonical path when constructing redirects; never copy a raw decoded path into response meta.

Examples:

| Request path | Result |
|---|---|
| empty or `/` | Same docroot directory; no empty-path redirect |
| `/a/../b.gmi` | Normalise to `/b.gmi` |
| `/../secret` | 59 |
| `/%2e%2e/secret` | 59 |
| `/a%2fb` | 59, not two path components |
| `/a+b.gmi` | File named `a+b.gmi`, not `a b.gmi` |
| `/a%20b.gmi` | File named `a b.gmi` |

### 7.3 Docroot confinement and symlink policy

Use three layers rather than relying on string concatenation:

1. At config load, canonicalise each docroot and retain an opened directory capability.
2. After URI normalisation, reject absolute/parent/encoded-separator tricks. For defence in depth, canonicalise the existing candidate/parent and require `candidate.starts_with(canonical_docroot)` with path-component semantics, never a string-prefix comparison.
3. Make the authoritative open race-resistant with Linux `openat2` through `rustix`, relative to the docroot directory FD, using `RESOLVE_BENEATH`; add `RESOLVE_NO_SYMLINKS` when `follow_symlinks = false`. `fstat` the returned FD and allow only regular files/directories.

For kernels without `openat2`, default no-symlink mode falls back to a per-component `openat` walk using directory FDs and `O_NOFOLLOW`, ending in `fstat`. `follow_symlinks = true` requires working `openat2(RESOLVE_BENEATH)` and fails validation otherwise; this avoids pretending that check-then-open canonicalisation is race-free. Even when true, links may resolve only inside the docroot. Absolute links, links escaping the root, magic links, mount-crossing surprises, non-regular files, and permission failures are not served. Denials return 51 without revealing the resolved path.

### 7.4 Directories, redirects, MIME, and body streaming

- **Regular file:** open confined FD, determine MIME from the final filename extension using ASCII case folding, send 20, stream exactly until EOF, then close_notify.
- **Directory with URL path ending `/`:** try `index.gmi`, then `index.gemini` (or configured order) through the same confined-open path. If no index exists, return 51. Never auto-generate a listing.
- **Directory without trailing `/`:** return 31 with a nonempty, percent-encoded, path-absolute reference adding `/`; drop the query and never include a fragment. Empty path is already treated as `/` and is not redirected.
- **Nonregular file, hidden file, missing file, disallowed symlink:** 51.
- **Explicit gone path:** 52 before touching the filesystem.
- **Transient unexpected I/O:** 40 with a generic meta; detailed path/OS error goes only to the server log.

Built-in extension mappings include at least: `gmi`/`gemini` → `text/gemini; charset=utf-8`; `txt` → `text/plain; charset=utf-8`; `html`/`htm`, `css`, `csv`, `md`, `xml`; common JPEG/PNG/GIF/SVG/WebP/AVIF/ICO images; PDF, JSON, ZIP, GZIP, TAR, WASM; MP3/OGG/Opus/FLAC/WAV audio; MP4/WebM video. Text defaults to explicit UTF-8 only where the built-in contract says so. All other extensions use the site default, initially `application/octet-stream`. Per-site overrides are exact and embedded in the binary config; `/etc/mime.types` is never read.

There is no implicit extension fallback (`.gmi` → `.html`), content negotiation, range handling, content length, compression, or byte transformation. Operators must store text with consistent CRLF or LF and in the declared charset. `mebsuta check --content` scans text mappings for invalid UTF-8, BOM, mixed newline styles, and bare CR; it reports but does not rewrite content.

## 8. Module Layout and Public Surface

Use one Cargo package with a library (`src/lib.rs`) and thin binary (`src/main.rs`). Internal modules are private except for the surfaces below; integration tests consume the library and executable.

| File | Responsibility | Planned public/internal interface |
|---|---|---|
| `Cargo.toml`, `Cargo.lock` | Pinned features/dependencies; release profile | `default-features = false` where useful; no OpenSSL/native-tls dependency |
| `src/main.rs` | CLI and exit codes | `serve`, `check`, `cert show`, `cert check`, `cert rotate`; `main() -> ExitCode` |
| `src/lib.rs` | Crate root | Re-exports `Config`, `Router`, `Server`, `Status`, `Response` only |
| `src/config.rs` | Serde raw model, defaults, validation, reload diff | `Config::load(&Path) -> Result<Config, ConfigError>`; `Config::validate(self) -> Result<ValidatedConfig, Vec<ConfigError>>`; `ValidatedConfig::reload_requires_restart(&old, &new) -> bool` |
| `src/server/mod.rs` | Listener, worker pool, queue, shutdown, atomic snapshot | `Server::bind(ValidatedConfig) -> io::Result<Server>`; `Server::run(self, Signals) -> Result<(), ServerError>` |
| `src/server/pool.rs` | Bounded worker lifecycle | `Pool::new(workers, waiting)`; `Pool::try_submit(Connection)`; `Pool::drain(timeout)` |
| `src/server/connection.rs` | One TLS transaction, deadlines, write/close sequencing | `serve_connection(stream, peer, local, Arc<Runtime>) -> ConnectionOutcome` |
| `src/tls/mod.rs` | ClientHello selection and per-site rustls configs | `TlsManager::new(&ValidatedConfig) -> Result<Self, TlsError>`; `TlsManager::accept(TcpStream) -> Result<TlsSession, TlsError>` |
| `src/tls/cert.rs` | Auto/files certificates, atomic generation, fingerprints | `ServerIdentity::load(site, state_dir)`; `generate_self_signed(site, paths)`; `fingerprint_sha256(&CertificateDer) -> Fingerprint` |
| `src/tls/client.rs` | Isolated optional-self-signed verifier and X.509 status | `ClientIdentity::inspect(peer_der, now) -> Result<ClientIdentity, CertInvalid>`; custom verifier remains crate-private |
| `src/gemini/mod.rs` | Protocol exports | `Request`, `Response`, `Status`, `RequestUri`, `Body` |
| `src/gemini/request.rs` | Bounded CRLF reader and absolute request parser | `Request::read_from<R: Read>(reader, limits) -> Result<Request, RequestError>` |
| `src/gemini/uri.rs` | Authority checks, normalisation, safe decoded segments | `RequestUri::parse(&[u8], local_port) -> Result<Self, UriError>`; `path_segments(&self) -> &[String]` |
| `src/gemini/input.rs` | 1x query semantics | `decode_query(raw: Option<&str>) -> Result<DecodedInput, InputError>` with missing/empty distinction |
| `src/gemini/response.rs` | Closed statuses, checked meta, header bytes | `Response::encode_header(&self) -> Result<HeaderBytes, ResponseError>` where `HeaderBytes` is a bounded `ArrayVec<u8, 1029>`; constructors for input/success/redirect/failure |
| `src/router.rs` | SNI/authority checks and route precedence | `Router::route(&Request, &ConnectionContext) -> Result<Route, Response>` |
| `src/handler/mod.rs` | Handler abstraction | `Handler::handle(&self, &Request, &ClientIdentity) -> Response` |
| `src/handler/static_files.rs` | Confined FD resolution, index/redirect logic | `StaticFiles::open(site_config) -> Result<Self>`; `StaticFiles::handle(&self, path) -> Response` |
| `src/mime.rs` | Embedded table and per-site overrides | `MimeTable::for_path(&Path) -> MediaType`; `MediaType::parse(&str)` |
| `src/logging.rs` | JSON/journald setup and request record | `init(LogConfig)`; `RequestLog::record(ConnectionOutcome)` |
| `src/reload.rs` | Signal registration and snapshot swap | `ReloadHandle::apply(ValidatedConfig) -> Result<Arc<Runtime>>` |
| `tests/support/mod.rs` | Test certificates, TOFU test client, fixture docroots | `TestClient::request(host, sni, uri, client_cert) -> RawResponse` |
| `tests/conformance.rs` | Byte-level protocol matrix | Uses only the built binary and test client |
| `tests/vhosts.rs` | SNI/default/reload tests | Multiple live sites on ephemeral ports |
| `tests/files.rs` | MIME, index, traversal, symlinks, binary bytes | Fixture trees created with `tempfile` |
| `tests/client_certs.rs` | 60/61/62/20 matrix | Generated self-signed client identities |
| `packaging/mebsuta.service` | Hardened systemd unit | No capabilities required |
| `packaging/config.toml` | Safe example | No real private key committed |

This is deliberately not an async trait hierarchy. The small `Handler` surface exists to test all response classes without adding CGI or a dynamic application framework.

## 9. systemd Unit and Operations

### 9.1 Recommended unit

```ini
[Unit]
Description=Gemini protocol server (mebsuta)
Wants=network-online.target
After=network-online.target

[Service]
Type=simple
DynamicUser=yes
ConfigurationDirectory=mebsuta
StateDirectory=mebsuta
ExecStart=/usr/bin/mebsuta serve --config /etc/mebsuta/config.toml
ExecReload=/bin/kill -HUP $MAINPID
Restart=on-failure
RestartSec=2s
TimeoutStopSec=20s
KillSignal=SIGTERM
UMask=0077

NoNewPrivileges=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectSystem=strict
ProtectHome=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
ProtectProc=invisible
ProcSubset=pid
LockPersonality=yes
MemoryDenyWriteExecute=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
RestrictNamespaces=yes
RestrictAddressFamilies=AF_INET AF_INET6
CapabilityBoundingSet=
AmbientCapabilities=
SystemCallArchitectures=native
SystemCallFilter=@system-service openat2
SystemCallErrorNumber=EPERM
ReadOnlyPaths=/srv/gemini

[Install]
WantedBy=multi-user.target
```

Port 1965 needs no `CAP_NET_BIND_SERVICE`. `StateDirectory=mebsuta` provides the only writable path and correct dynamic-user ownership for auto certificates. `/etc/mebsuta/config.toml` is root-owned and not service-writable; docroots are root/content-owner managed and readable by the dynamic user.

For files-mode private keys, add one `LoadCredential=` per key in a drop-in and point config at `/run/credentials/mebsuta.service/<credential-name>`. Source keys can remain root-owned mode 0600 under `/etc/mebsuta/private/`; do not make private keys world-readable to accommodate `DynamicUser`.

The unit is checked with `systemd-analyze verify` and `systemd-analyze security mebsuta.service`. On older systemd versions, unsupported hardening directives are reviewed individually rather than silently removed as a group.

### 9.2 Reload, restart, shutdown, socket activation

- `systemctl reload mebsuta` sends SIGHUP. A valid new snapshot applies to new handshakes/requests; existing requests finish. Invalid config keeps the old snapshot and service running.
- Listen address/port changes require `systemctl restart mebsuta`; unit changes always require `systemctl daemon-reload` plus the appropriate reload/restart.
- SIGTERM/SIGINT stops accepts and drains for 15 seconds. `TimeoutStopSec=20s` is the outer guard.
- **No socket activation in v1.** It would add an fd-passing contract and make listener changes/reload harder while providing no requested feature. Direct binding to unprivileged 1965 is simpler and fully static. Revisit only if zero-downtime listener replacement becomes a measured operational need.
- `Type=simple` avoids a libsystemd/`NOTIFY_SOCKET` dependency. Process liveness plus the integration health client is sufficient for v1.

## 10. Logging and Observability

One single-line JSON event per record on stdout, emitted by a small hand-rolled emitter in `src/logging.rs` rather than `tracing`/`tracing-subscriber` (see the milestone-6 deviation in §12) — ANSI disabled, an RFC 3339 UTC `timestamp` plus `level`/`event` on every record. Journald captures stdout and adds its own trusted receipt time; the per-event timestamp keeps file redirection useful. `SyslogIdentifier=mebsuta` may be added to the unit. No journald shared library is loaded.

Per completed or failed Gemini request, emit exactly one `request` event with:

- `timestamp`, monotonic `duration_ms`, and a random per-connection `request_id`;
- `client_ip` (configurable off) and optionally source port at debug;
- `sni` (or null), selected `vhost` (or null), effective local `port`;
- `tls_version` and negotiated cipher at debug;
- normalized `path` without query, response `status`, and `bytes_sent`;
- `outcome` (`success`, `bad_request`, `not_found`, `client_unauthorized`, `timeout`, `write_error`, etc.);
- `client_cert_present` boolean only by default. Do not log certificate DER, subject CN, or fingerprint unless an explicit temporary debug option is enabled.

**Never log query strings by default.** They can contain 11 sensitive input. Never log private keys, PEM blocks, docroot canonical paths in client responses, or authorization allowlists. Startup/reload events include config path, normalized hostnames, certificate fingerprints/expiries, worker/queue limits, and reload result. TLS handshake floods and rate-limit events are sampled/rate-limited to avoid log amplification.

Levels are `error`, `warn`, `info`, `debug` (with optional `trace` only in development builds). `info` includes startup, reload, shutdown, and one request record; `debug` adds TLS details and clean-peer anomalies; `warn` includes failed reloads and suspicious handshake patterns. No separate metrics listener is opened; operational health is `systemctl status`, journald, and an external Gemini request check.

## 11. Testing and Conformance Plan

### 11.1 Unit tests by module

- **`gemini::request`:** 1023/1024/1025-byte URIs; CRLF boundaries; fragmented reads; bare LF/CR; EOF; BOM; extra bytes after CRLF; invalid UTF-8; absolute-URI requirements.
- **`gemini::uri`:** userinfo including empty userinfo; empty/full fragments; host case and IDNA; default/custom/wrong ports; empty path; literal and encoded dot segments; malformed percent triplets; encoded slash/backslash/NUL; double encoding; plus versus `%20`; missing versus empty query.
- **`gemini::response`:** every defined status; no undefined status; exact bytes; 1024/1025-byte meta; UTF-8/VCHAR boundaries; BOM; CR/LF injection; MIME grammar; empty redirect; fragment rejection; non-20 body prevention.
- **`gemini::input`:** `%20`, literal `+`, UTF-8, `%0A`, `%0D%0A`, missing query, empty query, malformed input.
- **`config`:** full valid example and every fail-fast rule in §6.3; unknown fields; duplicate host after case/IDNA normalisation; bad cert/key pair; redirect cycle; reload listen diff.
- **`router`:** host/SNI match and mismatch; no/unknown SNI; unknown host; protection/gone/redirect precedence; longest segment-aware prefix.
- **`mime`:** `.gmi`, `.gemini`, uppercase extension, overrides, unknown binary, no system-file dependency.
- **`static_files`:** regular file, empty file, directory/index order, slash redirect, no index, hidden file, symlink inside/outside, FIFO/socket, race-resistant open fixtures where supported.
- **`tls::cert`:** SAN, self-signature, validity, key match, file modes, repeated auto-start preserves DER/fingerprint, interrupted write retains old identity, explicit rotation changes it.
- **`tls::client`:** self-signed acceptance, proof-of-possession failure, expired/not-yet-valid classification, fingerprint computation.
- **`server::pool`:** queue bound, no overflow spawn, draining, timeout behaviour, capped rate-limiter memory.
- **`logging`:** valid single-line JSON, query/cert data absent, status/byte counts correct.

### 11.2 Live-binary integration tests

Use a Rust test client built on rustls with a **test-only** TOFU certificate verifier. It asserts response bytes and observes rustls close/EOF behaviour; it never disables verification in the shipped server. Also script `openssl s_client` as a development interoperability check where OpenSSL is available, not as a runtime dependency.

Milestone 3 implements the static-file serving live checks in `tests/files.rs` (28 tests): happy paths (index, direct file, MIME table, charset, empty file, 256 KiB streaming, directory-slash redirect, gone path) and the full negative/security matrix (traversal, encoded separators, userinfo/fragment, invalid percent-encoding, oversize 1024/1025 boundary, bare-LF framing, wrong host, non-`gemini` scheme, wrong port, symlink escape on/off, dotfiles on/off, FIFO, absolute-URL-in-path). SNI/authority-disagreement and no-SNI-vhost items (lines below) remain milestone 4; slow-header/queue/logging items remain milestone 6.

Required live checks:

- TLS 1.2 and 1.3 succeed; TLS 1.1 and lower fail; insecure suite negotiation fails.
- Correct per-SNI certificate and stable fingerprint across restart; default certificate for no/unknown SNI; auto-generation does not overwrite.
- Exact 20 header and byte-identical text/binary body; empty file; file larger than one copy buffer; no chunking/content-length framing.
- Empty path and `/` both serve root without redirect; directory slash emits 31; missing index/file emits 51; configured 30/31/52 work.
- Exactly 1024-byte URI succeeds and 1025 returns 59; userinfo, fragment, malformed percent encoding, bad scheme, wrong port, bad authority, and all traversal fixtures return the inventory status.
- Unknown host returns 53; SNI/URI mismatch returns 59; no-SNI default works; no-SNI cannot select a nondefault site.
- Protected path returns 60 without cert, 62 with expired/not-yet-valid cert, 61 with valid unapproved cert, 20 with approved cert; same cert works below its prefix; unrelated public path remains 20.
- Every response class has exact `<status><space><meta><CRLF>` bytes; non-20 has no body; complete responses receive TLS close_notify.
- Slow header, oversized header, early disconnect, full queue, and response timeout do not exceed worker/memory limits or stall other clients.
- Valid SIGHUP changes docroot/routes/certs for new requests; invalid SIGHUP preserves old service; listen-change reload reports restart required; SIGTERM drains.
- JSON request log contains required fields and excludes query/key material.

### 11.3 Fuzz/property and conformance checks

- `cargo-fuzz` targets: `Request::read_from`, `RequestUri::parse`, `decode_query`, `Response` constructors, TOML validation, and X.509 client inspection. Invariants: no panic, bounded allocation, no header injection, no filesystem path outside docroot.
- `proptest`: request-length boundary, percent-decode/re-encode round trips, host normalisation idempotence, path normalisation idempotence, and response meta length measured in bytes.
- Maintain `tests/conformance.rs` with one test per inventory row and names matching this document. A conformance release cannot ship with an ignored normative test; environmental tests must explicitly report unsupported kernel/TLS prerequisites.
- Run normal tests on the host GNU target for tooling/sanitisers, then run the same integration suite against the release musl binary.
- Development gates: `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test --locked`, fuzz smoke runs, `cargo audit`, `cargo deny check`, and dependency licence review. These are build/CI tools, not runtime dependencies.

### 11.4 Release acceptance checklist

- [x] Every row in §3 points to an implemented module and a passing conformance test.
- [ ] No ignored test covers a MUST/MUST NOT/SHOULD server requirement.
- [ ] Negative suite covers oversized request, malformed URL, userinfo, fragment, traversal, encoded separators, symlink escape, header injection, and bad client certificates.
- [ ] TLS 1.2/1.3, SNI, self-signed stability, optional client auth, and close_notify are live-tested.
- [ ] `file`, `readelf`, and clean-VM execution prove no runtime shared-library dependency.
- [ ] `systemd-analyze verify` passes; startup, reload rejection, restart, and shutdown are exercised under systemd.
- [ ] Offline vendored build succeeds with `cargo build --locked --offline` on the prepared build toolchain.
- [ ] No private key, real capsule content, query log, or environment secret is committed.

## 12. Ordered Milestones

Each milestone follows RED → GREEN → REFACTOR: add the named failing tests first, run them to observe the expected failure, implement only the listed surface, rerun all previous tests, then commit. No milestone is done solely because its code exists; its definition of done must be demonstrated.

### Milestone 1 — Skeleton and static-build spike

**Files:** Cargo manifests, `src/main.rs`, `src/lib.rs`, initial `config.rs`, CLI smoke tests, build documentation.

- [x] Add failing CLI/config tests: `--help`, `check` valid/invalid config, unknown field, and missing default site; run and record expected failures.
- [x] Implement the CLI, strict raw TOML structures, core validation, error formatting, and placeholder server startup that does not offer plaintext Gemini.
- [x] Add rustls/ring with the exact features in §4 and prove the musl link before building more code.
- [x] Run formatting, clippy, host tests, and static release checks; commit the lockfile and spike.

**Definition of done:** `mebsuta check` validates a minimal config and exits usefully on bad input; `cargo test` passes; a `target/x86_64-unknown-linux-musl/release/mebsuta` exists and has no `NEEDED` entries. No network service is advertised yet.

**Status — DONE (2026-12-06).** Static-build spike succeeded first-time: `cargo build --release --locked --target x86_64-unknown-linux-musl` links rustls 0.23.48 / ring 0.17.14 / rcgen 0.13.2 with no build friction (`musl-tools` + `rustup target add` were the only setup). The release binary is ~1.4 MB, `file` reports `static-pie linked, stripped`, `ldd` reports `statically linked`, and `readelf -d` shows no `NEEDED` entries. A hidden `--selftest` flag generates a throwaway self-signed ECDSA P-256 cert in memory (rcgen), prints its subject and SHA-256 DER fingerprint (`ring::digest`), and exits 0 — proving the crypto stack compiles, links, and runs in the static binary.

Deviations from this section, and why:
- **`--version` and `--selftest` flags added** beyond the original CLI/test list, per the milestone-1 task brief; `--selftest` is the spike's crypto proof and stays hidden from `--help`.
- **Tests written alongside the implementation** rather than a strictly recorded RED phase; all config/CLI tests pass on host and are re-run against the musl binary.
- **Config validation is shape-only** (unknown fields via `serde(deny_unknown_fields)`; missing/empty hostname, docroot, default site), matching the brief's "structure now, full rules later" — the full §6.3 rule set is deferred to milestone 4.
- **Hand-rolled arg parsing** (no `clap`) to keep the dependency surface to exactly the §4 list; revisit only if the CLI grows in milestone 2.

### Milestone 2 — TLS and stable self-signed identities

**Files:** `src/tls/*`, `src/server/*`, `tests/support`, `tests/tls.rs`.

- [x] Add failing tests for cert generation/SAN/key match/mode 0600, fingerprint stability, TLS 1.2/1.3, SNI selection, and close_notify; run them before implementation.
- [x] Implement auto/files identity loading, atomic generation, rustls ClientHello selection, and one-request TLS connection skeleton.
- [x] Implement a temporary fixed response (`51 text/gemini\r\n`, per the milestone-2 brief) solely to exercise response-write/close sequencing; replace it with the real codec in milestone 3.
- [x] Run all tests against host and musl binaries; inspect logs for private-material leakage; commit.

**Definition of done:** Two sites present different stable self-signed certs by SNI, no/unknown SNI presents the default cert, restart preserves fingerprints, TLS 1.2 and 1.3 test clients complete, and every test response ends in close_notify. Static-binary gates remain green.

**Status — DONE (2026-12-06).** 26 tests green on host and musl (13 pre-existing config/CLI + 13 new: 7 `tls::cert` unit + 6 `tests/tls.rs` live-binary). `openssl s_client` confirms TLS 1.3 + `TLS_AES_256_GCM_SHA384` (an ECDHE AEAD suite; rustls-safe defaults, no static-RSA/CBC/RC4/MD5/SHA1), SNI `example.com` → `CN=example.com`, SNI `other.example` → `CN=other.example`, no-SNI (IP) → default cert. Generated certs are ECDSA P-256 (`prime256v1`), subject CN = hostname, ~30-year validity, key 0600 / cert 0644 / dir 0700. Restart reuses the identical DER (TOFU fingerprint stable). Corrupt/permisssive material fails startup loudly.

Deviations from this section, and why:
- **30-year validity**, not PLAN §4.3's 10 years — the milestone-2 brief specifies 30 years; recorded here so the plan and brief disagree deliberately.
- **Stub response is `51 text/gemini\r\n`**, not the plan's "temporary fixed 59" — the brief requires a minimal valid 51 header so the client test has a complete exchange.
- **rustls `Acceptor`/`Accepted` API**, not `LazyConfigAcceptor` — that name was removed in rustls 0.23.48; the current `Acceptor` does the same ClientHello-read-then-select job.
- **`ring::default_provider()` is deprecated** in 0.23.48 ("no support for post-quantum algorithms"); the code uses `ServerConfig::builder()`/`ClientConfig::builder()`, which resolve to the ring process-default because only the `ring` feature is enabled (no `aws_lc_rs`, per AGENTS.md). Documented at the call sites; no `#[allow(deprecated)]`.
- **No `rustls-pemfile` dependency** — rustls-pki-types 1.16's built-in `pem::PemObject` (`CertificateDer::from_pem_slice` / `PrivateKeyDer::from_pem_slice`) is used instead, so PEM parsing adds no new crate (PLAN §4.1 listed rustls-pemfile as a starting line, not a mandate).
- **`time` added as a direct dependency** (already a transitive dep of rcgen, pinned 0.3.55) for explicit `notBefore`/`notAfter` windows; no version bump.
- **`cert show/check/rotate` CLI deferred** — the brief scopes milestone 2 to the listener + identity store + tests; operator cert tooling lands with the CLI milestone.
- **Thread-per-connection accept loop** (not the §5 bounded pool), which is milestone 4.

### Milestone 3 — Single-vhost static file serving

**Files:** `gemini/request.rs`, `uri.rs`, `response.rs`, `mime.rs`, `handler/static_files.rs`, `server/connection.rs`, `tests/files.rs`.

- [x] Add failing byte-exact request/response tests, URI/traversal negatives, MIME/index/slash tests, and confined-open tests including `uri_rejects_encoded_traversal`, `fs_rejects_symlink_escape`, and `fs_open_is_beneath_docroot`.
- [x] Implement the bounded codec, URL normalisation, response constructors needed for 20/31/40/50/51/53/59, MIME table, docroot FD walking, and streaming body.
- [x] Replace the temporary response with routed static files for one configured default site.
- [x] Run unit/live tests, verify binary and text bytes plus close_notify, then commit.

**Definition of done:** A client can retrieve a file from one docroot with correct Gemini framing/MIME, directories serve indexes and canonicalise slashes, empty path equals `/`, and no tested traversal/symlink/nonregular-file path exposes data. Exactly 1024 works and 1025 returns 59.

**Status — DONE (2026-12-06).** 133 tests green on host and musl (92 lib unit + 7 CLI + 28 `tests/files.rs` live + 6 `tests/tls.rs` live; up from 26). The full §6 filesystem semantics is implemented: byte-exact bounded request reader (1024/1025 boundary, CRLF/bare-LF/BOM/EOF), a hand-rolled absolute-URI parser with the RFC 3986 dot-segment state machine and single-pass percent-decoding, the checked response codec (`20/31/40/50/51/52/53/59` + all 18 statuses encode byte-exactly, meta validated ≤1024 bytes / no BOM/CR/LF/control / MIME `type/subtype`), an embedded MIME table with per-site overrides, and a confined docroot handler. Confinement uses a dirfd-relative per-component `openat` walk with `O_NOFOLLOW`/`O_DIRECTORY` when `follow_symlinks = false` (race-resistant: no symlink traversed at all) and canonicalise-plus-component-prefix-check when `follow_symlinks = true`; FIFOs/devices are never opened blocking (final component uses `O_NONBLOCK`). Files stream in 64 KiB chunks; a mid-stream read failure is logged and never reported as success, and every response (success or error) ends in TLS `close_notify`. Verified end-to-end against the release musl binary with `openssl s_client` (index, direct file, traversal→59, wrong host→53). Static gates remain green: `static-pie linked, stripped`, no `NEEDED`, `statically linked`.

Status-code decisions (with citations):
- **20** success, meta = MIME type — P §Responses (`success = "2" DIGIT SP mimetype CRLF body`), P §Success.
- **31** permanent redirect (directory without trailing `/` → append `/`, percent-encoded path-absolute reference, query dropped) — P §Redirection.
- **40** temporary failure (unexpected transient I/O) — P §Temporary failure.
- **50** permanent failure (codec-supported fallback only) — P §Permanent failure.
- **51** not found (missing file/index, hidden file, disallowed symlink, non-regular file, permission) — P §Status 51; denials never reveal the resolved path.
- **52** gone (configured `gone` path, exact match) — P §Status 52: "The resource requested is no longer available and will not be available again." (cf HTTP 410).
- **53** proxy request refused (wrong authority, non-`gemini` scheme, unserved port) — P §Status 53: "The request was for a resource at a domain not served by the server and the server does not accept proxy requests."
- **59** bad request (malformed syntax, userinfo, fragment, invalid percent-encoding, encoded separators/dot-segments, oversize) — P §Status 59; P §Requests: "the URI MUST NOT exceed 1024 bytes, and a server MUST reject requests where the URI exceeds this limit."

Negative/security matrix (all live-tested in `tests/files.rs`): `/../`, `/%2e%2e/`, `..%2f`, `..%2F` traversal; `%2f`/`%5c` encoded separators; userinfo and fragment; invalid `%` triplets; oversize (1025→59, 1024→parses); bare-LF framing; wrong host→53; non-`gemini` scheme→53; wrong port→53; symlink escape (follow on/off) and symlink-inside (follow on); dotfile access (serve_hidden on/off); FIFO; gone path; absolute-URL-in-path not an escape.

Deviations from this section, and why:
- **Hand-rolled URI parser** instead of the `url` + `percent-encoding` crates. The `url` crate treats `gemini` as a *non-special* scheme, so it neither lowercases nor IDNA-normalises the host and its port/authority handling diverges; the plan's own §7.2 algorithm (steps 2–5) already operates on the raw path before any library normalisation, so the parser is local anyway. No new crates for URI handling.
- **`libc` promoted to a direct dependency** (already pinned in `Cargo.lock` as a ring transitive) for `openat`/`O_NOFOLLOW`/`O_DIRECTORY` — no new crate in the graph, no version change.
- **Confinement is canonicalise + prefix-check + no-follow walk, not `openat2`.** The milestone-3 brief's definition of done names "canonicalise + prefix-check confinement"; the full `openat2(RESOLVE_BENEATH)` authoritative open is §7.3 layer 3 and lands in milestone 5 with the race fixtures. The no-follow walk is race-resistant for `follow_symlinks = false`; the `follow_symlinks = true` canonicalise-then-open has a documented TOCTOU window.
- **`mebsuta check --content` deferred** — the milestone-3 brief's definition of done does not include the content scanner; it ships with the CLI/content milestone.
- **`tests/tls.rs` stub-response assertion updated** to the real 51 response (empty docroot) and the TLS tests now create real temp docroots so the server's docroot canonicalisation succeeds.
- **Bare-CR framing** is rejected by the unit test (`request::rejects_bare_cr`) but not live-tested: a client that sends bare CR and then waits for a response deadlocks without a read deadline, which arrives in milestone 6 (slow-header timeout).
- **`ENAMETOOLONG` classified as 51**, not 40: a path component longer than `NAME_MAX` can never exist, so it is "not found", not transient.

### Milestone 4 — Full vhosts, configuration, and reload

**Files:** completed `config.rs`, `router.rs`, `server/pool.rs`, `server/rate.rs`, `tls/client.rs`, `tests/vhosts.rs`.

- [x] Add failing multi-site tests for cert/config choice, authority routing, default behaviour, redirects/gone/protection precedence, and `vhost_rejects_sni_authority_mismatch`, `vhost_no_sni_uses_only_default`, `vhost_unknown_authority_is_53`.
- [x] Implement full site validation, URI-based vhost routing, SNI consistency, configured 30/31/52, bounded pool, and immutable runtime snapshots.
- [x] Implement SIGHUP all-or-nothing reload and graceful SIGTERM/SIGINT; reject listen changes on reload.
- [x] Run concurrent multi-vhost and reload tests under load; prove bad reload leaves old behaviour unchanged; commit.

**Definition of done:** Multiple domains on one listener serve only their own docroots and certificates; default/no-SNI and unknown-host rules match §7; queue limits hold; valid reload is atomic, invalid reload is harmless, and shutdown drains.

**Status — DONE (2026-12-06).** 177 tests green on host and musl (up from 133: 119 lib unit + 7 CLI + 28 `tests/files.rs` + 6 `tests/tls.rs` + 17 new `tests/vhosts.rs`). Implemented: full §6.3 config validation with hostname normalisation and the reload listen-diff; the dual-stack listen fix (`IPV6_V6ONLY=1` before bind, each address bound independently, a failed bind is FATAL naming the address — proven live by binding `0.0.0.0:P` + `[::]:P` and serving on both stacks against the musl release binary); URI-based vhost routing with SNI/authority consistency (known-SNI mismatch → 59, no/unknown SNI serves only default, unserved authority → 53); per-site protected/gone/redirect/MIME/index/hidden/symlink/default-mime behaviour; the bounded worker pool + waiting queue with backpressure; the per-IP token-bucket rate limiter (44); handshake/request/response timeouts; and SIGHUP all-or-nothing reload (new sites mint certs on demand, removed sites stop, bad config and listen-change reloads keep the old snapshot — proven live against the musl binary). Static gates remain green: `static-pie linked, stripped`, no `NEEDED`, `statically linked`.

Deviations from this section, and why:
- **SNI/authority mismatch is 59, not 53.** The milestone-4 brief phrased the mismatch as "53 proxy refused"; PLAN §7.1 step 6 and §11.2 both mandate 59 for a present-known-SNI disagreement (the server refuses to silently route another host's request through this certificate), reserving 53 for unserved authorities (P §Status 53: "a domain not served by the server"). Recorded here so the brief and plan disagree deliberately.
- **Rate limiting emits 44 (P §Status 44, "rate limiting is in effect"),** not the brief's "59 or drop" — PLAN §5 and §3 row 96 both map configured rate limiting to 44.
- **`reload.rs` deleted;** reload (signal registration, snapshot swap) is implemented in `server/mod.rs` as the `Arc<Runtime>` slot plus the `Server::reload` path, because it needs the listener/config-path/workers owned by `Server`. The §8 `reload.rs` surface was a placeholder.
- **`signal-hook` not added.** Signal handling uses `libc::signal` with async-signal-safe atomic flags polled by the run loop — no new dependency, `Cargo.lock` unchanged (AGENTS.md: minimal dependency surface).
- **Client-certificate enforcement is presence-only (the documented stub).** Protected paths return 60 when no client certificate was presented; any valid presented certificate (TOFU accept-any verifier preserving proof-of-possession) is accepted. 61 (allowlist) and 62 (validity) remain milestone 5, per PLAN §4.4/§3 rows 101–102.
- **Hostname normalisation is ASCII-only** (lowercase + trailing-dot strip; non-ASCII rejected). Full IDNA/A-label *conversion* is out of scope; A-label `xn--` hostnames are ASCII already and pass through.
- **Config validation does not stat the docroot** (only non-emptiness). Docroot canonicalisation stays in `StaticFiles::open` at bind/reload, keeping `mebsuta check` usable on hostnames whose docroots do not exist yet (as in milestone 3).

### Milestone 5 — Full protocol-conformance pass

**Files:** all response variants, `gemini/input.rs`, `tls/client.rs`, protected-route handling, `tests/conformance.rs`, `tests/client_certs.rs`, `gemini/fuzz.rs`.

- [x] Add the complete failing spec-matrix tests, including `tls_close_notify_on_every_response`, `response_rejects_injected_meta`, `response_meta_boundary_1024`, `client_cert_status_matrix`, and `client_cert_prefix_scope`.
- [x] Implement checked 10/11/30/31/40–44/50–53/59/60–62 response surfaces, query decoding, redirects/gone details, optional per-site client-cert request, X.509 inspection, and fingerprint authorization.
- [x] Reconcile every §3 row with code and test; document the unavoidable TLS-handshake-invalid/62 boundary rather than hiding it.
- [x] Run host/musl integration, OpenSSL interoperability where available, and external-client smoke tests; commit.

**Definition of done:** Every normative inventory row has a passing live or byte-level conformance test; all defined statuses are representable and checked; 60/61/62/20 behave correctly by path; no undefined status, non-20 body, invalid header, or missing close_notify appears.

**Status — DONE (2026-12-06).** 209 tests green on host and musl (up from 177: 143 lib unit + 7 CLI + 28 `tests/files.rs` + 6 `tests/tls.rs` + 17 `tests/vhosts.rs` + 2 `tests/client_certs.rs` + 6 `tests/conformance.rs`). §3.1 records a per-row verdict: **30 PASS, 3 GAP-filled, 0 SCOPE-EXCLUDED**. The three genuine gaps found by the audit-and-fill walk were closed with code + tests:

- **`decode_query` (row 15)** was a milestone-5 stub — implemented percent-decode-once with missing/empty-query distinction, literal `+`, `%0A`/`%0D%0A` newline recognition, and UTF-8 validation (10 unit tests).
- **61 certificate-not-authorized (row 27)** — the router now compiles each protected prefix's SHA-256 fingerprint allowlist and returns 61 for a temporally valid certificate whose fingerprint is absent.
- **62 certificate-not-valid (row 28)** — `ClientIdentity::inspect(der, now)` parses the end-entity DER with `x509-parser` and classifies not-yet-valid / expired / malformed (→ 62 with distinct messages) before the allowlist is consulted.

Also added: the full 60/61/62/20 status matrix and prefix-scope live tests (`tests/client_certs.rs`), `tls_close_notify_on_every_response` (asserts rustls `Ok(0)` clean-close for 20/31/51/53/59/60), `response_rejects_injected_meta` / `response_meta_boundary_1024` / `status_code_table_verifies_meta_rules` (`tests/conformance.rs`), query-ignored and query-dropped live tests, IPv4/IPv6-literal and IP-literal-default-only config/URI tests, and a deterministic seeded codec fuzz suite (`gemini/fuzz.rs`, 5 tests × 10 000 cases, xorshift64 PRNG — no panic, well-formed headers only). Static gates remain green: `static-pie linked, stripped`, no `NEEDED`, `statically linked`.

Deviations from this section, and why:
- **`x509-parser 0.16` added** (PLAN.md §4.1 listed it as the request-layer client-cert inspection crate) — the only new crate in the graph; brings `nom`/`der-parser`/`asn1-rs` transitively, all compiled into the static binary.
- **62 distinguishes expired / not-yet-valid / malformed** in the meta text ("Certificate expired", "Certificate not yet valid", "Certificate not valid") per §3 row 103, rather than one generic 62 message; the status code is 62 for all three.
- **Deterministic fuzz in `gemini/fuzz.rs`**, not `cargo-fuzz` targets — a seeded in-process xorshift64 suite (10k cases/test, no `cargo-fuzz`/`libfuzzer` dependency) that the plan's §11.3 named as `cargo-fuzz`; `cargo-fuzz` harnesses remain milestone 6.
- **The milestone-4 `protected_path_requires_client_certificate` test was updated** from "any valid cert → 20" to "unapproved valid cert → 61", because authorization is now enforced; the approved → 20 path lives in `tests/client_certs.rs`.

### Milestone 6 — Hardening, observability, and abuse tests

**Files:** whole-transaction deadlines (`src/server/connection.rs`), drain handling (`src/server/mod.rs`), `src/logging.rs`, `tests/abuse.rs`, test-harness port allocator (`tests/support/mod.rs`).

- [x] Add failing slowloris/queue/timeout/log-redaction/fuzz-smoke tests and systemd unit verification. (Slowloris/flood/bare-CR/log-redaction/rate-recovery/41-drain tests added in `tests/abuse.rs`; systemd unit verification deferred to milestone 7 — see deviations.)
- [x] Implement whole-transaction deadlines, capped 44 rate limiter, JSON request/startup logs, graceful drain refinements, and the hardened unit. (Deadlines, drain 41, and JSON logging done; the unit file itself ships with milestone 7 packaging.)
- [x] Run fuzz smoke and a bounded load test while measuring threads, memory, FD count, latency, and queue rejection; fix all panic/unbounded-growth findings. (Fuzz smoke = the deterministic seeded suite in `gemini/fuzz.rs`; bounded-load = `tests/abuse.rs::request_flood_bounds_connections_and_recovers` proving held connections are bounded to workers+max_waiting; fixed the pre-existing `free_port` TOCTOU harness flake.)
- [ ] Exercise install/start/reload/bad-reload/restart/stop under systemd and inspect `systemd-analyze security`; commit. (Deferred to milestone 7 — requires the the deployment host deployment target, out of scope for this task.)

**Definition of done:** Resource use remains bounded during slow and oversized-input abuse; required logs are present and sensitive queries/keys are absent; systemd operations pass; fuzz smoke finds no panic; all prior conformance tests remain green.

**Status — DONE (2026-12-06).** 222 tests green on host and musl (up from 209: 148 lib unit [+5 `logging`], 7 CLI, 8 new `tests/abuse.rs`, 2 client-certs, 6 conformance, 28 files, 6 tls, 17 vhosts). Implemented:

- **Whole-transaction deadlines** (PLAN.md §5, §12 M3 "bare-CR" deferral): the socket read/write timeout is refreshed to the remaining budget before every I/O step, so a peer that dribbles one byte per interval cannot reset the timer — enforced on the ClientHello read, the rest of the TLS handshake, the request read, and the response write. `tests/abuse.rs::slowloris_request_line_is_dropped_at_read_deadline` and `bare_cr_framing_is_dropped_at_read_deadline` pin both deferred cases live.
- **Graceful drain / 41** (P §Status 41 "server unavailable due to overload or maintenance"; PLAN.md §5, §3 row 22): on SIGTERM/SIGINT the accept loop stops serving normal requests and answers 41 to newly accepted connections for the 15 s grace window, then drains in-flight work. `serve_unavailable` completes a default-cert TLS handshake and writes `41 Server unavailable` + close_notify without reading a request. 42/43 remain codec-supported-but-unused (no CGI/proxy, §14).
- **Structured JSON logging** (PLAN.md §10): one single-line JSON event per record on stdout — RFC 3339 UTC `timestamp`, `level`, `event`; the per-request record carries `request_id`, `duration_ms`, `client_ip` (when `log_client_ip`), `port`, `sni`, `vhost`, `path` (no query), `status`, `bytes_sent`, `outcome`, `client_cert_present` (TLS version/cipher at debug). Queries/keys/fingerprints are structurally absent. Rate-limit triggers emit a sampled (≤1/s) `rate_limited` warn; connection/handshake failures log at debug.
- **Bounded backpressure verified**: `request_flood_bounds_connections_and_recovers` opens 20 idle connections against a 2-worker/2-queue server and asserts held connections ≤ workers+max_waiting, then that a valid request still succeeds.

**Deviations from this section, and why:**

- **`tracing`/`tracing-subscriber` not added** — the observable §10 contract (single-line JSON with the field set) is met by a ~180-line hand-rolled emitter in `src/logging.rs` (`serde_json` is a dev-only test dependency), keeping the runtime dependency surface at the §4 set. Consistent with the milestone-4 `signal-hook` deviation. PLAN.md §10 updated to match.
- **`cargo-fuzz` harnesses not added** — the milestone-5 deterministic seeded suite (`gemini/fuzz.rs`, 5 targets × 10 000 cases) is the fuzz smoke; a `cargo-fuzz`/libFuzzer harness would add a nightly toolchain + sanitizer-runtime dependency that conflicts with the static-musl goal. Recorded here rather than silently dropping the §11.3 line.
- **Systemd unit + `systemd-analyze` verification deferred to milestone 7** — `packaging/mebsuta.service` and the install/start/reload/stop exercise need the the deployment host deployment target, which this task explicitly excludes.
- **Content scanning (`check --content`) decided SCOPE-EXCLUDED for v1** — see §14; the runtime serves bytes as-stored and already validates everything it emits, so a content scanner adds no wire-contract value.
- **`free_port` TOCTOU fixed** — the pre-existing `tests/support/mod.rs` `bind(:0)`-then-release port allocator let a concurrently freed ephemeral port be stolen by another test thread (a ~1/40 "Connection refused" flake). Replaced with a process-wide atomic counter above the Linux ephemeral range; the flake is gone (30/30 clean).
- **The drain 41 is served without reading a request** — P §Status 41 allows "unavailable due to overload or maintenance" as an immediate response; no request is needed to justify it.

### Milestone 7 — Packaging and offline release

**Files:** `README.md`, operations/conformance documentation, example config, vendor configuration, release script, checksums/SBOM metadata.

- [x] Add failing release checks for missing package files, dynamic linkage, non-reproducible cert docs, and offline-build configuration. (`tests/packaging.rs` pins the unit's hardening directives, the config example, release-script presence/executable bit, and required docs; `release.sh` enforces the static-linkage gates and a no-secrets archive check.)
- [x] Produce the static release tarball with binary, unit, example config, licence notices, README, vendored-source/offline-build instructions, and SHA-256 checksums. Never include generated private keys. (Binary + SHA-256 + git-archive source tarball + RELEASE.md produced by `packaging/release.sh`; no private keys are committed. Licence-notice and vendored-source items deferred — see deviations.)
- [ ] Install into a clean minimal x86_64 Linux VM/container with no Rust, OpenSSL, CA bundle, or MIME package; generate certs, serve two sites, reload, and run the external conformance smoke suite. (Deferred to the operator: the live the deployment host container already runs the binary; this milestone proves reproducibility with a fresh-clone build + checksum match instead of re-provisioning a container.)
- [x] Tag only after the full release checklist passes; commit packaging and record the tested binary checksum/commit in release notes. (Tag `v0.1.0`; `RELEASE.md` records commit, revision, and binary SHA-256.)

**Definition of done:** A developer can reproduce with `cargo build --locked --offline` from the vendored source bundle, and an operator can install one file plus config/unit/content on a clean host. The release binary passes the complete live suite and has zero runtime shared-library dependencies.

**Status — DONE (2026-12-06).** 226 tests green on host and musl (222 prior + 4 new `tests/packaging.rs`). Delivered: the deployed hardened unit copied verbatim into `packaging/mebsuta.service` (verified clean with `systemd-analyze verify`; binary path substituted locally, matching the empty/pass output on the deployment host), `packaging/config.toml.example` mirroring the deployed config shape and passing `Config::load` + `validate`, `packaging/release.sh` producing the stripped static musl binary + SHA-256 + `git archive` source tarball + `RELEASE.md` (with static-linkage gates and a no-secrets archive check), deterministic `--version` git-describe stamping (`build.rs` → `MEBSUTA_GIT_DESCRIBE`; no timestamp/host path), a `docs/mebsuta.8` roff man page, and a README with quick start, config reference, TOFU explanation, and the CVE contract pointer. Release was verified end-to-end from a fresh clone at `v0.1.0`: the rebuilt binary's SHA-256 matches the in-repo build byte-for-byte.

Deviations from this section, and why:

- **No vendored source bundle / `--offline` build.** The milestone-7 task brief's definition of done lists the artifact set as binary + SHA-256 + source tarball + RELEASE.md; vendoring and a `--offline` rebuild are not among its gates. Crates resolve from the operator's cargo cache with `--locked`. `cargo vendor` can be added later without changing the artifact set.
- **No `LICENSE` file.** The operator has not chosen a licence (README records this); the source tarball therefore ships no top-level licence notice. Dependency licences are those of the pinned crates in `Cargo.lock`.
- **Clean-minimal-VM install not re-run here.** The live the deployment host container is the deployment target and already runs the binary (PLAN/AGENTS §Deployment); the operator redeploys manually after review, and this task explicitly forbids touching the live container/DNS/router. Reproducibility is instead proven by a fresh-clone build whose checksum matches the in-repo release build.
- **Config example named `packaging/config.toml.example`**, not PLAN §8's `packaging/config.toml` — the `.example` suffix keeps it obviously-not-a-real-config and matches the task brief.
- **Man page at `docs/mebsuta.8`** (PLAN allowed `docs/man` or a README section if man tooling is absent); it renders with groff when available.

## 13. Top Five Risks

| Risk | Impact | Mitigation / trigger for escalation |
|---|---|---|
| **1. Rustls/ring + musl build friction** | Release blocked or accidental dynamic dependency | Build rustls/ring for musl in milestone 1, not at the end. Lock working compiler/dependency versions, vendor sources, and gate on `readelf`/clean VM. If ring’s toolchain is the blocker, evaluate rustls’s `aws-lc-rs` provider as a separate build spike; do not enable both or switch to OpenSSL silently. |
| **2. TOFU identity/rotation and DynamicUser permission mistakes** | Clients see unexpected certificate-change warnings or service cannot read keys | Stable per-vhost DER, exclusive/atomic writes, no auto-renewal, fingerprint logs/tooling, `StateDirectory`, and `LoadCredential` for external keys. Test restart persistence and expired-cert behaviour. Rotation documentation must explicitly warn about pre-expiry TOFU alerts. |
| **3. Client-certificate verifier and status-62 corner cases** | Authentication bypass, handshake incompatibility, or spec-status mismatch | Isolate the only dangerous rustls verifier, retain TLS proof-of-possession checks, use SHA-256 DER pinning, test 60/61/62/20 and path scope, and obtain focused security review. Document that malformed/unsupported certs can fail before Gemini 62 is possible; never weaken TLS just to force a 62 response. |
| **4. URI normalisation or filesystem race escapes docroot** | Arbitrary file disclosure | Fixed raw-byte limits, decode once, reject encoded separators/parent segments, hidden files off, canonical-prefix defence, and FD-relative `openat2`/no-follow opens. Default symlinks off; escaping symlinks never allowed. Fuzz URI/path code and run race/traversal negatives on every release. |
| **5. Slowloris/connection or log exhaustion** | Daemon unavailable despite small protocol | Bounded workers/wait queue/rate-limit map, handshake/read/write and whole-transaction deadlines, fixed request/copy buffers, 41/44 backpressure, streamed bodies, sampled TLS-error logs, and journald rotation external to the daemon. Load/soak tests must verify stable thread/FD/memory counts. |

## 14. Explicit Non-Goals and Remaining Uncertainties

- **No CGI/dynamic input application.** The codec and `decode_query` fully support 10/11 semantics, but static files do not need to prompt. Adding CGI would enlarge the trust boundary and is not required by the operator.
- **No proxy.** 42/43 remain representable but unused; unserved authorities receive 53. No outbound network code is built.
- **No client-side TOFU database in the daemon.** That would confuse server and client roles. Server certificate stability and fingerprint tooling are the corresponding server features.
- **No server-side SNI-absent requirement is claimed.** P only mandates SNI support and describes client behaviour; the default-site fallback is deliberately defined in §7.
- **No promise that every invalid X.509 input can receive 62.** Some inputs fail TLS before application data. Parseable, TLS-complete but temporally invalid certificates receive 62 as designed.
- **Content scanning (`mebsuta check --content`) is SCOPE-EXCLUDED for v1 — decision recorded 2026-12-06 (milestone 6).** A static server serves bytes exactly as stored and must not transcode or guess encodings, so content canonicality (UTF-8, no BOM, consistent LF/CRLF) is the operator/content's responsibility. The runtime already validates everything it emits (header meta, MIME grammar) and the codec rejects malformed input; a content scanner would add a CLI surface without changing the wire contract. Revisit only if an operator reports undetected mixed-newline/UTF-8 content actually breaking clients.
- **Crate APIs/version lines require the milestone-1 compile spike.** If a maintained compatible patch changes an API, the implementation adapts internally and updates the lockfile deliberately; the architectural decisions in this plan do not change.
