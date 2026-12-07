# AGENTS.md — Mebsuta (Gemini protocol server)

Guidance for any agent or developer working in this repository. Read with
`PLAN.md` (the authoritative build plan); this file governs *how we work*, the
plan governs *what we build*. Site-specific deployment details live in a
local, git-ignored file (`DEPLOYMENT.local.md`) — if it is present, read it
too and never commit its contents.

## Project

Mebsuta is a Gemini Protocol server: one static Rust binary, no runtime
dependencies, per-vhost TOML config, hardened systemd deployment. Named for
ε Geminorum (the constellation the Gemini space program took its name from).
`mebsuta` is the binary name everywhere: repo, crate, unit (`mebsuta.service`),
config (`/etc/mebsuta/config.toml`), man page.

## Standing decisions — do not relitigate

These were decided deliberately; if you believe one is wrong, surface the
argument to the maintainer instead of changing course in code:

1. **rustls + ring for TLS; rcgen for certificate generation.** No OpenSSL
   (runtime or build), no hand-rolled TLS, no hand-rolled DER/ASN.1 encoding.
   Rationale: PLAN.md §4.1.
2. **Static musl binary** (`x86_64-unknown-linux-musl`). "No dependencies"
   means: no shared libraries, no OpenSSL, no CA bundle, no `/etc/mime.types`,
   no external cert tooling at runtime. Config, docroots and cert state are
   operator-supplied files, not dependencies.
3. **std threads, not async.** No tokio, no async runtime. Blocking I/O with
   bounded workers, deadlines and backpressure per PLAN.md §Concurrency.
4. **Dependency versions are pinned** in `Cargo.lock` and committed. Version
   lines in PLAN.md are starting points, not licence to update silently.

## Maintenance contract — the update/CVE requirement

Because the crypto (ring) and TLS (rustls) are **statically linked**, distro
patching does not protect this binary. Whoever operates a deployment owns CVE
response for it. Therefore, standing requirements:

- **Advisory watch**: rustls and ring CVEs are checked on a fixed cadence (tie
  it to your existing housekeeping routine). Sources: the rustls and ring
  GitHub advisories / RustSec database.
- **Rebuild-and-redeploy is the patch mechanism**: when an advisory lands in
  rustls, ring, rcgen, or the toolchain, bump the pinned version in
  `Cargo.lock`, rebuild the static binary, and redeploy. This is a deliberate,
  logged change — never a silent `cargo update`.
- **Record every crypto-dependency change** in the commit message with the
  advisory reference (e.g. `deps: ring 0.17.x → 0.17.y (RUSTSEC-YYYY-NNNN)`).
- **Post-update checks** on a deployment mean exactly: advisory check →
  rebuild → re-run the conformance test suite → redeploy → confirm the running
  unit picked up the new binary (`systemctl restart mebsuta` + version in
  logs).

## Working conventions

- **Git**: one commit per logical change; the working tree never ships
  uncommitted (dirty-tree = no deploy). Commit messages cite spec sections for
  conformance work (e.g. `spec: reject >1024-byte request lines (P
  §Requests)`).
- **Spec citations**: conformance code and tests reference the spec section
  they implement (P = preamble, R = requests, S = responses, C = client certs,
  BP = best practices, per PLAN.md §1). If a requirement isn't in PLAN.md §1's
  inventory, raise it — don't silently implement beyond the plan.
- **Security-critical surfaces** (request parsing, percent-decoding, path
  canonicalisation, header byte construction, vhost/SNI selection): closed
  enums, byte-level validation, fail-closed. These get unit tests including
  negative cases *in the same change* as the code.
- **No scope creep**: no CGI, no dynamic content, no HTTP layer, no Titan,
  no directory listings (PLAN.md §Non-goals). The Pollux overlap was reviewed
  against this project's full-spec goal; we build the full spec, not a subset.
- **Testing**: every milestone's definition of done includes its test matrix
  (PLAN.md §10). Integration tests run against the built binary, not mocks.
- **musl build**: `cargo build --release --target x86_64-unknown-linux-musl`.
  ring's asm needs a C toolchain at build time (`musl-tools` on Debian).
  The build spike (milestone 1) proves this works before anything else.
- **Anonymity**: the project is published under a project identity. Do not add
  personal names, home networks, internal hostnames, private addresses, or
  self-identifying paths to any tracked file, commit message, or release
  artifact.

## Environment notes

- Any Linux box with Rust (stable) + `musl-tools` can build the release:
  `apt install musl-tools` and `rustup target add
  x86_64-unknown-linux-musl` are the expected setup steps if missing.
- Verification tooling: `systemd-analyze verify` (unit files), `openssl
  s_client` (scripted integration tests — OpenSSL as a *test tool* is fine;
  it is only banned as a runtime/build dependency of the binary).

## Status

Milestones and current phase: see PLAN.md §11. Update the checklist there as
milestones complete; keep this file for governance, not progress.
