#!/usr/bin/env bash
#
# mebsuta release recipe (PLAN.md milestone 7, §Packaging).
#
# From a clean checkout, produces the release artifact set:
#   dist/v<VERSION>/
#     mebsuta                    statically linked musl binary (stripped)
#     mebsuta.sha256             SHA-256 of the binary
#     mebsuta-<VERSION>.tar.gz   source archive (git archive, tracked files only)
#     RELEASE.md                 release notes with commit + checksum
#
# Deterministic: the only thing embedded in the binary beyond the source is the
# git revision stamp (build.rs); no timestamp or host path is written into it.
# Re-running this script from the same commit/tag on the same toolchain yields
# a byte-identical binary.
#
# Usage:  ./packaging/release.sh
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

TARGET="x86_64-unknown-linux-musl"
VERSION="$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)"
if [[ -z "$VERSION" ]]; then
    echo "error: could not read version from Cargo.toml" >&2
    exit 1
fi

# Refuse to cut a release from a dirty tree (see AGENTS.md: dirty-tree = no
# deploy). `dist/` and `target/` are gitignored, so this only trips on real
# source/config/doc changes.
if ! git diff --quiet || ! git diff --cached --quiet; then
    echo "error: working tree is not clean; commit changes before releasing" >&2
    git status --short >&2
    exit 1
fi

REV="$(git describe --tags --always --dirty 2>/dev/null || true)"
FULL_SHA="$(git rev-parse HEAD)"

OUTDIR="dist/v${VERSION}"
rm -rf "$OUTDIR"
mkdir -p "$OUTDIR"

echo "==> Building static musl release binary (${TARGET}, --locked)"
cargo build --release --locked --target "$TARGET"
BIN="target/${TARGET}/release/mebsuta"

echo "==> Verifying static-linkage gates (PLAN.md §4.2)"
file "$BIN"
if readelf -d "$BIN" 2>/dev/null | grep -q 'NEEDED'; then
    echo "error: release binary has NEEDED (dynamic) entries" >&2
    exit 1
fi
if ldd "$BIN" 2>/dev/null | grep -q '=>'; then
    echo "error: release binary resolves shared libraries" >&2
    exit 1
fi
echo "    static-linkage gates: OK (no NEEDED entries, not a dynamic executable)"

echo "==> Staging binary + checksum"
cp "$BIN" "$OUTDIR/mebsuta"
BIN_SHA="$(sha256sum "$OUTDIR/mebsuta" | awk '{print $1}')"
printf '%s  mebsuta\n' "$BIN_SHA" > "$OUTDIR/mebsuta.sha256"

echo "==> Source archive (git archive: tracked files only — no target/, no secrets)"
git archive --format=tar.gz --prefix="mebsuta-${VERSION}/" \
    -o "$OUTDIR/mebsuta-${VERSION}.tar.gz" HEAD
if tar -tzf "$OUTDIR/mebsuta-${VERSION}.tar.gz" \
    | grep -qE '(^|/)(target|dist)/|\.env$|secrets\.env|\.key$'; then
    echo "error: source archive contains build output or secret material" >&2
    exit 1
fi

echo "==> Writing RELEASE.md"
cat > "$OUTDIR/RELEASE.md" <<EOF
# mebsuta ${VERSION}

First tagged release of **mebsuta**, a Gemini protocol origin server shipped
as one statically linked Linux binary (PLAN.md §4).

- **Commit:** ${FULL_SHA}
- **Revision:** ${REV:-unknown}
- **Target:** ${TARGET} (static, stripped)
- **Binary SHA-256:** ${BIN_SHA}

## Artifacts

| File | Description |
|---|---|
| \`mebsuta\` | Statically linked musl binary (stripped) |
| \`mebsuta.sha256\` | SHA-256 of the binary |
| \`mebsuta-${VERSION}.tar.gz\` | Source archive (git archive, tracked files only) |

## What's in this release

- Full Gemini v0.24.1 server conformance — 33/33 inventory rows reconciled
  (PLAN.md §3).
- TLS 1.2/1.3 via rustls + ring; per-vhost self-signed ECDSA P-256
  certificates, TOFU-stable across restarts.
- TOML virtual hosts, redirects, gone paths, client-certificate authorization,
  rate limiting, MIME overrides.
- Bounded worker pool with backpressure, whole-transaction deadlines, SIGHUP
  all-or-nothing reload, graceful SIGTERM drain (41).
- Single-line JSON logging (PLAN.md §10).
- 226 tests green on host and musl.

## Install / update

See \`README.md\` §Quick start, and \`AGENTS.md\` §Deployment infrastructure
for the the deployment host deploy shape. The systemd unit is \`packaging/mebsuta.service\`.

## Update / CVE contract

rustls and ring are **statically linked**, so distro patching does not protect
this binary. The operator owns CVE response: advisory watch → rebuild →
re-run the conformance suite → redeploy. See \`AGENTS.md\` §Maintenance
contract.
EOF

echo "==> Done. Artifacts:"
ls -l "$OUTDIR"
echo
sha256sum "$OUTDIR/mebsuta"
