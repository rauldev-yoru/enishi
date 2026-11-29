#!/bin/sh
# enishi installer for Linux (x86_64).
#   curl -fsSL https://raw.githubusercontent.com/rauldev-yoru/enishi/main/install.sh | sh
# Env: ENISHI_VERSION=v0.1.0 to pin a release (default: newest, pre-releases included).
#      Extra args are passed to `enishi install` (e.g. `| sh -s -- --no-start`).
# Trust: the release asset is checked against SHA256SUMS (transport integrity) and its
# minisign signature `<asset>.minisig` (release key below, also compiled into enishi).
# With `minisign` installed this script verifies the signature itself; `enishi install`
# then re-checks it (key + file name + version binding). Bootstrap limit: without
# `minisign`, trust in this first download rests on GitHub + TLS; every later
# `enishi update` verifies signatures with the compiled-in key.
set -eu

REPO="rauldev-yoru/enishi"
ASSET="enishi-x86_64-unknown-linux-gnu"
PUBKEY="RWQuJJSeRb5Gq8KjiXLc45qe1mo2fGgjTDJNcZj0yHBBZ0EdmvvG/tcH"

say() { printf 'enishi-install: %s\n' "$*" >&2; }
die() { say "error: $*"; exit 1; }

[ "$(uname -s)" = "Linux" ] || die "this script is for Linux; on Windows use install.ps1"
case "$(uname -m)" in x86_64|amd64) ;; *) die "unsupported architecture $(uname -m) (only x86_64 for now)";; esac
command -v curl >/dev/null || die "curl is required"
command -v sha256sum >/dev/null || die "sha256sum is required"

tag="${ENISHI_VERSION:-}"
if [ -z "$tag" ]; then
  tag=$(curl -fsSL "https://api.github.com/repos/$REPO/releases?per_page=1" \
    | sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p' | head -n1)
  [ -n "$tag" ] || die "could not find a release of $REPO"
fi
base="https://github.com/$REPO/releases/download/$tag"
say "installing enishi $tag"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT INT TERM
cd "$tmp"
curl -fsSL -o "$ASSET" "$base/$ASSET" || die "download failed: $base/$ASSET"
curl -fsSL -o SHA256SUMS "$base/SHA256SUMS" || die "download failed: $base/SHA256SUMS"
grep " $ASSET\$" SHA256SUMS | sha256sum -c - >/dev/null 2>&1 || die "checksum mismatch for $ASSET"
say "checksum ok"
if curl -fsSL -o "$ASSET.minisig" "$base/$ASSET.minisig"; then
  if command -v minisign >/dev/null; then
    minisign -Vqm "$ASSET" -P "$PUBKEY" || die "invalid release signature for $ASSET"
    say "signature ok (minisign)"
  else
    say "signature downloaded; enishi install verifies it (install minisign to check it here too)"
  fi
elif [ -n "${ENISHI_VERSION:-}" ]; then
  say "warning: $tag has no signature (releases before v0.1.3 were unsigned)"
else
  die "no signature for $ASSET in $tag"
fi
chmod +x "$ASSET"
# `curl | sh` makes stdin the script pipe: give install the terminal so it can ask about
# the firewall (it only prints the sudo command when there is no terminal).
if [ -t 1 ] && (: </dev/tty) 2>/dev/null; then
  ./"$ASSET" install "$@" </dev/tty
else
  ./"$ASSET" install "$@"
fi
