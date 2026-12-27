#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Builds the macOS and Linux release binaries on this computer (a Mac) into
# dist/, adds the Windows one built on a PC by scripts/release.ps1 (put it
# in dist-windows/), and with --publish creates the GitHub release
# v<version> from them.
#
# Needs: rustup, zig and cargo-zigbuild (for the Linux builds), and for
# --publish the gh CLI, signed in. See docs/build.md.
set -euo pipefail
cd "$(dirname "$0")/.."

publish=no
[ "${1:-}" = --publish ] && publish=yes

tag="v$(grep -m1 '^version' Cargo.toml | cut -d'"' -f2)"
if [ -n "$(git status --porcelain --untracked-files=no)" ]; then
  echo "uncommitted changes: commit first, so the binaries name a real commit" >&2
  exit 1
fi

# target, cargo subcommand, built file, release file
builds="
aarch64-apple-darwin        build    cablecopy     cablecopy-darwin-arm64
x86_64-apple-darwin         build    cablecopy     cablecopy-darwin-amd64
x86_64-unknown-linux-musl   zigbuild cablecopy     cablecopy-linux-amd64
aarch64-unknown-linux-musl  zigbuild cablecopy     cablecopy-linux-arm64
"
# CABLECOPY_BUILDS replaces the list (same four columns), for trying the
# script on another system.
builds="${CABLECOPY_BUILDS:-$builds}"

# Keep this computer's folder names out of the binaries: panic messages and
# debug info carry source paths otherwise.
cargo_home="${CARGO_HOME:-$HOME/.cargo}"
rustup_home="${RUSTUP_HOME:-$HOME/.rustup}"
export RUSTFLAGS="${RUSTFLAGS:-} --remap-path-prefix=$PWD=/cablecopy --remap-path-prefix=$cargo_home=/cargo --remap-path-prefix=$rustup_home=/rustup --remap-path-prefix=$HOME=/home"
export CARGO_INCREMENTAL=0

rm -rf dist
mkdir dist
echo "$builds" | while read -r target sub bin asset; do
  [ -n "$target" ] || continue
  echo "== $asset ($target)"
  rustup target add "$target" >/dev/null
  cargo "$sub" --release --locked --target "$target"
  cp "target/$target/release/$bin" "dist/$asset"
done

win=dist-windows/cablecopy-windows-amd64.exe
if [ -f "$win" ]; then
  cp "$win" dist/
  echo "== cablecopy-windows-amd64.exe (from dist-windows/)"
elif [ "$publish" = yes ]; then
  echo "no $win: build it on the PC with scripts\\release.ps1 and copy it here" >&2
  exit 1
fi

# Refuse to go on if a binary still names this user or home folder.
for f in dist/cablecopy-*; do
  for word in "$HOME" "$(id -un)" "$(hostname)"; do
    [ "$word" != root ] || continue
    # The project's public address may hold the same name as the user's.
    if [ ${#word} -ge 3 ] && LC_ALL=C sed 's|github\.com/[A-Za-z0-9_-]*/cablecopy||g' "$f" |
      LC_ALL=C grep -a -c -F -- "$word" >/dev/null; then
      echo "$f contains \"$word\": not publishing" >&2
      exit 1
    fi
  done
done

(cd dist && shasum -a 256 cablecopy-* > SHA256SUMS && cat SHA256SUMS)
echo "built $tag from $(git rev-parse --short=10 HEAD) into dist/"

[ "$publish" = yes ] || { echo "run again with --publish to create the GitHub release"; exit 0; }

if [ "$(git rev-parse HEAD)" != "$(git rev-parse '@{u}')" ]; then
  echo "this commit is not pushed: push it first" >&2
  exit 1
fi
awk -v t="## $tag" '$0==t{f=1;next} /^## /{f=0} f' CHANGELOG.md > dist/notes.md
cat scripts/release-notes.md >> dist/notes.md
(cd dist && gh release create "$tag" --target "$(git rev-parse HEAD)" \
  --title "cablecopy $tag (proof of concept)" --notes-file notes.md cablecopy-* SHA256SUMS)
