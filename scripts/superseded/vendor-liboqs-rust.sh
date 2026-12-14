#!/usr/bin/env bash
# Recreates E:/tools/liboqs-rust-pr52: liboqs-rust @ 7f4f8a7 with liboqs @ 2966c35
# and exactly slhdsa-c PR #52 applied (DECISIONS.md OI-6). Run from the repo root.
# A short path outside the repo is required: liboqs paths exceed Windows MAX_PATH
# under the workspace. Cargo's [patch] in Cargo.toml points at this directory.
set -euo pipefail
RUST_REV=7f4f8a7217b8c038a4236e106cfbe5268fd82816
LIBOQS_REV=2966c35b3b7691eda295d465b500673377250810
PATCH=patches/liboqs-slhdsa-pr52.diff
PATCH_SHA256=$(sha256sum "$PATCH" | cut -d' ' -f1)
[ "$PATCH_SHA256" = "7d4221217d0f166bddfee6068cfb9d44653628c413c98ac79c5f68015cf86e5a" ] || { echo "unexpected patch hash $PATCH_SHA256"; exit 1; }
DEST=${DEST:-E:/tools/liboqs-rust-pr52}
if [ -e "$DEST" ]; then echo "$DEST exists; remove it first to recreate"; exit 1; fi
git clone --quiet https://github.com/open-quantum-safe/liboqs-rust "$DEST"
git -C "$DEST" checkout --quiet "$RUST_REV"
git -C "$DEST" submodule update --init --quiet oqs-sys/liboqs
[ "$(git -C "$DEST/oqs-sys/liboqs" rev-parse HEAD)" = "$LIBOQS_REV" ] || { echo "liboqs submodule is not $LIBOQS_REV"; exit 1; }
git -C "$DEST/oqs-sys/liboqs" apply --directory=src/sig/slh_dsa/slh_dsa_c "$(pwd)/$PATCH"
sha256sum "$DEST/oqs-sys/liboqs/src/sig/slh_dsa/slh_dsa_c/plat_local.h"
