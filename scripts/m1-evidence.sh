#!/usr/bin/env bash
# Regenerates evidence/m1/* from the current commit (Git Bash, repo root).
# Needs the M1 build environment: see reports/installs.md (CARGO_HOME,
# CARGO_TARGET_DIR, NASM, LIBCLANG_PATH, PROCESSOR_ARCHITECTURE) and
# E:/tools/liboqs-rust-pr52 from scripts/vendor-liboqs-rust.sh.
set -uo pipefail
export CMAKE_BUILD_PARALLEL_LEVEL=4 NUM_JOBS=4 CARGO_BUILD_JOBS=4
E=evidence/m1
mkdir -p "$E"
COMMIT=$(git rev-parse HEAD)
[ -z "$(git status --porcelain -- crates Cargo.toml Cargo.lock patches tests)" ] || { echo "uncommitted code changes; commit first"; exit 1; }
header() {
  echo "# $1"
  echo "# code commit: $COMMIT"
  echo "# date: $(date -Iseconds)"
  echo "# machine: Windows 11 Pro 10.0.26300, x86-64, 16 logical CPUs; $(rustc -V); MSVC cl 19.52.37032; CMake $(cmake --version | head -1 | cut -d' ' -f3)"
  echo "# caps: CMAKE_BUILD_PARALLEL_LEVEL=$CMAKE_BUILD_PARALLEL_LEVEL NUM_JOBS=$NUM_JOBS cargo -j 4; tests --test-threads=4"
  echo "# command: $2"
  echo
}

# 1. Clean FIPS build of aws-lc-fips-sys (full -vv log)
cargo clean --release -p aws-lc-fips-sys >/dev/null 2>&1
CMD="cargo build --release -j 4 -p pqmax-kat -vv"
{ header "aws-lc-rs 1.20.0 feature fips: clean build of aws-lc-fips-sys 0.14.5 on Windows MSVC" "$CMD"; $CMD 2>&1; echo "exit status: $?"; } > "$E/build-awslc-fips.log"

# 2. Every test in pqmax-kat, KAT result lines included
CMD="cargo test --release -j 4 -p pqmax-kat -- --test-threads=4 --nocapture"
{ header "pqmax-kat: KATs, API probe and cross-checks" "$CMD"; $CMD 2>&1 | grep -v -E '^\s+(Compiling|Fresh|Running|Finished)|^warning: linker|LNK4098|linker_messages|^\s*\|?\s*$|^\s+= note'; echo "exit status: ${PIPESTATUS[0]}"; } > "$E/kat-results.txt"

# 3. Dependency tree, feature set, unsafe and network checks
{
  header "Dependency tree of pqmax-kat (which crate provides each primitive)" "cargo tree -p pqmax-kat -e normal,build,dev; cargo tree -p pqmax-kat -i aws-lc-fips-sys -e features"
  cargo tree -p pqmax-kat -e normal,build,dev 2>&1
  echo; echo "## aws-lc-fips-sys: one build, reached only through aws-lc-rs (features shown)"
  cargo tree -p pqmax-kat -i aws-lc-fips-sys -e features 2>&1
  echo; echo "## aws-lc-sys (non-FIPS) present?"; cargo tree -p pqmax-kat -i aws-lc-sys 2>&1 | head -3
  echo; echo "## network crates (reqwest, hyper, ureq, curl, tokio, async-std, mio, socket2, native-tls, rustls, url, h2, isahc, surf)"
  cargo tree -p pqmax-kat -e normal,build,dev --prefix none 2>/dev/null | sed 's/ (.*//' | sort -u | grep -E -i '^(reqwest|hyper|ureq|curl|tokio|async-std|mio|socket2|native-tls|rustls|url|h2|isahc|surf) ' || echo "none found"
  echo; echo "## unsafe in our crate (crates/pqmax-kat)"
  grep -rn 'forbid(unsafe_code)' crates/pqmax-kat
  echo "unsafe occurrences outside the forbid attribute:"; grep -rn -w 'unsafe' crates/pqmax-kat | grep -v 'forbid(unsafe_code)' | grep -v '^\S*:\s*//' || echo "none"
} > "$E/cargo-tree.txt"

# 4. SLH-DSA MSVC branch check (OI-6)
{ header "slhdsa-c plat_local.h: rev8_be32 as compiled by MSVC, patched (OI-6) vs unpatched" "bash scripts/slhdsa-check/run.sh"; bash scripts/slhdsa-check/run.sh 2>&1; } > "$E/slhdsa-msvc-branch-check.txt"
echo "evidence written for $COMMIT"
