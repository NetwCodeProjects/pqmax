#!/usr/bin/env bash
# Shows which rev8_be32 definition MSVC compiles from slhdsa-c plat_local.h, for
# the patched tree (OI-6) and, if present, the unpatched cargo checkout.
# Usage: bash scripts/slhdsa-check/run.sh   (from the repo root, Git Bash)
set -uo pipefail
MS='E:\VisualStudio\18\Community\VC\Tools\MSVC\14.52.37025'
SDK='C:\Program Files (x86)\Windows Kits\10\Include\10.0.26100.0'
export INCLUDE="$MS\include;$SDK\ucrt;$SDK\um;$SDK\shared"
CL="$MS\bin\Hostx64\x64\cl.exe"
cd "$(dirname "$0")"
check() {
  echo "== $1: $2"
  MSYS_NO_PATHCONV=1 "$CL" /nologo /Zs /I "$2" check.c 2>&1 | grep -v '^check.c$'
  pre=$(MSYS_NO_PATHCONV=1 "$CL" /nologo /EP /I "$2" check.c 2>/dev/null)
  if grep -q 'uint32_t rev8_be32(uint32_t x)' <<<"$pre"; then
    echo "   rev8_be32: compiled as a function:"; grep -A3 'uint32_t rev8_be32(uint32_t x)' <<<"$pre" | sed -n '3,4p'
  else
    echo "   rev8_be32: no function compiled; identity macro (no byte swap)"
  fi
  echo "   probe body: $(grep 'probe(' <<<"$pre")"
  grep -n 'define rev8_be32' "$2/plat_local.h" | sed 's/^/   source: /'
}
check patched 'E:\tools\liboqs-rust-pr52\oqs-sys\liboqs\src\sig\slh_dsa\slh_dsa_c'
U=$(ls -d /e/tools/cargo-home/git/checkouts/liboqs-rust-*/7f4f8a7/oqs-sys/liboqs/src/sig/slh_dsa/slh_dsa_c 2>/dev/null | head -1)
[ -n "$U" ] && check unpatched "$(cygpath -w "$U")"
