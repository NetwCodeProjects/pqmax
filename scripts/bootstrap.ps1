<#
.SYNOPSIS
  Prepares this pqmax checkout for `cargo build` / `cargo test` on Windows.

.DESCRIPTION
  Dot-source it so the session environment sticks:

      . .\scripts\bootstrap.ps1
      . .\scripts\bootstrap.ps1 -VendorPath E:\tools\lr-fresh -TargetDir E:\tools\pqt-fresh

  It does four things and stops with an actionable error at the first problem:
    1. Vendors liboqs-rust 7f4f8a7 + liboqs 2966c35 + slhdsa-c PR #52 into -VendorPath
       (DECISIONS.md OI-6). An existing tree is reused only if its commit IDs and the
       patched file hash match; otherwise the script fails. It never deletes or
       overwrites anything.
    2. Checks NASM, libclang and cargo.
    3. Sets the session environment (PATH += NASM, LIBCLANG_PATH, PROCESSOR_ARCHITECTURE,
       CARGO_HOME, CARGO_TARGET_DIR, build caps).
    4. Writes .cargo/config.toml (machine-specific, gitignored): the liboqs [patch],
       the target directory and the build-script environment.

  Paths are short on purpose: liboqs and the AWS-LC CMake build exceed MAX_PATH
  under long directories.
#>
[CmdletBinding()]
param(
    [string]$VendorPath = 'E:\tools\liboqs-rust-pr52',
    [string]$TargetDir = 'E:\tools\pqmax-target-mt',
    [string]$CargoHome = 'E:\tools\cargo-home',
    [string]$NasmDir = 'E:\tools\nasm\nasm-3.02',
    [string]$LibclangDir = 'E:\tools\llvm\clang+llvm-23.1.7-x86_64-pc-windows-msvc\bin'
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$RustRev      = '7f4f8a7217b8c038a4236e106cfbe5268fd82816'
$OqsRev       = '2966c35b3b7691eda295d465b500673377250810'
$PatchSha     = '7d4221217d0f166bddfee6068cfb9d44653628c413c98ac79c5f68015cf86e5a'
$UnpatchedSha = 'ecf0489257d61907bc61a5138d528339d22674b197455727ad993a43ffeceaf4'
$PatchedSha   = 'affe337c8e750a208081ba14d518e63a4ba5c595b5c73d781c0a1261c0eefa8a'
$PlatRel      = 'src/sig/slh_dsa/slh_dsa_c/plat_local.h'
$Repo         = Split-Path -Parent $PSScriptRoot

function Stop-Bootstrap([string]$What, [string]$Remedy) {
    throw "bootstrap: $What`n  Remedy: $Remedy"
}
function Get-Sha256([string]$Path) { (Get-FileHash -Algorithm SHA256 -LiteralPath $Path).Hash.ToLowerInvariant() }
function Invoke-Git {
    $out = & git @args 2>&1
    if ($LASTEXITCODE -ne 0) { Stop-Bootstrap "git $($args -join ' ') failed: $out" 'Check network access to github.com and the path, then rerun.' }
    $out
}

# --- 0. workspace drive ---------------------------------------------------------
foreach ($p in @($VendorPath, $TargetDir, $CargoHome)) {
    $root = [System.IO.Path]::GetPathRoot([System.IO.Path]::GetFullPath($p))
    if (-not (Test-Path -LiteralPath $root)) { Stop-Bootstrap "drive $root for $p is unavailable" 'Mount E: or pass another path.' }
    if ($root -like 'C:*') { Stop-Bootstrap "$p is on C:" 'Project state belongs on E:. Pass an E: path.' }
}

# --- 1. vendored liboqs-rust --------------------------------------------------------
$patch = Join-Path $Repo 'patches\liboqs-slhdsa-pr52.diff'
if (-not (Test-Path -LiteralPath $patch)) { Stop-Bootstrap "missing $patch" 'Run from a complete pqmax checkout.' }
if ((Get-Sha256 $patch) -ne $PatchSha) { Stop-Bootstrap "patches\liboqs-slhdsa-pr52.diff does not have SHA-256 $PatchSha" 'Restore it from git (it must be byte-identical to slhdsa-c PR #52).' }

$liboqs = Join-Path $VendorPath 'oqs-sys\liboqs'
$plat = Join-Path $liboqs $PlatRel
$existing = (Test-Path -LiteralPath $VendorPath) -and @(Get-ChildItem -LiteralPath $VendorPath -Force).Count -gt 0
if ($existing) {
    $problems = @()
    if (-not (Test-Path -LiteralPath (Join-Path $VendorPath '.git'))) { $problems += 'not a git checkout' }
    else {
        $head = (& git -C $VendorPath rev-parse HEAD 2>$null)
        if ($head -ne $RustRev) { $problems += "liboqs-rust HEAD is '$head', expected $RustRev" }
        $sub = (& git -C $liboqs rev-parse HEAD 2>$null)
        if ($sub -ne $OqsRev) { $problems += "liboqs HEAD is '$sub', expected $OqsRev" }
        if (-not (Test-Path -LiteralPath $plat)) { $problems += "missing $PlatRel" }
        elseif ((Get-Sha256 $plat) -ne $PatchedSha) { $problems += "$PlatRel SHA-256 is $(Get-Sha256 $plat), expected patched $PatchedSha" }
        $dirty = @(& git -C $liboqs status --porcelain 2>$null | Where-Object { $_ -notmatch [regex]::Escape($PlatRel) })
        if ($dirty.Count -gt 0) { $problems += "liboqs has other local changes: $($dirty -join '; ')" }
    }
    if ($problems.Count -gt 0) {
        Stop-Bootstrap ("$VendorPath exists but is not the expected tree: " + ($problems -join '; ') + '. Nothing was changed.') `
            'Pass -VendorPath with a new or empty directory, or inspect that tree yourself. The script never deletes it.'
    }
    $vendorMode = 'reused (commit IDs and patched hash verified)'
} else {
    New-Item -ItemType Directory -Force -Path $VendorPath | Out-Null
    Invoke-Git clone --quiet https://github.com/open-quantum-safe/liboqs-rust $VendorPath | Out-Null
    Invoke-Git -C $VendorPath checkout --quiet $RustRev | Out-Null
    Invoke-Git -C $VendorPath submodule update --init --quiet oqs-sys/liboqs | Out-Null
    if ((& git -C $liboqs rev-parse HEAD) -ne $OqsRev) { Stop-Bootstrap "liboqs submodule is not $OqsRev" 'Inspect the clone; the upstream pin may have moved.' }
    if ((Get-Sha256 $plat) -ne $UnpatchedSha) { Stop-Bootstrap "$PlatRel is not the expected pre-image" 'Inspect the clone before patching.' }
    Invoke-Git -C $liboqs apply --directory=src/sig/slh_dsa/slh_dsa_c $patch | Out-Null
    if ((Get-Sha256 $plat) -ne $PatchedSha) { Stop-Bootstrap "patched $PlatRel has an unexpected hash" 'Inspect the tree; do not build from it.' }
    $vendorMode = 'fresh clone, PR #52 applied and verified'
}

# --- 2. tools -------------------------------------------------------------------------------------------
if (-not (Test-Path -LiteralPath (Join-Path $NasmDir 'nasm.exe'))) { Stop-Bootstrap "nasm.exe not found in $NasmDir" 'Install NASM 3.02 there (reports/installs.md) or pass -NasmDir.' }
if (-not (Test-Path -LiteralPath (Join-Path $LibclangDir 'libclang.dll'))) { Stop-Bootstrap "libclang.dll not found in $LibclangDir" 'Install LLVM 23.1.7 there (reports/installs.md) or pass -LibclangDir.' }
if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) { Stop-Bootstrap 'cargo is not on PATH' 'Install Rust 1.100 with rustup.' }
New-Item -ItemType Directory -Force -Path $CargoHome, $TargetDir | Out-Null

# --- 3. session environment -------------------------------------------------------------------------
if (($env:PATH -split ';') -notcontains $NasmDir) { $env:PATH = "$NasmDir;$env:PATH" }
$env:LIBCLANG_PATH = $LibclangDir
$env:PROCESSOR_ARCHITECTURE = 'AMD64'
$env:CARGO_HOME = $CargoHome
$env:CARGO_TARGET_DIR = $TargetDir
$env:CMAKE_BUILD_PARALLEL_LEVEL = '4'
$env:NUM_JOBS = '4'
$env:CARGO_BUILD_JOBS = '4'

# --- 4. .cargo/config.toml (generated, gitignored) ----------------------------------------
function Toml([string]$s) { '"' + ($s -replace '\\', '/') + '"' }
$cfgDir = Join-Path $Repo '.cargo'
New-Item -ItemType Directory -Force -Path $cfgDir | Out-Null
$cfg = @"
# Generated by scripts/bootstrap.ps1 for this machine. Do not commit.
[patch."https://github.com/open-quantum-safe/liboqs-rust"]
oqs = { path = $(Toml (Join-Path $VendorPath 'oqs')) }

[build]
target-dir = $(Toml $TargetDir)
jobs = 4

# OI-7: one C runtime for the whole binary. liboqs hard-codes /MT for MSVC
# (.CMake/compiler_opts.cmake); with crt-static, Rust links libcmt and
# aws-lc-fips-sys builds AWS-LC with CMAKE_MSVC_RUNTIME_LIBRARY=MultiThreaded,
# so every object uses the static CRT and LNK4098 disappears.
[target.x86_64-pc-windows-msvc]
rustflags = ["-C", "target-feature=+crt-static"]

[env]
PQMAX_VENDOR_PATH = $(Toml $VendorPath)
LIBCLANG_PATH = $(Toml $LibclangDir)
PROCESSOR_ARCHITECTURE = "AMD64"
CMAKE_BUILD_PARALLEL_LEVEL = "4"
NUM_JOBS = "4"
"@
Set-Content -LiteralPath (Join-Path $cfgDir 'config.toml') -Value $cfg -Encoding utf8NoBOM

Write-Host ('{0,-12}{1}' -f 'pqmax', $Repo)
Write-Host ('{0,-12}{1}' -f 'liboqs', "$VendorPath  [$vendorMode]")
Write-Host ('{0,-12}{1}' -f 'target', $TargetDir)
Write-Host ('{0,-12}{1}' -f 'config', (Join-Path $cfgDir 'config.toml'))
Write-Host ''
Write-Host ('{0,-12}{1}' -f 'Test', 'cargo test --release -j 4 -- --test-threads=4')
