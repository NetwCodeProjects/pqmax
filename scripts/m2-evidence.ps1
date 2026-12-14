# Regenerates the M2 evidence files from the current commit (repo root, pwsh):
#   . ./scripts/bootstrap.ps1; ./scripts/m2-evidence.ps1
# Writes evidence/m2/test-results.txt (every test in the workspace), lint.txt
# (fmt and clippy for the shipped crates) and cargo-tree.txt. Runs at
# below-normal priority (child processes inherit it), cargo -j 4, one test
# thread per binary (the tamper suite uses 4 threads itself). Refuses to
# overwrite existing evidence files and refuses uncommitted code changes.
$ErrorActionPreference = 'Stop'
if ($env:PROCESSOR_ARCHITECTURE -ne 'AMD64' -or -not $env:CARGO_TARGET_DIR) {
    throw "m2-evidence: run '. ./scripts/bootstrap.ps1' in this session first."
}
$E = 'evidence/m2'
$files = @('test-results.txt', 'lint.txt', 'cargo-tree.txt') | ForEach-Object { Join-Path $E $_ }
foreach ($f in $files) { if (Test-Path -LiteralPath $f) { throw "m2-evidence: $f exists; move it away first (this script never overwrites)." } }
$dirty = git status --porcelain -- crates Cargo.toml Cargo.lock patches tests scripts
if ($dirty) { throw "m2-evidence: uncommitted code changes; commit first:`n$($dirty -join "`n")" }
New-Item -ItemType Directory -Force -Path $E | Out-Null
[System.Diagnostics.Process]::GetCurrentProcess().PriorityClass = 'BelowNormal'
# cargo and the tests write UTF-8; without this PowerShell decodes them as the
# console code page and '§' becomes '┬º' in the evidence files (fixed in M3).
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$commit = git rev-parse HEAD
$cmake = ((cmake --version) | Select-Object -First 1) -replace 'cmake version ', ''
function Header([string]$title, [string]$cmd, [string]$caps) {
    "# $title"
    "# code commit: $commit"
    "# date: $((Get-Date).ToString('yyyy-MM-ddTHH:mm:sszzz'))"
    "# machine: Windows 11 Pro 10.0.26300, x86-64, 16 logical CPUs; $(rustc -V); MSVC cl 19.52.37032; CMake $cmake"
    "# caps: $caps; process priority BelowNormal (inherited by cargo, rustc and the test binaries)"
    "# command: $cmd"
    ''
}
$noise = '^\s+(Compiling|Fresh|Finished|Blocking)|^warning: linker stdout|LNK4098|linker_messages|^\s+= note|^\s*\|?\s*$|^warning: `pqmax-kat`'

# 1. Every test in the workspace (pqmax-core, pqmax-cli, pqmax-kat).
$cmd = 'cargo test --release -j 4 --workspace -- --test-threads=1 --nocapture'
$t0 = Get-Date
$out = & { Header 'pqmax M2: every test in the workspace (Standard round trips, tamper suite, golden files, CLI, M1 KATs, Wycheproof, ML-DSA-87 cross-check)' $cmd 'CMAKE_BUILD_PARALLEL_LEVEL=4 NUM_JOBS=4 cargo -j 4; --test-threads=1 (the tamper suite runs 4 worker threads itself)'
    cargo test --release -j 4 --workspace -- --test-threads=1 --nocapture 2>&1 | ForEach-Object { "$_" } | Where-Object { $_ -notmatch $noise }
    $code = $LASTEXITCODE
    ''
    "wall time: $([int]((Get-Date) - $t0).TotalSeconds) s (measured)"
    "exit status: $code" }
$out | Set-Content -LiteralPath $files[0] -Encoding utf8
$testExit = [int](($out | Select-Object -Last 1) -replace 'exit status: ', '')

# 2. fmt and clippy for the shipped crates.
& { Header 'pqmax M2: rustfmt and clippy for the shipped crates' 'cargo fmt --check -p pqmax-core -p pqmax-cli; cargo clippy --release -j 4 -p pqmax-core -p pqmax-cli --all-targets -- -D warnings' 'cargo -j 4'
    '## cargo fmt --check -p pqmax-core -p pqmax-cli'
    cargo fmt --check -p pqmax-core -p pqmax-cli 2>&1 | ForEach-Object { "$_" }
    "exit status: $LASTEXITCODE"
    ''
    '## cargo clippy --release -j 4 -p pqmax-core -p pqmax-cli --all-targets -- -D warnings'
    cargo clippy --release -j 4 -p pqmax-core -p pqmax-cli --all-targets -- -D warnings 2>&1 | ForEach-Object { "$_" } | Where-Object { $_ -notmatch '^\s+(Checking|Compiling|Fresh)' }
    "exit status: $LASTEXITCODE" } | Set-Content -LiteralPath $files[1] -Encoding utf8

# 3. Dependency tree of the shipped crates and the forbidden-crate checks.
& { Header 'pqmax M2: dependency tree of the shipped crates (pqmax-core, pqmax-cli)' 'cargo tree -p pqmax-cli -e normal,build --charset ascii; checks below' 'none (no build)'
    cargo tree -p pqmax-cli -e normal,build --charset ascii 2>&1 | ForEach-Object { "$_" }
    ''
    '## aws-lc-rs features in the shipped tree (must be fips + alloc, no unstable)'
    cargo tree -p pqmax-cli -e normal,features -i aws-lc-rs --charset ascii 2>&1 | ForEach-Object { "$_" }
    ''
    '## forbidden crates in the shipped tree (serde*, network crates, aws-lc-sys)'
    $names = cargo tree -p pqmax-cli -e normal,build --prefix none 2>$null | ForEach-Object { ($_ -split ' ')[0] } | Sort-Object -Unique
    $bad = $names | Where-Object { $_ -match '^(serde|serde_json|serde_derive|reqwest|hyper|ureq|curl|tokio|async-std|mio|socket2|native-tls|rustls|url|h2|isahc|surf|aws-lc-sys)$' }
    if ($bad) { "FOUND: $($bad -join ', ')" } else { "none found among $($names.Count) crates" }
    ''
    '## #![forbid(unsafe_code)] in the shipped crates'
    Get-ChildItem crates/pqmax-core/src/lib.rs, crates/pqmax-cli/src/main.rs | ForEach-Object { "$($_.Name): $([bool](Select-String -LiteralPath $_.FullName -Pattern '^#!\[forbid\(unsafe_code\)\]' -Quiet))" }
    '## the word "unsafe" in the shipped sources'
    $u = Get-ChildItem -Recurse crates/pqmax-core/src, crates/pqmax-cli/src -Filter *.rs | Select-String -Pattern '\bunsafe\b'
    if ($u) { $u | ForEach-Object { "$($_.Path):$($_.LineNumber): $($_.Line.Trim())" } } else { 'none' } } | Set-Content -LiteralPath $files[2] -Encoding utf8

"written: $($files -join ', '); tests exit $testExit"
exit $testExit
