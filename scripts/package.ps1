# Copies the release `pqmax.exe` and the AWS-LC FIPS module DLL it links
# (aws_lc_fips_<ver>_crypto.dll; aws-lc-fips-sys builds the FIPS module as a
# DLL on Windows) into one folder, with SHA-256 sums. pqmax.exe does not start
# without that DLL next to it or on PATH.
#
# Non-destructive: refuses to overwrite anything in the destination.
# Prerequisite: `. ./scripts/bootstrap.ps1` in the same session.
#
#   . ./scripts/bootstrap.ps1; ./scripts/package.ps1 [-Dist <folder>]
param(
    [string]$Dist = (Join-Path (Split-Path $PSScriptRoot -Parent) 'dist')
)
$ErrorActionPreference = 'Stop'
if (-not $env:CARGO_TARGET_DIR -or $env:PROCESSOR_ARCHITECTURE -ne 'AMD64') {
    throw "package: build environment not set. Remedy: run '. ./scripts/bootstrap.ps1' in this session first."
}
$repo = Split-Path $PSScriptRoot -Parent
Push-Location $repo
try {
    # The JSON messages name the exact executable and the out-dir of the
    # aws-lc-fips-sys build that this executable links.
    $msgs = cargo build --release -p pqmax-cli --message-format=json-render-diagnostics |
        ForEach-Object { try { $_ | ConvertFrom-Json } catch { } }
    if ($LASTEXITCODE -ne 0) { throw "package: cargo build failed (exit $LASTEXITCODE)" }
} finally { Pop-Location }
$exe = @($msgs | Where-Object { $_.reason -eq 'compiler-artifact' -and $_.target.name -eq 'pqmax' -and $_.executable } | ForEach-Object { $_.executable })
$out = @($msgs | Where-Object { $_.reason -eq 'build-script-executed' -and $_.package_id -match 'aws-lc-fips-sys' } | ForEach-Object { $_.out_dir })
if ($exe.Count -ne 1) { throw "package: expected one pqmax executable, found $($exe.Count)" }
if ($out.Count -ne 1) { throw "package: expected one aws-lc-fips-sys build, found $($out.Count)" }
$dll = @(Get-ChildItem -LiteralPath (Join-Path $out[0] 'build/artifacts') -Filter 'aws_lc_fips_*_crypto.dll')
if ($dll.Count -ne 1) { throw "package: expected one FIPS module DLL in $($out[0]), found $($dll.Count)" }

if ($Dist -match '^[cC]:') { throw "package: refusing to write to C: ($Dist). Remedy: pass -Dist on E:." }
New-Item -ItemType Directory -Force -Path $Dist | Out-Null
$targets = @((Join-Path $Dist 'pqmax.exe'), (Join-Path $Dist $dll[0].Name), (Join-Path $Dist 'SHA256SUMS.txt'))
foreach ($t in $targets) {
    if (Test-Path -LiteralPath $t) { throw "package: $t exists; refusing to overwrite. Remedy: choose another -Dist or move the old files." }
}
Copy-Item -LiteralPath $exe[0] -Destination $targets[0]
Copy-Item -LiteralPath $dll[0].FullName -Destination $targets[1]
$sums = foreach ($t in $targets[0..1]) { '{0}  {1}' -f (Get-FileHash -Algorithm SHA256 -LiteralPath $t).Hash.ToLower(), (Split-Path $t -Leaf) }
Set-Content -LiteralPath $targets[2] -Value $sums -Encoding ascii

# Smoke test: the packaged exe must start with only its own folder providing the DLL.
$saved = $env:PATH
try {
    $env:PATH = "$env:SystemRoot\System32;$env:SystemRoot"
    $v = & $targets[0] --version
    if ($LASTEXITCODE -ne 0) { throw "package: packaged pqmax.exe did not start (exit $LASTEXITCODE)" }
} finally { $env:PATH = $saved }
'{0,-12}{1}' -f 'dist', (Resolve-Path $Dist)
'{0,-12}{1}' -f 'exe', $exe[0]
'{0,-12}{1}' -f 'dll', $dll[0].FullName
'{0,-12}{1}' -f 'started', $v
$sums
