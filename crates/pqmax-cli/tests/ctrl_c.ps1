# Test helper (not shipped): starts pqmax sharing this console, waits until its
# temp file appears in -Watch, then sends a real CTRL_C_EVENT to the console.
# Run by cli.rs in a console of its own (CREATE_NO_WINDOW), so only this helper
# and its pqmax child receive the event; the helper ignores it itself.
param(
    [Parameter(Mandatory)][string]$Exe,
    [Parameter(Mandatory)][string]$Watch,
    # pqmax arguments joined with '|' (so '-i' and '-o' are not read as PowerShell parameters)
    [Parameter(Mandatory)][string]$PqArgs
)
$ErrorActionPreference = 'Stop'
$argv = $PqArgs -split '\|'
Add-Type -Namespace PqmaxTest -Name Con -MemberDefinition @'
[DllImport("kernel32.dll", SetLastError = true)] public static extern bool GenerateConsoleCtrlEvent(uint ev, uint group);
[DllImport("kernel32.dll", SetLastError = true)] public static extern bool SetConsoleCtrlHandler(System.IntPtr h, bool add);
'@
# The "ignore Ctrl+C" console flag is inherited from whatever started this
# helper; clear it so pqmax starts with normal Ctrl+C handling.
$null = [PqmaxTest.Con]::SetConsoleCtrlHandler([IntPtr]::Zero, $false)
$p = Start-Process -FilePath $Exe -ArgumentList $argv -NoNewWindow -PassThru
$null = $p.Handle   # keeps the exit code readable after exit
$deadline = (Get-Date).AddSeconds(120)
$seen = $false
while (-not $p.HasExited -and (Get-Date) -lt $deadline) {
    if (Get-ChildItem -LiteralPath $Watch -Force -Filter '.pqmax-tmp-*' -ErrorAction SilentlyContinue) { $seen = $true; break }
    Start-Sleep -Milliseconds 20
}
$sent = $false
if ($seen) {
    Start-Sleep -Milliseconds 300   # well into the chunk stream
    $null = [PqmaxTest.Con]::SetConsoleCtrlHandler([IntPtr]::Zero, $true)
    $sent = [PqmaxTest.Con]::GenerateConsoleCtrlEvent(0, 0)
}
$p.WaitForExit()
"temp_seen=$seen ctrl_c_sent=$sent exit=$($p.ExitCode)"
