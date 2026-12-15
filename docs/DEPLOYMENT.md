# Deploying pqmax

`pqmax.exe` needs the FIPS module `aws_lc_fips_0_14_5_crypto.dll` beside it. Keep the two files in the same folder.

`scripts\package.ps1` puts the two together with SHA-256 sums. The release zip on GitHub holds the same two files, `SHA256SUMS.txt` and the licences of AWS-LC and liboqs. Check the sums after downloading:

```powershell
Get-FileHash .\pqmax.exe, .\aws_lc_fips_0_14_5_crypto.dll -Algorithm SHA256
```

From that folder, Windows loads the DLL beside the exe even if a decoy is on PATH (tested). A developer build run from `target\release` without the DLL beside it searches PATH.

pqmax makes no network access.

## Not protected against

Out of scope (SPEC §2, word for word): a compromised PC (malware, keyloggers), memory forensics while the tool is running, coercion, deniability (hiding that a file is encrypted), and local timing side channels beyond what the libraries already defend.

Assets, adversaries and the remaining risks: [THREAT_MODEL.md](../THREAT_MODEL.md).
