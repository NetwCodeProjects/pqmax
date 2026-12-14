"""Writes tests/vectors/MANIFEST.md: every vector file with origin, revision and SHA-256.
Usage (repo root): python -I scripts/gen_manifest.py"""
import hashlib, os, sys

ROOT = os.path.join("tests", "vectors")
ACVP = "c719d09ba78c58c8a2083f0967c23fafb2e088bc"
# Wycheproof (C2SP), allowed vector source from M2. One pinned commit; every file
# was checked against its git blob SHA at this commit when downloaded.
WYCHEPROOF = "c0cfeee0654850a5f407628a00381e6e685227cd"
CSRC = "https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents"
ORIGIN = {
    "cavp/gcmEncryptExtIV256.rsp": (f"{CSRC}/mac/gcmtestvectors.zip (member)", "zip sha256 f9fc479e134cde2980b3bb7cddbcb567b2cd96fd753835243ed067699f26a023, retrieved 2026-12-13", "NIST CAVP"),
    "cavp/gcmDecrypt256.rsp": (f"{CSRC}/mac/gcmtestvectors.zip (member)", "zip sha256 f9fc479e134cde2980b3bb7cddbcb567b2cd96fd753835243ed067699f26a023, retrieved 2026-12-13", "NIST CAVP"),
    "cavp/KAS_ECC_CDH_PrimitiveTest.txt": (f"{CSRC}/components/ecccdhtestvectors.zip (member)", "zip sha256 5fff092551f2d72e89a3d9362711878708f9a14b502f0dfae819649105b0ea39, retrieved 2026-12-13", "NIST CAVP"),
    "cavp/SigVer.rsp": (f"{CSRC}/dss/186-4ecdsatestvectors.zip (member 186-4ecdsatestvectors/SigVer.rsp)", "zip sha256 fe47cc92b4cee418236125c9ffbcd9bb01c8c34e74a4ba195d954bcb72824752, retrieved 2026-12-13", "NIST CAVP"),
    "cavp/PKV.rsp": (f"{CSRC}/dss/186-4ecdsatestvectors.zip (member 186-4ecdsatestvectors/PKV.rsp)", "zip sha256 fe47cc92b4cee418236125c9ffbcd9bb01c8c34e74a4ba195d954bcb72824752, retrieved 2026-12-13", "NIST CAVP"),
    "frodokem/PQCkemKAT_43088_shake.rsp": ("https://raw.githubusercontent.com/microsoft/PQCrypto-LWEKE/a2f9dec8917ccc3464b3378d46b140fa7353320d/FrodoKEM/KAT/PQCkemKAT_43088_shake.rsp", "commit a2f9dec8 (liboqs 2966c35 upstream pin)", "FrodoKEM team"),
    "hqc/PQCkemKAT_7333.rsp": ("https://gitlab.com/pqc-hqc/hqc/-/raw/161cd4fdf6b4a5198cf40b3a1243f9f27f13e03d/kats/ref/hqc-5/PQCkemKAT_7333.rsp", "commit 161cd4fd (liboqs 2966c35 upstream pin; spec 2025-08-22)", "HQC team"),
    "mceliece/mceliece8192128-kat_kem.rsp": ("https://classic.mceliece.org/nist/mceliece-kat-20221023.tar.gz (member mceliece-kat-20221023/KAT/kem/mceliece8192128/kat_kem.rsp)", "tarball sha256 e63963668d05b78c37bf33994579a12e5792ca086d8d7f2a65df1abc3739dbc3, release 20221023, retrieved 2026-12-13", "Classic McEliece team"),
    "ietf/rfc5869.txt": ("https://www.rfc-editor.org/rfc/rfc5869.txt", "RFC 5869, retrieved 2026-12-13", "IETF"),
    "ietf/rfc7914.txt": ("https://www.rfc-editor.org/rfc/rfc7914.txt", "RFC 7914, retrieved 2026-12-13", "IETF"),
    "ietf/rfc9106.txt": ("https://www.rfc-editor.org/rfc/rfc9106.txt", "RFC 9106, retrieved 2026-12-13", "IETF"),
    "ietf/draft-irtf-cfrg-xchacha-03.txt": ("https://www.ietf.org/archive/id/draft-irtf-cfrg-xchacha-03.txt", "draft -03, retrieved 2026-12-13", "IETF (IRTF CFRG)"),
    "nist/sp800-185-kmac-samples.txt": ("https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Standards-and-Guidelines/documents/examples/KMAC_samples.pdf — not a NIST file: transcribed by script (scripts/kmac_samples_extract.py) from the SP 800-185 KMAC samples PDF", "PDF sha256 445ee87689670da2bee611e88b765f22a43b4155295fd7f1cddea0ac671b24e1, retrieved 2026-12-13", "NIST (PDF), transcribed"),
    "serpent/Serpent-256-128.verified.test-vectors": ("https://biham.cs.technion.ac.il/Reports/Serpent/Serpent-256-128.verified.test-vectors", "NESSIE verified vectors on co-author E. Biham's site, retrieved 2026-12-13", "NESSIE / Serpent authors"),
}

def sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()

rows, missing = [], []
for d, _, files in sorted(os.walk(ROOT)):
    for name in sorted(files):
        if name == "MANIFEST.md":
            continue
        rel = os.path.relpath(os.path.join(d, name), ROOT).replace(os.sep, "/")
        if rel.startswith("wycheproof/"):
            origin = (f"https://raw.githubusercontent.com/C2SP/wycheproof/{WYCHEPROOF}/testvectors_v1/{name}", f"Wycheproof commit {WYCHEPROOF[:8]} (2026-11-29), retrieved 2026-12-13", "C2SP Wycheproof")
        elif rel.startswith("acvp/"):
            sub = rel.split("/")[1]
            origin = (f"https://raw.githubusercontent.com/usnistgov/ACVP-Server/{ACVP}/gen-val/json-files/{sub}/internalProjection.json", f"ACVP-Server commit {ACVP[:8]} (2026-12-01)", "NIST ACVP")
        else:
            origin = ORIGIN.get(rel)
        if origin is None:
            missing.append(rel)
            continue
        rows.append((rel, os.path.getsize(os.path.join(d, name)), sha(os.path.join(d, name)), *origin))
if missing:
    sys.exit(f"no origin recorded for: {missing}")

out = ["# Test vector manifest", "",
       "Every file under `tests/vectors/`, byte-exact as downloaded (`.gitattributes` disables line-ending conversion).",
       f"All ACVP files come from one ACVP-Server commit: `{ACVP}`.",
       f"All Wycheproof files come from one C2SP/wycheproof commit: `{WYCHEPROOF}`.", "",
       "Regenerate: `python -I scripts/gen_manifest.py`", "",
       "| File | Bytes | SHA-256 | Source | Revision / date | Origin |", "|---|---:|---|---|---|---|"]
for rel, size, h, url, rev, who in rows:
    out.append(f"| `{rel}` | {size} | `{h}` | {url} | {rev} | {who} |")
open(os.path.join(ROOT, "MANIFEST.md"), "w", encoding="utf-8", newline="\n").write("\n".join(out) + "\n")
print(f"{len(rows)} files")
