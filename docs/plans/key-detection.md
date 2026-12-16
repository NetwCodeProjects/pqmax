# pqmax: automatic key detection (planned, not built)

Agreed with the owner on 2026-12-15. **Built on `development/key-detection`** (2026-12-15) for the owner to test and refine before it goes to `main`; what was built is recorded in docs/DECISIONS.md, "Key detection in .\keys".

## Intended workflow

1. `pqmax keygen`: Max, signing yes. Both keys go into `.\keys`.
2. `pqmax encrypt <file>`: shows the detected keys, asks "Sign with keys\pqmax.key? [y/N]"; yes signs. Writes `redacted.pqx`.
3. `pqmax decrypt <file>`: asks "Use keys found at keys\pqmax.key? [Y/n]"; no asks "Key file path (Enter to cancel):".

## Code changes

1. **keygen**: plain `keygen` (no options) creates `.\keys` and writes `keys\pqmax.pub` and `keys\pqmax.key`. With any option it writes where told (current folder, or `-o`). Never overwrites.
2. **Key lookup** (CLI): reads only `.\keys` (not subfolders). Lists `.pub` files with fingerprint, profile and whether they can sign; `.key` files with their profile (the rest stays locked until the passphrase). Pairs `.key` with the same-named `.pub`. Files outside `.\keys` are never used, on purpose: a key shipped next to a file must not be picked up.
3. **encrypt `<file>`** with no `-r`: uses the `.pub` in `.\keys`, prints path and fingerprint. Several: numbered list to choose. None: error "no public key found in .\keys" with remedy (run pqmax keygen, move keys into .\keys, or name one with -r). If `.\keys` has a signing key and no `--sign`: asks "Sign with keys\pqmax.key? [y/N]". No "Encrypt to this key?" question (owner's flow).
4. **decrypt `<file>`** with no `-i`: "Use keys found at keys\pqmax.key? [Y/n]"; n asks "Key file path (Enter to cancel):", Enter cancels and writes nothing. Several keys: numbered list. None: asks for a path.
5. **Signed file, no `--signer`**: pass every signing `.pub` in `.\keys` to the core. **Core change:** `decrypt_file` takes a list of candidate signer keys instead of one, and uses the one whose fingerprint matches (Standard `payload.rs:748`, Max `max.rs:1745`; today it refuses up front at `max.rs:1578`). No format change. Prints "signature verified: keys\pqmax.pub (fingerprint)". No match: refuse (exit 8), write nothing, show the signer fingerprint and the `--signer` remedy.
6. **Never silent**: every key used is printed with its full path and short fingerprint.
7. **No console (scripts)**: never asks. One key: used and printed. Several: error. Never signs unless `--sign` is given.
8. **Unchanged**: `-r`, `-i`, `--sign <key>`, `--signer <pub>` work as now and skip detection. No change to the encryption or the file format.

## Tests

- Detection with one key, several keys, no `.\keys` folder.
- A `.pub` next to the file, outside `.\keys`, is ignored.
- Sign question: default no; no console means no signing.
- Signer match, mismatch, no match; printed paths.
- Plain keygen into `.\keys`: a test can check only the folder rule (a Max keygen needs a real console); the owner confirms that step by hand once.
- Then the CLI tests and the full suite (about 55 min) before any push.

## Docs to update when built

SPEC.md §7, FORMAT.md §16.2, docs/USAGE.md, a docs/DECISIONS.md entry, and the README Usage section. [key-detection-README-draft.md](key-detection-README-draft.md) is the README as drafted for this workflow; it must not reach `main` until the code exists.

## Since this plan was written

RC 3 (2026-12-15) names keys with signing keys `pqmax-with-sig.pub` / `.key`. As built, plain keygen with signing writes `keys\pqmax-with-sig.*`, and the prompts name that file (`Sign with keys\pqmax-with-sig.key? [y/N]`).
