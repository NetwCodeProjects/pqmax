# Using pqmax

The quick walkthrough is in the [README](../README.md#usage). This page is the full reference.
`pqmax --help` and `pqmax <command> --help` print the same options.

## Commands

```text
Key pair:    pqmax keygen [--profile max|standard] [--sign | --no-sign] [-o <name>] [--keyfile <file>] [--generate]
Encrypt:     pqmax encrypt -r <public key> [-r <public key>…] [--password [--generate]] [--keyfile <file>] [--sign <key file>] <file> [-o <output>]
Decrypt:     pqmax decrypt -i <key file> | --password  [--keyfile <file>] [--signer <public key>] <encrypted file> [-o <folder or file>]
Inspect:     pqmax inspect [--json] <encrypted file>
Fingerprint: pqmax fingerprint <public key>
Passphrase:  pqmax passphrase [--profile max|standard] [--words N]
Help:        pqmax --help | pqmax <command> --help
```

## keygen

- `pqmax keygen` on its own asks two questions. Press Enter to take the default in brackets:

  ```text
  Profile: max or standard? [max]
  Add a signing key? [y/N]
  ```

- `--profile`, `--sign` and `--no-sign` answer the questions on the command line. In a script (no console on standard input) pqmax does not ask and uses the defaults: Max, no signing keys.
- It writes `pqmax.pub` (your public key: give it to people who send you files) and `pqmax.key` (your secret key: keep it). Keys with signing keys are named `pqmax-with-sig.pub` and `pqmax-with-sig.key`, so the name shows which key signs. `-o <name>` changes the name, for example `-o alice` writes `alice.pub` and `alice.key`. It never overwrites a key.
- The secret key is always encrypted to a passphrase.
  - Max: pqmax generates 10 words and shows them once on the screen. Write them down. With `--keyfile <file>` you may type your own passphrase of at least 20 characters instead.
  - Standard: type a passphrase of at least 20 characters, or add `--generate` for 8 words.
- A signing key lets you sign the files you send (`encrypt --sign`), so the receiver knows they came from you.

## encrypt

- `-r <public key>` names a recipient. Repeat it for several recipients. Any one of them can decrypt.
- `--password` also lets the file be opened with a passphrase (Standard: typed, 20+ characters, or `--generate`; Max: always generated unless `--keyfile` is given).
- Without `-o`, the output is `redacted.pqx` in the current folder. If that exists, `redacted-2.pqx`, then `redacted-3.pqx`, and so on. The name never comes from the input file, so the folder does not show what the encrypted file holds. pqmax prints the name it wrote. It never overwrites a file.
- The profile follows the recipients' keys. Mixing Standard and Max keys is refused. A passphrase-only file is Standard unless `--profile max` is given.
- `--sign <key file>` signs the file with your secret key made by `keygen --sign`.

## decrypt

- `-i <key file>` decrypts with your secret key, or `--password` with a passphrase.
- The original file name is stored inside the encrypted file. pqmax restores it in the current folder, or in the folder `-o` names. If `-o` names anything else, that is the output file.
- It never overwrites, and it writes nothing unless every check passes.
- A signed file needs `--signer <public key>`, and every signature must verify.

## Rules

- Passphrases are read from the console without echo. `--passphrase-file <file>` reads one from a file (automation and tests). Never put a passphrase on the command line.
- Generated passphrases are shown once on the interactive console. With redirected output pqmax refuses to generate one.
- `--yubikey` is refused: the YubiKey factor exists only as a test double and is **untested on hardware**.
- On a console, slow steps (making keys, Argon2id or PBKDF2, encrypting and decrypting) show a progress line, for example `Locking the key (Argon2id, 2 GiB) ...... done (7 s)`. With output redirected there are no progress lines.
- `--no-color` or `NO_COLOR` turns colour off. Output wraps at 60 columns, except fingerprints, long paths, passphrases and `--json`.

## Exit codes

```text
0 ok          2 usage        3 I/O           4 malformed / refused
5 KDF limits  6 wrong key    7 integrity     8 signature
9 output exists              10 passphrase   11 crypto library
```

Every error prints `pqmax: <operation> failed`, a `cause` and a `remedy` on stderr. No message contains a key, a passphrase or plaintext.
