# pqmax logo: provenance

| Item | Value |
|---|---|
| File | `pqmax-logo.png` (PNG 2172 × 724, RGB, no transparency; ivory field). Removed from the tree at the owner's request after the owner's banner replaced it in the README; it is in the history at commit 193ac79 (`git show 193ac79:docs/assets/pqmax-logo.png`) |
| SHA-256 | `2ab031dfcde6b42253f099ce09d898d58b60175685b5b4c643eaf7bce18f735c` |
| Generator | Codex CLI 0.172.0, `$imagegen` (the only image generator the owner authorises), ChatGPT sign-in, `OPENAI_API_KEY` unset |
| Decision | Owner, msg 285 (relayed in msg 290): logo by Codex `$imagegen` with the Graphic Design skill's logo prompt, at most 4 generations |
| Generations | 1 of at most 4 (2026-12-14, 18:02–18:04 PST); it was selected |
| Command | `codex exec --json --skip-git-repo-check -s workspace-write -C <folder> - < prompt.txt` |
| Prompt | `prompt.txt`: `$imagegen` followed by the skill's prompt verbatim (two lines: `github readme logo for "pqmax", a post-quantum file encryption tool.` / `style Editorial Graphic Design`) |
| Events | `events.jsonl` (Codex JSON events: the imagegen skill expanded the prompt into its own brief before generating; that brief is in the events), `stderr.txt` (Codex log: its sandboxed shell calls were refused with "Access is denied", which did not affect generation) |
| Originals | Codex wrote the image both into the work folder and into its own cache `C:\Users\Untitled\.codex\generated_images\01a27770-2d33-7133-85cd-4a489d7865d3\exec-e5a28c74-d95d-4117-bd64-0e956d09922d.png` (Codex's default location; byte-identical, same SHA-256). Workspace copies: `scratch/m4/logo/gen1/` |
| Review | Read at README size on its ivory field: wordmark "pqmax" legible, p and q distinct; mark = file sheet with folded ultramarine corner and lattice. Light and dark GitHub themes: the opaque ivory field keeps contrast on both. No third-party marks |
