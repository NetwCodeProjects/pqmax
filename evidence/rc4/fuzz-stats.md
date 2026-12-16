# RC 4 fuzzing, 2026-12-16 (code 9750695)

Same harness, tools and settings as M4 (evidence/m4/fuzz-stats.md): cargo-fuzz 0.13.2, nightly 1.102.0 (a27f10be2), -s address, -fork=8, rss_limit 1024 MB, timeout 60 s, below-normal priority, one target at a time. The runs started from copies of the M4 corpora; the M4 corpora are unchanged.

| Target | exe sha256 | Time (s) | Executions | cov | ft | corp | oom/timeout/crash | artifacts |
|---|---|---:|---:|---:|---:|---:|---|---:|
| decrypt | e55c4b98… | 10,857 | 220,810 | 2,761 | 4,285 | 141 | 0/0/0 | 0 |
| header | 6db71484… | 1,873 | 88,419,567 | 436 | 996 | 96 | 0/0/0 | 0 |
| stanza | 3b7ea408… | 1,873 | 90,733,134 | 440 | 803 | 63 | 0/0/0 | 0 |
| metadata | 71542217… | 1,874 | 288,092,944 | 315 | 626 | 101 | 0/0/0 | 0 |
| keyfile | 395bd6fe… | 1,883 | 14,168,169 | 712 | 829 | 52 | 0/0/0 | 0 |
| **Total** | | **18,360 (5.10 h)** | **481,634,624** | | | | **0/0/0** | **0** |

Every run ended with exit 0. The full hashes and per-run libFuzzer logs are kept on the build machine.

**decrypt speed:** in M4 the 5.3 M executions came from early fork jobs at about 10,000 exec/s, while the corpus was small and inputs failed fast at the header. Tonight the run started from the mature M4 corpus, which is mostly full files that do every KEM decapsulation, so the jobs ran at 1–5 exec/s. Check: the M4 build (1df896e5) and the RC4 build (e55c4b98) ran the same 90 seeds once each in 36.5 s and 33.5 s, so the new code is not slower.

**Coverage limit:** fuzz::decrypt calls decrypt_stream, which passes one signer candidate to the new decrypt_stream_signers / match_signer. Several candidates are covered by the unit tests (signed_file_with_several_candidate_signers, Standard and Max), not by the fuzzer.
