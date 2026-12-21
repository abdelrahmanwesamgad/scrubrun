# Contributing

Small project, small rules. `cargo test` must pass; add a test for any behavior change. Keep dependencies minimal (currently: chacha20poly1305, sha2). Layout: `src/scrub.rs` (variants and streaming matcher), `src/vault.rs` (encrypted store), `src/scan.rs`, `src/redteam.rs` (the suite), `src/main.rs` (CLI), `tests/cli.rs` (end-to-end).

Rules for the red-team suite, the part that matters most:
- A new bypass goes in `CASES` with a `plan` that emits it and the exact string an attacker would use to recover the secret. Run `scrubrun redteam` and either fix the scrubber or add it as a KNOWN LIMIT (`l(...)`). Never delete a failing case to get green.
- Only the fake secret in `redteam.rs` is ever used. Never put a real credential in a test, issue or fixture.
- If a KNOWN LIMIT starts being stopped, `cargo test` fails on purpose; move it to the stoppable list.

## Starter issues

Written as files in `.github-issues/` (not filed anywhere). Each has a label line.

| File | Label | Summary |
|---|---|---|
| `01-linux-ci.md` | ci, help wanted | CI matrix; run `proc-environ` for real on Linux |
| `02-keychain-tests.md` | testing, good first issue | test or mock the keychain path |
| `03-run-competitors.md` | benchmark, help wanted | run the suite against other wrappers and publish the table |
| `04-more-bypasses.md` | red-team, good first issue | add more bypass cases (unicode, gzip, split env) |
| `05-aho-corasick.md` | performance, good first issue | replace per-pattern search with a real multi-pattern automaton |
