# Validation: scrubrun (2026-12-21)

Method: `gh api` / `gh search repos` / README reads, all run 2026-12-21. Some searches returned nothing (flaky), and two repos named in issue comments (moukrea/opaq, a possible rename) returned 404, so coverage is partial but the picture is clear.

## Verdict: STOPPED. Gap is already well covered. No MVP built.

The idea (wrap a command, inject secrets as env vars, scrub the output) already exists many times, including in Rust, with agent skills for Claude Code/Codex/Gemini, and one non-agent tool at 5.6k stars. A new weekend clone would be the 10th+ entry with no differentiator.

## The failure users describe

| Issue | Numbers seen | Exact failure |
|---|---|---|
| https://github.com/anthropics/claude-code/issues/29910 "Built-in secrets management" | 43 +1, 19 comments, open, 2026-03-01 | Users (and non-engineers especially) paste API keys into chat; Claude writes them into `.env` or commands; the key lands in transcript history and on disk. Proposes `claude-secrets run -- cmd`, secrets injected at process level, Claude sees names never values. This is exactly the scrubrun pitch. |
| https://github.com/anthropics/claude-code/issues/32733 "Secure secrets injection" | 186 +1, 12 comments, open, 2026-03-10 | NOT the local failure IDEAS.md implied. It is about Claude Code **on the web**: no secure place for secrets in cloud sessions (private registries, API keys, ECR). A local wrapper does not help there. Only the 43-thumb issue above matches. |
| https://github.com/anthropics/claude-code/issues/23642 (op:// refs in settings env) | 26 +1, 13 comments, open, 2026-02-06 | Wants 1Password references resolved at startup. Narrow. |
| https://github.com/anthropics/claude-code/issues/2695 (zero-trust env vars) | 9 +1, created 2025-06-28, auto-closed by stale bot, locked | Client-side secret detection/placeholder replacement. Closed for inactivity, not for being fixed. |
| https://github.com/anthropics/claude-code/issues/25053 (mark sensitive vars) | 0 +1, closed as duplicate | Comments plug competitor tools (mirage-proxy, opaq). |
| https://github.com/anthropics/claude-code/issues/4160 (.claudeignore) | 13 +1, closed | Hooks/Read denials are bypassed via indexing, system reminders, shell commands. |

Pain is real but modest in numbers (43, not thousands). Anthropic ships ongoing "secret masking" in its own changelog (v2.1.290, .327, .328: perf/crash fixes to secret masking) and a "network secret" feature for cloud sessions (v2.1.317, .334), so native coverage is growing.

## Competitors (stars as of 2026-12-21)

| Project | Stars | What it does |
|---|---|---|
| https://github.com/dmno-dev/varlock (MIT, TS) | 5,616 | "AI-safe .env files": schema for agents, secrets for humans, log redaction, `varlock scan` leak scanner + git hooks. Created 2025-04, pushed 2026-12-17. Dominant; covers the secret-scan and redaction halves. |
| https://github.com/paperfoot/api-key-manager "akm" (MIT, **Rust**) | 3 | Near-identical pitch: macOS Keychain, `akm run --only NAME --`, scrubs value from output, skill install for Claude Code/Codex/Gemini. v0.4.0 2026-10-19, Homebrew tap, CI, launch video. README claims ~19,000 calls on author's Mac (self-reported, not verified). Low stars but the product exists and is polished. |
| https://github.com/zalan159/agent-secrets (Rust) | 5 | "agent uses API keys without plaintext in transcript", plugin for Claude Code/Codex. |
| https://github.com/Iampattanayak/agent-secrets (MIT, shell) | 4 | "Placeholder airlock" for Claude Code. |
| https://github.com/keypo-us/keypo-cli (Swift) | 183 | Hardware-bound encrypted secrets for AI agents. |
| https://github.com/joelhooks/agent-secrets (MIT, Go) | 116 | age encryption, session leases, killswitch, audit log. |
| https://github.com/chandika/mirage-proxy (Rust) | 63 | Provider-boundary proxy: model sees plausible fakes of keys/PII. |
| https://github.com/krystianity/agentic-credential-proxy (Apache-2.0, Rust) | 4 | Local proxy that keeps secrets out of env/files. |
| https://github.com/tashian/tsm (MIT, Swift) | 11 | Touch ID agent secrets vault. |
| 1Password `op run` | n/a | Official CLI; docs say secrets in stdout/stderr are concealed by default (`--no-masking` disables). Verified on developer.1password.com. |
| Others at 0-6 stars | | secret-shuttle (4), agent-secrets-broker (0), darkey (0), jfs (1), secretless-agent (1), falkoro/claude-code-secrets (1, masked-key field), claude-code-secrets-guard (1, PreToolUse hook), agenttrail-scrub-lite (1, transcript scanner). |

## Why a new one would not matter

1. Every requested feature (encrypted store, keychain key, run wrapper, env injection, output redaction, placeholders, scan mode) is already shipped by at least one of the above; varlock has the audience, akm has the same Rust single-binary design.
2. Tiny stars on the clones (3-5) show that being first with a good README does not get adoption here; it also means a 10th clone would not either.
3. Vendors are moving in: Claude Code has built-in secret masking and cloud network secrets.
4. The one local-demand issue (#29910) has 43 thumbs; the 186-thumb one is a different problem (cloud sessions).

## What could still be a gap (UNVERIFIED, not built)

- Red-team test suite proving scrubbers fail on encodings (base64, split across chunks, `echo $KEY | rev`): none of the READMEs I read published adversarial results. This would be a benchmark/test project, not another wrapper. I did not check every competitor's test suite.
- Windows/Linux backends for akm-style tools (akm is macOS only per README).

Recommendation: do not build scrubrun. Pick another idea from IDEAS.md (#2 modern-guidance pack was rated best for contributors).

## Update 2026-12-21: built anyway, one angle

The verdict above stands for a plain run-and-redact wrapper. The owner asked for the build regardless, differentiated by the one gap listed under "What could still be a gap": an adversarial, re-encoding-aware scrubber plus a public red-team suite that can be pointed at other tools (`scrubrun redteam --cmd '<wrapper>'`). The adoption risk in point 2 above is unchanged: nobody has validated that users want this. Competitor scrubbers were NOT run through the suite (not installed, not downloaded); only a naive raw-match `awk` wrapper and a no-op wrapper were used to prove the judge works.
