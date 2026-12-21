# Security policy

## Reporting a vulnerability

Report privately through GitHub: this repository's Security tab, "Report a vulnerability" (private vulnerability reporting). Please do not open a public issue for an exploitable bug. Use fake secrets only in reproductions.

This is maintained by one person. I aim to reply within about 7 days. I make no promise about fix timelines.

## Supported versions

Only the latest commit on `main` / the latest release (0.1.x). There are no backports.

## Scope

In scope: a way to make a stoppable-class secret (one the README says is scrubbed: raw, base64, hex, URL, JSON, shell, reversed, split across writes or lines, ANSI-decorated) appear in the output of `scrubrun run`; the vault or key being readable by other users or written in plaintext; a secret printed by `add`, `list`, `scan` or error messages; `--subst` files left substituted after a catchable signal; hangs, unbounded memory or quadratic time on crafted output or files; panics on malformed input.

Out of scope: the known limits in the README threat-model table (child-side encryption or transforms, network exfiltration, files, `/dev/tty`, split between stdout and stderr, arbitrary separators, same-user access to the keychain or vault, command-line args visible to `ps`, SIGKILL, weak KDF for human passphrases in `SCRUBRUN_KEY`). Reports about them are welcome as improvements but are not treated as vulnerabilities. Platform: macOS only is tested.

## What this is not

No third-party audit has been done and there are no CVEs. Findings from the maintainer's own review are in the commit history (`security:` commits); that is a self-review, not an audit.
