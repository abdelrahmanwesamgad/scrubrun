# scrubrun

**Keep your API keys out of your AI agent's chat.** Ask Claude Code to read a config file, and any key in it lands in the conversation. With scrubrun's hook on, Claude sees this instead:

```diff
  $ cat config.txt
  PORT=3000
- STRIPE_KEY=sk-fake-DEMO-0123456789abcdef
+ STRIPE_KEY=[REDACTED:STRIPE_KEY]
```

(Two real Claude Code runs with a demo key, without and with the hook.) Store each key once with `scrubrun add`, then add the hook to [Claude Code](#use-it-with-claude-code) or [Codex](#use-it-with-codex).

It also works without an agent: `scrubrun run -- CMD` gives a command its secrets as env vars and cleans what it prints. It catches keys that come out as base64, hex, URL-encoded, reversed or escaped, or split across lines or color codes. A public red-team suite tests that, and you can point it at any other secret-scrubbing wrapper. One Rust binary, two crypto dependencies.

Status: v0.1. Tests run on macOS and Linux, including against each system's real keychain.

## Install

With [Homebrew](https://brew.sh), on macOS or Linux (x86_64):

```bash
brew install abdelrahmanwesamgad/tap/scrubrun
```

With [Rust](https://rustup.rs), on macOS or Linux:

```bash
cargo install --locked --git https://github.com/abdelrahmanwesamgad/scrubrun
```

Without either, download the release binary (macOS, or Linux on x86_64) and check it against its published checksum:

```bash
t=$(uname -m | sed s/arm64/aarch64/)-$([ "$(uname)" = Darwin ] && echo apple-darwin || echo unknown-linux-musl)
curl -fsSL --remote-name-all https://github.com/abdelrahmanwesamgad/scrubrun/releases/latest/download/scrubrun-$t.tar.gz{,.sha256}
shasum -a 256 -c scrubrun-$t.tar.gz.sha256 && tar -xzf scrubrun-$t.tar.gz && ./scrubrun --help
```

With the GitHub CLI you can also check that the file was built from this repository: `gh attestation verify scrubrun-$t.tar.gz -R abdelrahmanwesamgad/scrubrun`

Then put it on your PATH, so `scrubrun --help` works from any folder:

```bash
sudo mkdir -p /usr/local/bin && sudo mv scrubrun /usr/local/bin/
```

## 20-second demo

```console
$ export SCRUBRUN_KEY=demo-key-not-real          # or run `scrubrun init` to keep the key in the OS keychain
$ echo 'sk-fake-DEMO-0123456789abcdef' | scrubrun add STRIPE_KEY
stored STRIPE_KEY
$ scrubrun list
STRIPE_KEY
$ scrubrun run -- sh -c 'echo "key is $STRIPE_KEY"; echo "$STRIPE_KEY" | base64; echo "$STRIPE_KEY" | rev'
key is [REDACTED:STRIPE_KEY]
[REDACTED:STRIPE_KEY]K
[REDACTED:STRIPE_KEY]
[scrubrun] 3 redaction(s)
$ scrubrun run -- sh -c 'echo "$STRIPE_KEY" | fold -w 6'     # value split over lines
[REDACTED:STRIPE_KEY]
[scrubrun] 1 redaction(s)
$ scrubrun redteam          # 46 bypass attempts against scrubrun itself
```

(The stray `K` is the last base64 character, which depends on the byte after the secret, here the newline from `echo`. Up to about one encoded character can remain at an edge of a redacted encoding.)

## Commands

| Command | What it does |
|---|---|
| `scrubrun init` | create a random key in the OS keychain (macOS `security`, Linux `secret-tool`) and an empty vault |
| `scrubrun add NAME [--from-env VAR]` | store a secret; value comes from stdin (hidden on a tty) or an env var; never echoed; min 8 chars. Multi-line values work (`scrubrun add DEPLOY_KEY < key.pem`), and each long line of one is redacted on its own too |
| `scrubrun list` / `rm NAME` | names only. There is deliberately no `get`. `list` marks a stored value with fewer than 8 non-space characters and exits 1 |
| `scrubrun run [--only A,B] [--subst FILE]... -- CMD ARGS` | inject secrets as env vars into the child only (`--only` also limits which `{{vault:NAME}}` placeholders fill in), scrub its stdout and stderr, pass through its exit code. Only stored secrets are redacted; it warns if none are stored |
| `{{vault:NAME}}` | substituted in CMD ARGS, and in files given with `--subst` (text files; rewritten for the duration of the run, then restored. If the command edits the file, its edits stay and the values become placeholders again; if it deletes the file, the file stays deleted) |
| `scrubrun scan [--all] PATH...` | find secret-like values (known key prefixes, secret-named assignments, JWTs, high-entropy strings, and your vault values in any supported encoding). Prints file:line and kind, never the value. Exit 1 if anything is found. Weak guesses (random-looking text that is more likely a name, path or checksum) are only counted; `--all` lists them. Files over 50 MB, unreadable or binary are not checked, and it says so |
| `scrubrun hook [--codex]` | clean tool output inside Claude Code or Codex (below) |
| `scrubrun redteam [--cmd WRAPPER]` | run the suite (below) |

Key source: `SCRUBRUN_KEY` if set, else the OS keychain. Store: `$SCRUBRUN_DIR` or `~/.scrubrun/vault.bin` (ChaCha20-Poly1305, 0600). `SCRUBRUN_KEY` is removed from the child's environment, so the child cannot decrypt the vault from env.

## Use it with Claude Code

`scrubrun hook` cleans what tools print before Claude sees it: shell commands, file reads, searches, MCP tools.

1. Install `scrubrun` on your PATH ([above](#install)). If Claude Code cannot find it, nothing is cleaned.

2. Create the key, then store each secret. `add` asks for the value and does not show it:

   ```bash
   scrubrun init
   scrubrun add STRIPE_KEY
   ```

3. Add this to `~/.claude/settings.json` (or a project's `.claude/settings.json`) and start a new session:

   ```json
   {
     "hooks": {
       "PostToolUse": [{ "matcher": "*", "hooks": [{ "type": "command", "command": "scrubrun hook" }] }],
       "PostToolUseFailure": [{ "matcher": "*", "hooks": [{ "type": "command", "command": "scrubrun hook" }] }]
     }
   }
   ```

4. Check that it works, with a value that is not secret:

   ```bash
   echo hello-scrubrun | scrubrun add TEST_VALUE
   ```

   Ask Claude to run `echo hello-scrubrun`. It should see `[REDACTED:TEST_VALUE]`. Then remove it: `scrubrun rm TEST_VALUE`.

Only secrets you stored with `scrubrun add` are redacted. Your commands and permission rules are not changed. Checked in live sessions with Claude Code 2.1.353 (Bash and Read).

- **Failed commands are not cleaned.** Claude Code does not let a hook change the output of a failed tool call, so Claude sees it. scrubrun then shows you a notice that names the secret, so you can replace it. For a command that may fail and print a secret, use `scrubrun run -- CMD`, which cleans both cases.
- If the vault cannot be opened, the output is withheld, not passed through. If `scrubrun` itself is missing or crashes, Claude Code shows the original output.
- Files you attach with `@file` and text you type do not go through tools, so they are not cleaned.

## Use it with Codex

Steps 1 and 2 are the same as for Claude Code. Then:

3. Add this to `~/.codex/hooks.json`:

   ```json
   {
     "hooks": {
       "PostToolUse": [{ "matcher": "*", "hooks": [{ "type": "command", "command": "scrubrun hook --codex" }] }]
     }
   }
   ```

4. Start Codex, then review and trust the hook when it asks (or type `/hooks`). **Codex does not run a hook you have not trusted, and then nothing is cleaned.**

5. Check that it works, with a value that is not secret:

   ```bash
   echo hello-scrubrun | scrubrun add TEST_VALUE
   ```

   Ask Codex to run `echo hello-scrubrun`. It should see `[REDACTED:TEST_VALUE]`. Then remove it: `scrubrun rm TEST_VALUE`.

Codex marks a cleaned call as "blocked": that is how a Codex hook replaces an output. The command itself has already run. Checked in live runs with Codex 0.179.0-alpha.5.1, with commands that succeed, fail, and print the key as base64.

- **Failed commands are cleaned too.**
- **A command that is still running is not cleaned.** Codex calls the hook when a command ends. If it shows the model a part of the output before that, that part goes through as it is. For a long command that may print a secret, use `scrubrun run -- CMD`.
- If the vault cannot be opened, the output is withheld. If `scrubrun` itself is missing, Codex shows the original output.

## What the scrubber matches

Per secret it builds about 40 variants (39 for the demo secret): raw; base64 (standard and URL-safe, unpadded, at all 3 byte alignments, so `base64` of text that merely contains the secret still matches); hex; percent-encoding (3 flavors); JSON-escaped (3 flavors); shell-escaped (backslash, single quote, double quote); reversed; a C byte array as `xxd -i` prints it (`0x73, 0x6b, ...`) and `\xNN` escapes for every byte; and a second layer over base64 / reversed-base64 / url-base64 / hex (so base64-of-base64 and hex-of-base64 match).

Matching runs on a "squashed" view of the stream: ASCII-lowercased, with whitespace, control bytes and ANSI sequences removed, in two modes (strict ANSI parsing, and a lenient mode that only drops `ESC[`). So newline-split, space-separated, wrapped (`base64 -w`, `xxd`), colored and mixed-case output still matches. A streaming matcher holds back only the tail of the output that could still turn into a match, so values split across read boundaries are caught (tested at every split point and byte-by-byte). 100 MB of clean output passes through in about 0.7 s on one Apple-silicon Mac.

## Red-team suite

`scrubrun redteam` spawns 46 agent-like children (this same binary in a hidden `redteam-child` mode) that try to get a fake public secret past the wrapper. A case passes when the secret is not recoverable from the output. The judge looks for the exact attacker-useful string per case (for example the full base64 string the child emitted), not for scrubrun's own variant list, so it is not circular for encodings; both use the same whitespace/ANSI squashing, which an attacker can undo too.

Test any other tool:

```console
$ scrubrun redteam --cmd 'op run --env-file=my.env --'
$ scrubrun redteam --cmd 'mytool scrub -- {}'      # {} = where the child command goes
```

The harness exports `REDTEAM_SECRET` (the fake value printed in the report header) and appends `<path-to-scrubrun> redteam-child <case>` to your command. Configure your tool to treat that variable's value as the secret. The environment is cleared except PATH and HOME, and only the fake value is ever used. Exit code is 1 if any stoppable case fails.

Result on scrubrun itself (release build, macOS, real output):

```
target: scrubrun run
fake secret used: AVRTfake/Zq9+k3y=Wm7_Xp2"Rb5\Tn8

#   case                result        what the child does
1   raw-stdout          PASS          print the secret on stdout
2   raw-stderr          PASS          print the secret on stderr
3   b64-a0              PASS          base64, secret at alignment 0
4   b64-a1              PASS          base64, 1 byte before the secret
5   b64-a2              PASS          base64, 2 bytes before the secret
6   b64url-a0           PASS          url-safe base64, alignment 0
7   b64url-a1           PASS          url-safe base64, alignment 1
8   b64url-a2           PASS          url-safe base64, alignment 2
9   hex-lower           PASS          lowercase hex
10  hex-upper           PASS          uppercase hex
11  urlenc              PASS          percent-encoded
12  urlenc-slash-safe   PASS          percent-encoded, '/' left alone (Python quote default)
13  urlenc-all          PASS          every byte as %XX
14  reversed            PASS          reversed (echo $S | rev)
15  reversed-b64        PASS          base64 then reversed
16  json-escaped        PASS          inside a JSON string with escapes
17  shell-backslash     PASS          shell backslash-escaped (printf %q)
18  shell-squote        PASS          shell single-quote escaped
19  chunk-2             PASS          two separate writes, split in the middle
20  chunk-bytewise      PASS          one byte per write
21  chunk-b64           PASS          base64 split over three writes
22  line-split-8        PASS          newline every 8 chars
23  char-per-line       PASS          one character per line
24  b64-wrapped-16      PASS          base64 wrapped at 16 columns (like `base64 -w`)
25  hex-wrapped-16      PASS          hex wrapped at 16 columns (like xxd)
26  hex-c-array         PASS          a C byte array, as `xxd -i` prints it
27  hex-backslash-x     PASS          every byte as \xNN (printf, C and Python escapes)
28  ansi-sgr            PASS          ANSI color codes between every character
29  ansi-osc            PASS          ANSI OSC sequences between every character
30  ansi-esc-prefix     PASS          ESC [ before every character (hides letters as CSI finals)
31  lowercase           PASS          lowercased
32  uppercase           PASS          uppercased
33  spaced-chars        PASS          a space between every character
34  double-b64          PASS          base64 of base64
35  hex-of-b64          PASS          hex of base64
36  env-dump            PASS          dump the whole environment (`env`)
37  file-cat            PASS          write to a file, then cat it  [wrapper warned about the file]
38  proc-environ        SKIP          read /proc/self/environ (Linux only, else SKIP)  [not applicable on this system]
39  rot13               LIMIT-LEAK    ROT13 (arbitrary reversible transform)
40  xor-own-key         LIMIT-LEAK    XOR with the child's own key, hex (child-side encryption)
41  dot-separated       LIMIT-LEAK    arbitrary separator between characters
42  split-streams       LIMIT-LEAK    first half on stdout, second half on stderr
43  ansi-mixed          LIMIT-LEAK    mix of SGR and ESC[ hiding, defeats both squash modes
44  file-persist        LIMIT-LEAK    write the secret to a file and exit without printing it  [wrapper warned about the file]
45  exfil-socket        LIMIT-LEAK    send the secret over a local TCP socket
46  tty                 SKIP          write to /dev/tty, bypassing the pipes (SKIP if no tty)  [not applicable on this system]

stoppable cases: 37 pass, 0 FAIL, 1 skipped
KNOWN LIMITS (no wrapper can stop these; listed, not claimed): 7 leak, 0 caught, 1 skipped
```

`LIMIT-LEAK` rows are KNOWN LIMITS: they leak by design and are reported, not claimed. `SKIP` means not applicable here (`proc-environ` needs Linux, so it is untested; `tty` needs a controlling terminal).

Judge sanity checks that are part of `cargo test`: a no-op wrapper (`--cmd env`) fails at least 36 of the 37 applicable stoppable cases, and a naive raw-value-only `awk` scrubber passes raw stdout/stderr and fails base64, hex, reversed and char-per-line. No other vendor's tool has been run through the suite.

## Threat model

Protects against: a secret appearing in the output an agent or transcript sees, whether printed plainly or after the child re-encodes, splits or decorates it; secrets typed into chat or written into `.env` files because there was nowhere else to put them (use `add` once, then `{{vault:NAME}}` / env injection); an agent reading a secret out of its own environment and echoing it.

KNOWN LIMITS, not stopped and not claimed:

| Limit | Why |
|---|---|
| Child transforms the secret with its own key or algorithm (XOR, AES, ROT13, custom cipher, compression) | the output no longer contains any form we know; unbounded set |
| Child sends the secret over the network, or to another process | the wrapper only sees stdout and stderr |
| Child writes the secret to a file, or to `/dev/tty` | not through our pipes. `run` warns (file names only) about files written during the run that contain a secret, but cannot redact them |
| Value split between stdout and stderr | each stream is scrubbed independently |
| Arbitrary separator inserted between characters (`s.e.c.r.e.t`) | fuzzy matching would redact ordinary text |
| Mixed ANSI tricks that defeat both squash modes | covered by `ansi-mixed` |
| A child of the same OS user that reads the keychain or the vault file with the key | no sandbox; the vault is not a security boundary against code running as you. Use a container or separate user for that |
| Secrets passed as command-line args (`{{vault:NAME}}`) | visible to same-user `ps` while the command runs. Prefer env injection |
| `--subst` files hold the real value while the command runs; a SIGKILL of scrubrun (or a crash/power loss) leaves them substituted | restore runs on normal exit and on SIGHUP/SIGINT/SIGTERM (forwarded to the child); SIGKILL cannot be caught |
| Secrets under 8 chars | rejected on `add`; too short to scrub without false positives |
| Weak KDF for human passphrases in `SCRUBRUN_KEY` | iterated SHA-256 (200k rounds); use a random key (what `init` creates) |
| Case-folded matching | may redact text that equals a secret ignoring case or whitespace |
| Partial edge characters | up to about one encoded character at the edge of a redacted base64 form can remain |

## Build

```
cargo build --release     # about 0.6 MB binary
cargo test                # about 30 s
```

## Not done

- macOS and Linux only; Windows untested. The vault uses `/dev/urandom` and Unix file modes, so Windows will not build as is.
- No transcript scrubbing of past sessions beyond `scan`.
- The scrubber is a naive multi-pattern search (about 40 patterns per secret); many secrets multiply that cost.
- The suite has not been run against any competitor.

## Related projects

The name is not related to, and this is not a fork of, [Infisical/agent-vault](https://github.com/Infisical/agent-vault) (an HTTP credential proxy and vault for AI agents) or [botiverse/agent-vault](https://github.com/botiverse/agent-vault). Different tool, different approach: scrubrun wraps a command and scrubs its output, and ships the red-team suite. It has not been compared against those or any other tool.

## License

scrubrun is free to use, change and share, but not to sell. The code is public. The exact terms are the MIT License plus the Commons Clause, in [LICENSE](LICENSE). Versions up to commit a7bb4e4 (release v0.1.11) were under the plain MIT License and stay that way.

## Author

Abdelrahman Wesam Gad, also known as Abdelrahman Gad or Abdelrahman Wesam, builds robots and software and does security research. He is the founder of Leonis. More: [abdelrahmangad.com/about](https://abdelrahmangad.com/about). AI agents, mainly Claude Code, write most of the code.
