# scrubrun v0.1.13

## Leak fix: values made mostly of spaces were never redacted

**What was wrong.** `add` counted spaces toward its 8-character minimum, but the scrubber ignores spaces when it matches. A stored value with fewer than 4 non-space characters (for example two letters and six spaces) was accepted, and `run` and `hook` then printed it as it is.

**Who is affected.** Anyone who added a mostly-space value with v0.1.12 or earlier. Upgrading does not change what is already stored.

**Find the affected names.** After upgrading, run:

```bash
scrubrun list
```

It prints names only, never a value. A name marked `(may not be redacted: ...)` has fewer than 8 non-space characters, and the command then exits 1. Store a longer value with `scrubrun add NAME`, or remove it with `scrubrun rm NAME`. If the real secret was that short and may have been printed, replace it where it is used.

Values with 4 to 7 non-space characters are marked too: they are below the minimum that `add` now enforces.

## Other fixes

- `run -- CMD | head` no longer hangs on a command that never stops printing.
- Ctrl-C works after the command has ended while a background process still holds the output.
- `run` exits 127 for a command that is not found and 126 for one that cannot run (both were 2).
- `run --subst` restores its files as soon as the command exits.
- Without a keychain tool, the error says to set `SCRUBRUN_KEY`.
- A wrong key or a damaged vault names the file and what to do.
- Clearer messages for a missing `--`, mistyped commands, bad names, empty or non-text values and `rm` of an unknown name. `help` and `--help` after a command show the usage.
- `add` says when it replaced a value; `list` says when nothing is stored.
- `hook` typed by hand says what it is for instead of waiting for input.
