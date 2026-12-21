Labels: ci, help wanted

# CI on Linux (and Windows decision)

Add a GitHub Actions matrix (ubuntu, macos) running `cargo test`. On Linux the `proc-environ` case runs for real instead of SKIP; confirm it is PASS (the child's environment is scrubbed by `run`, but `/proc/self/environ` is read by the child itself and must be redacted in the pipe). Fix whatever breaks. Decide whether Windows is in scope (`/dev/urandom` and file modes are Unix only).
