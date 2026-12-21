Labels: testing, good first issue

# Cover the keychain path

`vault::keychain_get/set` shell out to `security` (macOS) and `secret-tool` (Linux) and have no tests. Make the command name injectable (env var or trait) so a test can use a fake script, then cover: init creates a key, second init reuses it, a missing tool gives a clear error. Do not touch the developer's real keychain in tests.
