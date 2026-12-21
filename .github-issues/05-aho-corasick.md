Labels: performance, good first issue

# Multi-pattern automaton

`Scrubber::process` buckets about 40 variants per secret by first byte and compares each. With dozens of secrets this multiplies. Replace with Aho-Corasick (implement in about 80 lines to keep zero extra dependencies, or justify the `aho-corasick` crate). Acceptance: identical output on the existing unit tests, and a benchmark of 100 MB with 50 secrets before and after.
