Labels: red-team, good first issue

# More bypass cases

Ideas: gzip/zlib then base64 (known limit unless decompression is added), unicode homoglyphs and zero-width characters between characters, UTF-16 output, base32, base58, HTML entities, quoted-printable, secret split across an `export` and a later `echo`, secret in a very long single line (over 1 MB), secret in binary output. For each: add the case, record PASS/FAIL/LIMIT, fix the scrubber where it is cheap, otherwise document it in the README limits table.
