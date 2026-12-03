# Incremental decoder reference vectors

The committed gzip and positive DEFLATE fixtures preserve the original Python
zlib 1.2.12 output. The accompanying payloads, gzip header and trailer
corruptions, and top-level `manifest.json` are also fixed reference artifacts.
They cover stored, fixed and dynamic DEFLATE blocks, history wrap, gzip
optional headers and FHCRC, concatenated empty members and corrupt trailers.

Regenerate the malformed DEFLATE and Brotli fixtures from the repository root
with Go and the reference `brotli` CLI on PATH.

```sh
GOTOOLCHAIN=local go run ./tests/testdata/compress/generate/main.go -out tests/testdata/compress
```

The generator writes explicit bit patterns for the malformed DEFLATE streams
and requires Go’s `compress/flate` to reject each one. The manifest records
both the current Go diagnostic and the historical Python zlib diagnostic.

The generator reproduces the original seeded Brotli inputs and writes
`brotli/`. It compresses six inputs (empty, one byte, text,
binary, repetitive and mixed) at qualities 0/1/5/9/11 and lgwin 10/16/22,
and at quality 5 with lgwin 24, the largest window RFC 7932 defines.
The manifest records the CLI version, sizes and hashes.
Qualities 0/1 emit WBITS 18 for small lgwin, so the
tests size each window from the stream header. The `brotli_*` tests of `tests/unit/compress/brotli_decoder_test.odin` check them
across input/output partitions and work budgets, against `brotli_decompress`, every truncation
point, trailing bytes, limits, bit flips, and hand-assembled metadata/uncompressed
meta-blocks.

`trees256.br` is hand-assembled (`put_tree_count_stream` in
`tests/unit/compress/brotli_decompress_test.odin` writes the same bytes): one
compressed meta-block that declares 256 block types of each category and 256
literal and distance trees, the most RFC 7932 allows, every tree a one-symbol
code, decoding to the byte `t`. The reference `brotli` CLI 1.2.1 accepts it and
decodes the same byte. It checks that the default table bound admits every
conforming stream and that a lowered bound refuses it at its header.

The Odin tests compare complete reference bytes across independent input/output
partitions and work budgets, enforce exact limits and validate terminal errors.
These are finite deterministic tests, not a claim of comprehensive fuzz coverage.

Specifications: [DEFLATE RFC1951](https://www.rfc-editor.org/rfc/rfc1951),
[gzip RFC1952](https://www.rfc-editor.org/rfc/rfc1952),
[Brotli RFC7932](https://www.rfc-editor.org/rfc/rfc7932).
