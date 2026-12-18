# integration-hash

[한국어](README.md) | **English**

Fast, streaming, multi-algorithm cryptographic file hashing CLI in Rust.
It computes up to 17 digests in a **single pass** over a file or standard input.
Input is read in fixed 256 KiB chunks and is never loaded into memory whole.

## Build

```sh
cargo build --release          # binary: target/release/integration-hash
cargo test                     # unit + CLI integration tests
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

## WebAssembly

The hashing core can be built with `wasm-pack` as a WebAssembly module for browsers and Node.js.

```sh
wasm-pack build --release --target web      # output: pkg/ (integration_hash.js, .wasm, .d.ts)
# use --target bundler for bundlers, --target nodejs for Node.js (CommonJS)
```

```js
import init, { MultiHasher, hash, algorithms } from "./pkg/integration_hash.js";
await init();

// Streaming: feed large files chunk by chunk to keep memory low.
const h = new MultiHasher("sha256,lsh256", undefined);   // "all" or "" selects every algorithm
for await (const chunk of file.stream()) h.update(chunk);
const { size, hashes } = JSON.parse(h.finalize());        // finalize consumes the object

// One-shot: the third argument is the optional XOF output length in bytes
JSON.parse(hash("shake256", new TextEncoder().encode("abc"), 32));
JSON.parse(algorithms());                                  // algorithm metadata list
```

- Results are JSON strings of the form `{"size": ..., "hashes": {...}}`, in the requested order.
- An unknown algorithm or an invalid `xof_len` (not an integer, less than 1, or more than 65536) throws a JS exception.
- The WASM module is single-threaded and has no file-system access; JS passes the data in.
- Building the CLI itself for WASI (`wasm32-wasip1`) needs a toolchain with that target installed.

### Browser demo

`demo/` contains a demo page that needs no build tooling. It hashes a file (drag and drop) or
text, with algorithm selection, XOF length, digest verification, progress and throughput,
copy buttons and JSON download. Hashing runs in a Web Worker, so large files do not freeze the
page, and no data leaves the browser.

```sh
wasm-pack build --release --target web     # creates pkg/ (the demo loads ../pkg/)
python3 -m http.server 8000                # run from the repository root
# then open http://localhost:8000/demo/
```

The page uses ES modules and a Worker, so it must be served over HTTP; opening it via
`file://` does not work. Opening `http://localhost:8000/demo/?selftest` runs an in-browser
self-test and shows `SELFTEST: PASS` or `FAIL` on the page.

## Usage

```text
integration-hash [OPTIONS] <FILE>

  <FILE>                     File to hash; '-' reads standard input
  -a, --algo <ALGO>          Algorithm(s): comma-separated and/or repeatable [default: all]
      --list                 List supported algorithms grouped by category
      --xof-len <BYTES>      Output length for shake128, shake256, blake3 (1..=65536)
  -f, --format <FORMAT>      text (default) | json | plain
      --verify <EXPECTED_HEX>  Compare against one algorithm's digest; prints OK/MISMATCH
```

Examples:

```sh
integration-hash file.iso                         # all 17 algorithms, aligned table
integration-hash -a sha256 file.iso               # sha256  <hex>
integration-hash -a sha256,blake3 -a lsh256 file.iso
integration-hash -a sha256 -f plain file.iso      # <hex>  file.iso  (sha256sum-style)
integration-hash -a md5,sha1 -f plain file.iso    # md5:<hex>  file.iso / sha1:<hex>  file.iso
integration-hash -f json file.iso                 # {"file": ..., "size": ..., "hashes": {...}}
integration-hash -a shake256 --xof-len 128 file.iso
cat file.iso | integration-hash -a sm3 -
integration-hash -a sha256 --verify "$EXPECTED_SHA256" file.iso && echo verified
```

`--verify` needs exactly one algorithm, given with `-a`. The comparison ignores letter case.
The expected value must have exactly that algorithm's digest length (for XOF algorithms, the
length set by `--xof-len`). A wrong length is an input error (exit 2), reported before the
file is read. `--list` cannot be combined with a file or any other option, so it never hides
a verification.

File names in `plain` output are written as raw bytes, escaped the way GNU coreutils does it:
if a name contains `\`, a newline or a carriage return, these become `\\`, `\n` and `\r`,
and the line starts with `\`. The output therefore works with `sha256sum -c`. In `json` output,
a file name that is not valid UTF-8 also gets a `"file_hex"` field with its exact bytes, because
`"file"` can only hold a lossy rendering.

Lossless file names are guaranteed on **Unix** only, where names are arbitrary bytes. On other
platforms such as Windows, a name that is not valid Unicode (for example, one with unpaired
UTF-16 surrogates) is printed lossily, with U+FFFD in place of the invalid parts, and has no
`"file_hex"` field. Valid Unicode names are exact everywhere.

Exit codes: `0` success / `OK`; `1` `--verify` mismatch; `2` error. Errors include a missing
or unreadable file, a directory, an unknown algorithm, an invalid `--xof-len` (for example
`0`) and a malformed `--verify` value. All errors print a message to stderr.

## Supported algorithms

| Name          | Algorithm                         | Output        | Standard                    | Implementation |
|---------------|-----------------------------------|---------------|-----------------------------|----------------|
| `sha256`      | SHA-256                           | 256-bit       | FIPS 180-4                  | `sha2` |
| `sha512`      | SHA-512                           | 512-bit       | FIPS 180-4                  | `sha2` |
| `sha3-256`    | SHA3-256                          | 256-bit       | FIPS 202                    | `sha3` |
| `sha3-512`    | SHA3-512                          | 512-bit       | FIPS 202                    | `sha3` |
| `shake128`    | SHAKE128 (XOF)                    | 32 B default  | FIPS 202                    | `shake` (RustCrypto) |
| `shake256`    | SHAKE256 (XOF)                    | 64 B default  | FIPS 202                    | `shake` (RustCrypto) |
| `blake2b`     | BLAKE2b-512                       | 512-bit       | RFC 7693                    | `blake2` |
| `blake2s`     | BLAKE2s-256                       | 256-bit       | RFC 7693                    | `blake2` |
| `blake3`      | BLAKE3 (hash mode, XOF)           | 32 B default  | BLAKE3 spec                 | `blake3` (official) |
| `lsh256`      | KISA LSH-256-256                  | 256-bit       | KS X 3262                   | **pure Rust, `src/lsh.rs`** |
| `lsh512`      | KISA LSH-512-512                  | 512-bit       | KS X 3262                   | **pure Rust, `src/lsh.rs`** |
| `sm3`         | SM3                               | 256-bit       | GB/T 32905-2016 (OSCCA)     | `sm3` |
| `streebog256` | Streebog-256                      | 256-bit       | GOST R 34.11-2012, RFC 6986 | `streebog` |
| `streebog512` | Streebog-512                      | 512-bit       | GOST R 34.11-2012, RFC 6986 | `streebog` |
| `ascon-hash`  | Ascon-Hash256                     | 256-bit       | NIST SP 800-232             | `ascon-hash` 0.4 |
| `md5`         | MD5 **[DEPRECATED - legacy only]**   | 128-bit    | RFC 1321                    | `md-5` |
| `sha1`        | SHA-1 **[DEPRECATED - legacy only]** | 160-bit    | FIPS 180-4                  | `sha1` |

MD5 and SHA-1 are broken for collision resistance. They are included only to check
existing legacy checksums.

### Ascon variant

`ascon-hash` is **Ascon-Hash256 as finalized in NIST SP 800-232** (implemented by
`ascon-hash` 0.4). It is **not** the pre-standard Ascon-Hash v1.2 from the CAESAR/LWC
submission, which uses a different IV and byte order and gives different digests. For
example, the empty-input digest is `0b3be585…4d92b2`, which matches the NIST KAT.

### KISA LSH

crates.io has no well-established, maintained LSH crate, so LSH-256-256 and LSH-512-512
are written in pure Rust from the KS X 3262 specification (`src/lsh.rs`): IVs, step
constants, rotation amounts, word permutation and message expansion. The code is tested
against 147 known-answer vectors per variant in `tests/data/`. The vectors were generated
with the KISA reference implementation (taken from the Crypto++ test suite) and include
messages from 0 to 65 536 bytes. The tests also check the KISA "abc" examples.

## Design

- `StreamHasher` trait (`update`, `finalize_hex`). Every algorithm is wrapped in it,
  including the RustCrypto `Digest` types, XOFs, BLAKE3 and LSH.
- Single pass: the input is read once, in 256 KiB chunks. When several algorithms are
  selected, each hasher runs on its own thread and gets shared read-only chunks through a
  bounded queue. Total time is about that of the slowest algorithm, and memory stays
  around a few MiB whatever the input size.
- Modules: `algorithm` (registry and metadata), `hasher` (trait and pipeline), `lsh`,
  `cli` (clap derive), `output` (text/plain/json/list), `app` (execution and exit codes).

## Tests

- `src/test_vectors.rs` checks all 17 algorithms against empty input, `"abc"` and a
  multi-block input of more than 256 bytes. Each vector is run one-shot, through the
  streaming reader with irregular 1–13-byte reads, and through the parallel pipeline.
  - Official sources: FIPS/RFC examples, the RFC 6986 Streebog examples M1/M2, the BLAKE3
    `test_vectors.json`, the NIST Ascon-Hash256 KAT and the KISA LSH KATs.
  - Other multi-block values are cross-checked against OpenSSL.
  - A few values have no published vector (Streebog and Ascon on `"abc"`, Streebog on the
    300-byte input). They are pinned as regression values and marked as such.
- `tests/cli.rs` runs the compiled binary end to end: `--algo all`, a single algorithm,
  repeated and comma-separated `-a`, every output format, `--xof-len`, stdin (`-`),
  `--verify` match and mismatch with exit codes, and the error cases.

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or <https://www.apache.org/licenses/LICENSE-2.0>)
- MIT license ([LICENSE-MIT](LICENSE-MIT) or <https://opensource.org/licenses/MIT>)

at your option.

The LSH known-answer vectors in `tests/data/` come from the Crypto++ test suite (public domain / Boost Software License 1.0).

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in this work by you, as defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or conditions.
