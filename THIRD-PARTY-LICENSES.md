# Third-party licences

Argus is MIT-licensed (`LICENSE`). This file lists what a build or an installation also depends on, with each component's licence as declared by its publisher. Nothing below is redistributed in this repository; `cargo build` and `scripts/fetch-model.sh` fetch it from the component's own publisher.

Recorded on 14 November 2026 from `cargo metadata --offline --locked --filter-platform x86_64-unknown-linux-gnu` over the shipped `Cargo.lock`: 209 crates outside this workspace, every one with a licence field, all permissive (MIT, Apache-2.0, ISC, BSD-2-Clause, BSD-3-Clause, Zlib, Unlicense, CC0-1.0, MIT-0, BSL-1.0, Unicode-3.0, CDLA-Permissive-2.0, mostly dual MIT or Apache-2.0). The exact set depends on the toolchain and target; regenerate with the same command.

## Components fetched outside Cargo

| Component | Licence | When fetched | Notes |
|---|---|---|---|
| ONNX Runtime shared library (Microsoft) | MIT | first `cargo build`, by the `ort` crate's `download-binaries` feature | linked by `fastembed` for in-process embeddings |
| SQLite | public domain | compiled from the `libsqlite3-sys` bundled source at build time | WAL store with FTS5 |
| `bge-small-en-v1.5` embedding model (BAAI) | MIT | `scripts/fetch-model.sh`, ONNX export `Xenova/bge-small-en-v1.5` at the pinned revision | optional; the export carries no separate licence tag; checksums in `scripts/model.sha256` |

## Crates resolved by `Cargo.lock` (Linux x86_64)

| Crate | Version | Licence (SPDX, as declared) |
|---|---|---|
| `ahash` | 0.8.12 | MIT OR Apache-2.0 |
| `aho-corasick` | 1.1.4 | Unlicense OR MIT |
| `allocator-api2` | 0.2.21 | MIT OR Apache-2.0 |
| `anstream` | 1.0.0 | MIT OR Apache-2.0 |
| `anstyle` | 1.0.14 | MIT OR Apache-2.0 |
| `anstyle-parse` | 1.0.0 | MIT OR Apache-2.0 |
| `anstyle-query` | 1.1.5 | MIT OR Apache-2.0 |
| `anyhow` | 1.0.103 | MIT OR Apache-2.0 |
| `arrayref` | 0.3.9 | BSD-2-Clause |
| `arrayvec` | 0.7.7 | MIT OR Apache-2.0 |
| `ascii` | 1.1.0 | Apache-2.0 OR MIT |
| `async-trait` | 0.1.89 | MIT OR Apache-2.0 |
| `autocfg` | 1.5.1 | Apache-2.0 OR MIT |
| `base64` | 0.13.1 | MIT/Apache-2.0 |
| `base64` | 0.22.1 | MIT OR Apache-2.0 |
| `bitflags` | 1.3.2 | MIT/Apache-2.0 |
| `bitflags` | 2.13.0 | MIT OR Apache-2.0 |
| `blake3` | 1.8.5 | CC0-1.0 OR Apache-2.0 OR Apache-2.0 WITH LLVM-exception |
| `byteorder` | 1.5.0 | Unlicense OR MIT |
| `bytes` | 1.12.0 | MIT |
| `castaway` | 0.2.4 | MIT |
| `cc` | 1.2.65 | MIT OR Apache-2.0 |
| `cfg-if` | 1.0.4 | MIT OR Apache-2.0 |
| `chrono` | 0.4.45 | MIT OR Apache-2.0 |
| `chunked_transfer` | 1.5.0 | MIT OR Apache-2.0 |
| `clap` | 4.6.1 | MIT OR Apache-2.0 |
| `clap_builder` | 4.6.0 | MIT OR Apache-2.0 |
| `clap_derive` | 4.6.1 | MIT OR Apache-2.0 |
| `clap_lex` | 1.1.0 | MIT OR Apache-2.0 |
| `codespan-reporting` | 0.13.1 | Apache-2.0 |
| `colorchoice` | 1.0.5 | MIT OR Apache-2.0 |
| `compact_str` | 0.9.1 | MIT |
| `constant_time_eq` | 0.4.2 | CC0-1.0 OR MIT-0 OR Apache-2.0 |
| `cpufeatures` | 0.3.0 | MIT OR Apache-2.0 |
| `crossbeam-channel` | 0.5.15 | MIT OR Apache-2.0 |
| `crossbeam-deque` | 0.8.6 | MIT OR Apache-2.0 |
| `crossbeam-epoch` | 0.9.18 | MIT OR Apache-2.0 |
| `crossbeam-utils` | 0.8.21 | MIT OR Apache-2.0 |
| `cxx` | 1.0.205 | MIT OR Apache-2.0 |
| `cxx-build` | 1.0.205 | MIT OR Apache-2.0 |
| `cxxbridge-flags` | 1.0.205 | MIT OR Apache-2.0 |
| `cxxbridge-macro` | 1.0.205 | MIT OR Apache-2.0 |
| `darling` | 0.20.11 | MIT |
| `darling` | 0.23.0 | MIT |
| `darling_core` | 0.20.11 | MIT |
| `darling_core` | 0.23.0 | MIT |
| `darling_macro` | 0.20.11 | MIT |
| `darling_macro` | 0.23.0 | MIT |
| `dary_heap` | 0.3.9 | MIT OR Apache-2.0 |
| `derive_builder` | 0.20.2 | MIT OR Apache-2.0 |
| `derive_builder_core` | 0.20.2 | MIT OR Apache-2.0 |
| `derive_builder_macro` | 0.20.2 | MIT OR Apache-2.0 |
| `dyn-clone` | 1.0.20 | MIT OR Apache-2.0 |
| `either` | 1.16.0 | MIT OR Apache-2.0 |
| `equivalent` | 1.0.2 | Apache-2.0 OR MIT |
| `errno` | 0.3.14 | MIT OR Apache-2.0 |
| `esaxx-rs` | 0.1.10 | Apache-2.0 |
| `fallible-iterator` | 0.3.0 | MIT/Apache-2.0 |
| `fallible-streaming-iterator` | 0.1.9 | MIT/Apache-2.0 |
| `fastembed` | 5.17.2 | Apache-2.0 |
| `fastrand` | 2.4.1 | Apache-2.0 OR MIT |
| `filetime` | 0.2.29 | MIT/Apache-2.0 |
| `find-msvc-tools` | 0.1.9 | MIT OR Apache-2.0 |
| `fnv` | 1.0.7 | Apache-2.0 / MIT |
| `foldhash` | 0.2.0 | Zlib |
| `futures` | 0.3.32 | MIT OR Apache-2.0 |
| `futures-channel` | 0.3.32 | MIT OR Apache-2.0 |
| `futures-core` | 0.3.32 | MIT OR Apache-2.0 |
| `futures-executor` | 0.3.32 | MIT OR Apache-2.0 |
| `futures-io` | 0.3.32 | MIT OR Apache-2.0 |
| `futures-macro` | 0.3.32 | MIT OR Apache-2.0 |
| `futures-sink` | 0.3.32 | MIT OR Apache-2.0 |
| `futures-task` | 0.3.32 | MIT OR Apache-2.0 |
| `futures-util` | 0.3.32 | MIT OR Apache-2.0 |
| `getrandom` | 0.2.17 | MIT OR Apache-2.0 |
| `getrandom` | 0.3.4 | MIT OR Apache-2.0 |
| `getrandom` | 0.4.3 | MIT OR Apache-2.0 |
| `hashbrown` | 0.14.5 | MIT OR Apache-2.0 |
| `hashbrown` | 0.16.1 | MIT OR Apache-2.0 |
| `hashbrown` | 0.17.1 | MIT OR Apache-2.0 |
| `hashlink` | 0.9.1 | MIT OR Apache-2.0 |
| `heck` | 0.5.0 | MIT OR Apache-2.0 |
| `hmac-sha256` | 1.1.14 | ISC |
| `http` | 1.4.2 | MIT OR Apache-2.0 |
| `httparse` | 1.10.1 | MIT OR Apache-2.0 |
| `httpdate` | 1.0.3 | MIT OR Apache-2.0 |
| `iana-time-zone` | 0.1.65 | MIT OR Apache-2.0 |
| `ident_case` | 1.0.1 | MIT/Apache-2.0 |
| `indexmap` | 2.14.0 | Apache-2.0 OR MIT |
| `inotify` | 0.9.6 | ISC |
| `inotify-sys` | 0.1.5 | ISC |
| `is_terminal_polyfill` | 1.70.2 | MIT OR Apache-2.0 |
| `itertools` | 0.14.0 | MIT OR Apache-2.0 |
| `itoa` | 1.0.18 | MIT OR Apache-2.0 |
| `libc` | 0.2.186 | MIT OR Apache-2.0 |
| `libsqlite3-sys` | 0.30.1 | MIT |
| `link-cplusplus` | 1.0.12 | MIT OR Apache-2.0 |
| `linux-raw-sys` | 0.12.1 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT |
| `lock_api` | 0.4.14 | MIT OR Apache-2.0 |
| `log` | 0.4.33 | MIT OR Apache-2.0 |
| `lzma-rust2` | 0.15.8 | Apache-2.0 |
| `macro_rules_attribute` | 0.2.2 | Apache-2.0 OR MIT OR Zlib |
| `macro_rules_attribute-proc_macro` | 0.2.2 | Apache-2.0 OR MIT OR Zlib |
| `matrixmultiply` | 0.3.10 | MIT/Apache-2.0 |
| `memchr` | 2.8.2 | Unlicense OR MIT |
| `minimal-lexical` | 0.2.1 | MIT/Apache-2.0 |
| `mio` | 0.8.11 | MIT |
| `mio` | 1.2.1 | MIT |
| `monostate` | 0.1.18 | MIT OR Apache-2.0 |
| `monostate-impl` | 0.1.18 | MIT OR Apache-2.0 |
| `ndarray` | 0.17.2 | MIT OR Apache-2.0 |
| `nom` | 7.1.3 | MIT |
| `notify` | 6.1.1 | CC0-1.0 |
| `num-complex` | 0.4.6 | MIT OR Apache-2.0 |
| `num-integer` | 0.1.46 | MIT OR Apache-2.0 |
| `num-traits` | 0.2.19 | MIT OR Apache-2.0 |
| `numkong` | 7.8.5 | Apache-2.0 |
| `once_cell` | 1.21.4 | MIT OR Apache-2.0 |
| `onig` | 6.5.3 | MIT |
| `onig_sys` | 69.9.3 | MIT |
| `ort` | 2.0.0-rc.12 | MIT OR Apache-2.0 |
| `ort-sys` | 2.0.0-rc.12 | MIT OR Apache-2.0 |
| `parking_lot` | 0.12.5 | MIT OR Apache-2.0 |
| `parking_lot_core` | 0.9.12 | MIT OR Apache-2.0 |
| `paste` | 1.0.15 | MIT OR Apache-2.0 |
| `pastey` | 0.2.3 | MIT OR Apache-2.0 |
| `percent-encoding` | 2.3.2 | MIT OR Apache-2.0 |
| `pin-project-lite` | 0.2.17 | Apache-2.0 OR MIT |
| `pkg-config` | 0.3.33 | MIT OR Apache-2.0 |
| `ppv-lite86` | 0.2.21 | MIT OR Apache-2.0 |
| `proc-macro2` | 1.0.106 | MIT OR Apache-2.0 |
| `quote` | 1.0.46 | MIT OR Apache-2.0 |
| `rand` | 0.9.4 | MIT OR Apache-2.0 |
| `rand_chacha` | 0.9.0 | MIT OR Apache-2.0 |
| `rand_core` | 0.9.5 | MIT OR Apache-2.0 |
| `rawpointer` | 0.2.1 | MIT/Apache-2.0 |
| `rayon` | 1.12.0 | MIT OR Apache-2.0 |
| `rayon-cond` | 0.4.0 | Apache-2.0/MIT |
| `rayon-core` | 1.13.0 | MIT OR Apache-2.0 |
| `ref-cast` | 1.0.25 | MIT OR Apache-2.0 |
| `ref-cast-impl` | 1.0.25 | MIT OR Apache-2.0 |
| `regex` | 1.12.4 | MIT OR Apache-2.0 |
| `regex-automata` | 0.4.14 | MIT OR Apache-2.0 |
| `regex-syntax` | 0.8.11 | MIT OR Apache-2.0 |
| `ring` | 0.17.14 | Apache-2.0 AND ISC |
| `rmcp` | 1.8.0 | Apache-2.0 |
| `rmcp-macros` | 1.8.0 | Apache-2.0 |
| `rusqlite` | 0.32.1 | MIT |
| `rustix` | 1.1.4 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT |
| `rustls` | 0.23.41 | Apache-2.0 OR ISC OR MIT |
| `rustls-pki-types` | 1.14.1 | MIT OR Apache-2.0 |
| `rustls-webpki` | 0.103.13 | ISC |
| `rustversion` | 1.0.22 | MIT OR Apache-2.0 |
| `ryu` | 1.0.23 | Apache-2.0 OR BSL-1.0 |
| `safetensors` | 0.8.0 | Apache-2.0 |
| `same-file` | 1.0.6 | Unlicense/MIT |
| `schemars` | 1.2.1 | MIT |
| `schemars_derive` | 1.2.1 | MIT |
| `scopeguard` | 1.2.0 | MIT OR Apache-2.0 |
| `scratch` | 1.0.9 | MIT OR Apache-2.0 |
| `serde` | 1.0.228 | MIT OR Apache-2.0 |
| `serde_core` | 1.0.228 | MIT OR Apache-2.0 |
| `serde_derive` | 1.0.228 | MIT OR Apache-2.0 |
| `serde_derive_internals` | 0.29.1 | MIT OR Apache-2.0 |
| `serde_json` | 1.0.150 | MIT OR Apache-2.0 |
| `shlex` | 2.0.1 | MIT OR Apache-2.0 |
| `signal-hook-registry` | 1.4.8 | MIT OR Apache-2.0 |
| `slab` | 0.4.12 | MIT |
| `smallvec` | 1.15.2 | MIT OR Apache-2.0 |
| `socket2` | 0.6.4 | MIT OR Apache-2.0 |
| `socks` | 0.3.4 | MIT/Apache-2.0 |
| `spm_precompiled` | 0.1.4 | Apache-2.0 |
| `static_assertions` | 1.1.0 | MIT OR Apache-2.0 |
| `strsim` | 0.11.1 | MIT |
| `subtle` | 2.6.1 | BSD-3-Clause |
| `syn` | 2.0.118 | MIT OR Apache-2.0 |
| `syn` | 3.0.9 | MIT OR Apache-2.0 |
| `tempfile` | 3.27.0 | MIT OR Apache-2.0 |
| `termcolor` | 1.4.1 | Unlicense OR MIT |
| `thiserror` | 1.0.69 | MIT OR Apache-2.0 |
| `thiserror` | 2.0.18 | MIT OR Apache-2.0 |
| `thiserror-impl` | 1.0.69 | MIT OR Apache-2.0 |
| `thiserror-impl` | 2.0.18 | MIT OR Apache-2.0 |
| `tiny_http` | 0.12.0 | MIT OR Apache-2.0 |
| `tokenizers` | 0.22.2 | Apache-2.0 |
| `tokio` | 1.52.3 | MIT |
| `tokio-macros` | 2.7.0 | MIT |
| `tokio-util` | 0.7.18 | MIT |
| `tracing` | 0.1.44 | MIT |
| `tracing-attributes` | 0.1.31 | MIT |
| `tracing-core` | 0.1.36 | MIT |
| `unicode-ident` | 1.0.24 | (MIT OR Apache-2.0) AND Unicode-3.0 |
| `unicode-normalization-alignments` | 0.1.12 | MIT/Apache-2.0 |
| `unicode-segmentation` | 1.13.3 | MIT OR Apache-2.0 |
| `unicode-width` | 0.2.2 | MIT OR Apache-2.0 |
| `unicode_categories` | 0.1.1 | MIT OR Apache-2.0 |
| `untrusted` | 0.9.0 | ISC |
| `ureq` | 3.3.0 | MIT OR Apache-2.0 |
| `ureq-proto` | 0.6.0 | MIT OR Apache-2.0 |
| `usearch` | 2.26.5 | Apache-2.0 |
| `utf8-zero` | 0.8.1 | MIT OR Apache-2.0 |
| `utf8parse` | 0.2.2 | Apache-2.0 OR MIT |
| `vcpkg` | 0.2.15 | MIT/Apache-2.0 |
| `version_check` | 0.9.5 | MIT/Apache-2.0 |
| `walkdir` | 2.5.0 | Unlicense/MIT |
| `webpki-roots` | 1.0.8 | CDLA-Permissive-2.0 |
| `zerocopy` | 0.8.52 | BSD-2-Clause OR Apache-2.0 OR MIT |
| `zeroize` | 1.9.0 | Apache-2.0 OR MIT |
| `zmij` | 1.0.21 | MIT |
