# Attribution and dependency boundary

Copyright (c) 2026 YuClaw contributors

YuClaw's original source files in this YuClaw PQC distribution are licensed under the [Mozilla Public License 2.0](LICENSE) (SPDX identifier `MPL-2.0`). This includes the Rust library, CLI, optional Go transport and project-authored examples and test tools. Other YuClaw products have separate licenses. Third-party materials retain their own terms.

## Implementation references

The implementation follows FIPS 204 and FIPS 202. The developers reviewed an upstream signing implementation before writing this code. The upstream signing package is distributed separately. Its [copyright and permission notice](https://docs.rs/crate/ml-dsa/0.1.3/source/LICENSE-MIT) is available with that package. No endorsement is implied.

The library and CLI use getrandom and zeroize. The [dependency inventory](docs/dependencies.json) lists package versions, archive hashes, registry links and licenses, including target-specific dependencies.

The test corpus is repacked public [NIST ACVP-Server data](https://github.com/usnistgov/ACVP-Server/tree/65370b8/gen-val/json-files). It contains published example seeds and expanded private keys. They are intentionally public test values and must never be used for real signatures. No user keys, production records or original attachments are included.

OpenSSL is an optional external interoperability test peer. The library does not link OpenSSL.

Additional public test data originate from [NIST ACVP-Server 3adf083](https://github.com/usnistgov/ACVP-Server/tree/3adf0837732eab0f801b387692b2db2166687208/gen-val/json-files). The C and Go adapters require separately obtained external reference sources. See [the source record](review/README.md). These optional test adapters are separate from the YuClaw library.

AJ 4's optional Go transport uses the Go standard library. The Go Project retains its [licence](https://go.dev/LICENSE). No Go source distribution, compiled Go runtime or OpenSSL binary is bundled. Rust dependencies are unchanged.
