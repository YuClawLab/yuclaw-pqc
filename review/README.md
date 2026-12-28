# Independent reproduction

The ordinary Rust package and offline tests have no C, Go or OpenSSL build dependency. These optional comparisons need separate reference tools and sources. Run them in an isolated test workspace with public data only. No service or API keys are needed.

## GitHub source record

| Release source | Downloaded archive SHA-256 |
|---|---|
| [mldsa-native](https://github.com/pq-code-package/mldsa-native/releases/tag/v2.1.0) | `6983c47f9df878dc327d09bf512ccbf092b8077f8dcde8c7c4c43935f5220a5f` |
| [mlkem-native](https://github.com/pq-code-package/mlkem-native/releases/tag/v2.1.0) | `ae8d178cc14c15721644898cbe36234a434568306e8d5e3000e36b538f41d598` |
| [CIRCL](https://github.com/cloudflare/circl/releases/tag/v1.6.5) | `8f5d8dcfc7ac4ff1187f88480d46e65eec8740746837ca0ff2b7be5038fd250d` |

The hashes identify local downloads. They do not authenticate maintainers. Only the signature projects were executed. The C adapter uses the example's test RNG and is strictly for public fixtures. Never link it into products.

From the AJ 3 source root set REFS to an absolute directory holding the extracted release trees. The Go toolchain needs CIRCL's pinned go.mod dependencies. This experiment used Go 1.26.5 and the portable C example.

```sh
set -eu
p="$PWD"
d=$(mktemp -d)
(cd "$REFS/mldsa-native-2.1.0/examples/monolithic_build_multilevel" &&
 cc -O2 -std=c99 -Imldsa_native/ -I./ "$p/review/peers/peer.c" mldsa_native_all.c test_only_rng/*.c -o "$d/native")
(cd "$REFS/circl-1.6.5" && go build -mod=readonly -o "$d/circl" "$p/review/peers/peer.go")
for name in native circl; do
 YUCLAW_TEST_PEER="$d/$name" cargo test --release --frozen --test peers -- --ignored --nocapture
done
cargo test --release --frozen --test openssl -- --ignored --nocapture
```
