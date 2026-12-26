# Vendored `rust-fn-dsa`

This tree vendors version 0.3.0 of Thomas Pornin's Rust FN-DSA implementation
from <https://github.com/pornin/rust-fn-dsa>. Atho uses the `fn-dsa`,
`fn-dsa-comm`, `fn-dsa-kgen`, `fn-dsa-sign`, and `fn-dsa-vrfy` packages through
local path dependencies.

The upstream code is provided under the Unlicense; see [LICENSE](LICENSE).
Atho-specific consensus profiles and wrappers live in `crates/atho-crypto`, not
in this vendored tree.

When updating this dependency, preserve the upstream attribution and license,
review all cryptographic and serialization changes, regenerate the lockfile,
and rerun the consensus, known-answer, and compatibility tests.
