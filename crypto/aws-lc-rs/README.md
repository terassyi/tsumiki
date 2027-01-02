# tsumiki-crypto-aws-lc-rs

`aws-lc-rs` cryptographic backend for the **tsumiki** PKI toolkit.

Provides [`AwsLcProvider`] and `const DEFAULT_PROVIDER` implementing
`tsumiki_crypto::SignatureVerifier` without exposing `aws-lc-rs` types in its
public API.

See `docs/crypto_backend.md` for the architecture and cross-backend contract.
