# tsumiki-crypto

Backend-agnostic cryptographic abstractions for **tsumiki** with **zero cryptographic library dependencies**:

- `VerificationScheme` / `VerificationAlgorithm` — Open-Closed ADT for standard PKIX schemes and custom OIDs.
- `SubjectPublicKeyBytes`, `TbsBytes`, `SignatureBytes`, `VerificationInput` — validated zero-cost borrowed newtypes.
- `VerifyError` — `Copy` error algebra separating `UnsupportedAlgorithm` from non-fallback failures.
- `SignatureVerifier` — object-safe verification trait with blanket impls for `&V`, `Box<V>`, and `Arc<V>`.

Concrete backends (e.g. `tsumiki-crypto-aws-lc-rs`) live in separate crates. License: MIT.
