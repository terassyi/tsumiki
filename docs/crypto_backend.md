# Cryptographic Backend (tsumiki-crypto)

This document records the design decisions for tsumiki's cryptographic backend,
the foundation for signature verification (and later signing). It corresponds to
milestone **M2** in the [Roadmap](./ROADMAP.md).

> Status: **design agreed, not yet implemented.**

## Goals

- Provide sign/verify primitives (RSA, ECDSA P-256/384/521, Ed25519) so that
  higher milestones (signature verification, certificate validation, signing,
  OCSP, CMS, PKCS#12) can build on a single, well-tested layer.
- Make the crypto library **pluggable / swappable**, the way rustls does.
- Ship a working default without forcing every consumer to make a choice.

## Default Backend

- The **default backend is `aws-lc-rs`**, following rustls.
- The backend is pluggable: `ring` and a pure-Rust RustCrypto backend are also
  planned and can be selected instead once implemented.

### "pure Rust" is not compromised

tsumiki describes itself as a *pure Rust implementation*. Defaulting to
`aws-lc-rs` (which contains C/assembly) does **not** break that claim: "pure
Rust" refers to tsumiki's own code being Rust, not to the purity of its
dependencies. This is exactly the stance rustls takes — it is a "pure Rust TLS
implementation" while defaulting to `aws-lc-rs`. A consumer who needs a fully
pure-Rust dependency tree can select the RustCrypto backend.

## Scope: verify first

The first cut implements **signature verification only**. The signing side
(key provider, signing keys, signers, secure random) is deferred to the
key-generation / certificate-signing milestones (M6/M7), at which point it will
mirror rustls's `SigningKey` / `Signer` / `KeyProvider` / `SecureRandom`
shapes as tsumiki's own traits.

## Crate Structure

The providers are split into **separate crates** (mirroring rustls `0.24-dev`),
rather than feature-gated modules inside a single crate. To keep the repository
root uncluttered, all crypto crates are grouped as sibling directories under
`crypto/` and registered directly in the root workspace `Cargo.toml` (no nested
`crypto/Cargo.toml`):

| Directory | Crate | Role |
|---|---|---|
| `pkix-types/` | **tsumiki-pkix-types** | Pure PKIX data types (`AlgorithmIdentifier`, `SubjectPublicKeyInfo`, etc.). No crypto traits. |
| `crypto/core/` | **tsumiki-crypto** | Verification trait, `CryptoProvider` / builder, error types, OID/parameter matchers; (later) signing traits. Zero crypto library dependencies. |
| `crypto/aws-lc-rs/` | **tsumiki-crypto-aws-lc-rs** | Default backend; trait impls + `default_provider()` + `pub use tsumiki_crypto;` |
| `crypto/ring/` | **tsumiki-crypto-ring** | `ring` backend (future) |
| `crypto/rustcrypto/` | **tsumiki-crypto-rustcrypto** | Pure-Rust backend over RustCrypto crates (future) |
| `crypto/conformance/` | **tsumiki-crypto-conformance** | Unpublished (`publish = false`) inverted-dependency conformance test suite shared across backends |

Unlike rustls — which places `SignatureVerificationAlgorithm` in
`rustls-pki-types` to avoid a cycle between `rustls` and `rustls-webpki` —
tsumiki has a strictly acyclic `x509 --> tsumiki-crypto --> pkix-types` graph.
Consolidating all crypto abstractions inside **`tsumiki-crypto`** keeps
`pkix-types` purely data-focused while giving consumers and custom backend
implementors a single abstraction crate.

Placing `crypto/core/` and each backend (`crypto/aws-lc-rs/`, etc.) as sibling
directories (rather than nesting backends under the `tsumiki-crypto` package
root) also prevents path-based release tools (`release-plz`) from treating
backend edits as changes to `tsumiki-crypto`. For `crypto/conformance/`, tests
live under `src/lib.rs` (`#[cfg(test)]`) so they run automatically under
`just test` (`--lib`), internal `tsumiki-*` dependencies declare both `version`
and `path` (`tools/check-versions.rs`), and the crate is explicitly excluded in
`.github/release-plz.toml`.

### Why separate crates (not a single crate with feature-gated modules)

| Aspect | Separate crates under `crypto/` (chosen) | Single crate + features (rejected) |
|---|---|---|
| Dependency isolation | Depend only on the backend crate you use; zero C/asm leakage via Cargo feature unification | Cargo features are additive/unified — another crate enabling `aws-lc-rs` pulls the C build in |
| Pure-Rust guarantee | Depending only on `tsumiki-crypto-rustcrypto` guarantees pure Rust | Hard to guarantee across the whole dependency graph |
| SemVer & MSRV isolation | Pre-1.0 backend churn (`ring`, RustCrypto) stays local to that backend crate | Any backend's breaking bump or MSRV raise ripples into `tsumiki-crypto` and `x509` |
| Multiple backends | One backend per crate; zero conflict, equal footing for 3rd-party HSM/KMS providers | Shared manifest; `--all-features` conflicts with FIPS and bloats CI matrices |
| Repository root cleanliness | Single `crypto/` directory at repo root (`crypto/core`, `crypto/aws-lc-rs`, ...) | Single `crypto/` directory |

### Dependency direction

Arrows point from a crate to what it depends on (`A --> B` means "A depends on
B").

```mermaid
graph TD
    app["application / CLI"] --> x509["tsumiki-x509"]
    app --> awslc["tsumiki-crypto-aws-lc-rs<br/>(default backend)"]

    conf["tsumiki-crypto-conformance<br/>(publish = false)"] -.-> crypto
    conf -.-> awslc

    x509 --> crypto["tsumiki-crypto<br/>(crypto/core)"]
    x509 --> pkix["tsumiki-pkix-types"]

    awslc --> crypto
    awslc --> pkix
    awslc --> awslclib["aws-lc-rs"]

    ring["tsumiki-crypto-ring"] --> crypto
    ring --> pkix
    ring --> ringlib["ring"]

    rc["tsumiki-crypto-rustcrypto"] --> crypto
    rc --> pkix
    rc --> rclibs["rsa / p256 / p384 / p521 / ecdsa / ed25519-dalek / sha2"]

    crypto --> pkix
```

`tsumiki-crypto-ring` and `tsumiki-crypto-rustcrypto` are planned as
alternative backends; the application selects one by depending on it instead of
`tsumiki-crypto-aws-lc-rs`.

Backend crates depend on their crypto library plus `tsumiki-crypto` and
`tsumiki-pkix-types`. They implement the verification trait directly and must
**not** expose any underlying crypto-library types or errors in their public
API.

**`x509` always depends only on the pure abstraction (`tsumiki-crypto` +
`tsumiki-pkix-types`), never on a backend crate.** Because `tsumiki-crypto`
carries zero cryptographic library dependencies, `x509` does not need a
`verify` feature gate; parse-only consumers remain 100% pure Rust with no C
toolchain required.

## The Verification Trait

The verification trait lives in **`tsumiki-crypto`** (`crypto/core/`) and
matches directly against [`tsumiki_pkix_types::AlgorithmIdentifier`]:

```rust
// in tsumiki-crypto
pub trait SignatureVerificationAlgorithm: Send + Sync + std::fmt::Debug {
    /// Human-readable identifier (e.g., "RSA_PKCS1_SHA256") for logging/debugging.
    fn name(&self) -> &'static str;

    /// Returns whether this verifier handles the (public key, signature) algorithm pair.
    fn matches(
        &self,
        public_key_alg: &AlgorithmIdentifier,
        signature_alg: &AlgorithmIdentifier,
    ) -> bool;

    /// Verifies `signature` over `message` using `public_key`.
    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature>;
}
```

Using a `matches` predicate (rather than returning `&AlgorithmIdentifier` or
introducing a duplicate `const` DER wrapper) fits `tsumiki-pkix-types` naturally
— `ObjectIdentifier` and `AlgorithmIdentifier` are heap-allocated — and handles
real-world PKIX parameter rules cleanly:

- **RSA PKCS#1 v1.5**:
  - Signature algorithm OIDs (`sha256/384/512WithRSAEncryption`): accept both
    `Some(AlgorithmParameters::Null)` and omitted `None` per RFC 4055 §5;
    reject `Other`.
  - SPKI `rsaEncryption`: RFC 3279 §2.3.1 / RFC 4055 §1.2 specify `Null`, while
    verification `matches()` pragmatically also accepts omitted `None` for
    legacy interoperability and rejects `Other`.
  - This relaxation applies **only** to `matches()` during verification: M3's
    `tbs.signature == outer.signature_algorithm` check (RFC 5280 §4.1.1.2)
    compares strictly without normalizing `None` vs `Some(Null)`, and future
    signing/encoding (M6/M7) always emits `Some(AlgorithmParameters::Null)`.
- **ECDSA**: requires the matching `NamedCurve` on `ecPublicKey` (RFC 5480) and
  strictly `None` on `ecdsa-with-SHA*` (RFC 5758). Default providers pair
  matching curve/hash strengths (P-256/SHA-256, P-384/SHA-384, P-521/SHA-512);
  cross-hash combinations are excluded by default.
- **Ed25519**: strictly `None` on both public key and signature algorithm
  (RFC 8410).
- **Future RSA-PSS**: fixed parameter sets can be matched cleanly in `matches`
  without breaking the trait.

### Byte-encoding & Cross-Backend Verification Contract

- **Byte encodings**:
  - `public_key`: raw bytes of `SubjectPublicKeyInfo.subjectPublicKey` (`BIT
    STRING` contents — PKCS#1 `RSAPublicKey` DER for RSA, uncompressed SEC1
    point `0x04 || X || Y` for ECDSA, raw 32-byte key for Ed25519; **not** a
    full SPKI DER wrapper).
  - `message`: exact to-be-signed bytes (e.g., `Certificate::tbs_der()`,
    `CertificateList::tbs_der()`).
  - `signature`: raw bytes of `signatureValue` (`BIT STRING` contents — raw
    bytes for RSA/Ed25519, ASN.1 DER `Ecdsa-Sig-Value` for ECDSA).
- **Default security policy (all backends, enforced by `tsumiki-crypto-conformance`)**:
  - **Weak algorithms rejected by default**: MD5, SHA-1, and RSA keys smaller
    than 2048 bits are excluded from every backend's `default_provider()`.
  - **RSA key bounds**: modulus length MUST be within `2048..=8192` bits
    (matching `aws-lc-rs` / `ring` and preventing CPU DoS from oversized keys
    in future RustCrypto backends), and invalid public exponents (even or `< 3`)
    MUST be rejected.
  - **ECDSA (`Ecdsa-Sig-Value`)**: MUST require strict DER encoding (rejecting
    non-minimal lengths/integers, negative values, trailing bytes, and zero or
    out-of-range `r`/`s`) while **accepting both low-`s` and high-`s`**
    signatures for X.509 CA interoperability.
  - **Ed25519 (RFC 8032 §5.1.7)**: MUST enforce exact lengths (32-byte public
    key, 64-byte signature) and reject malleable scalars `S >= L`. Where
    backends differ on small-order or non-canonical point encodings (cofactored
    vs cofactorless verification), `tsumiki-crypto-conformance` classifies and
    documents the exact behavior against RFC 8032 / Wycheproof vectors.
- **Caller responsibilities (`tsumiki-x509` in M3)**:
  - Check `BitString::unused_bits() == 0` on both `subject_public_key` and
    `signature_value`.
  - Verify `tbs.signature == outer.signature_algorithm` strictly per RFC 5280
    §4.1.1.2 / §5.1.1.2.

## The Provider & Errors

`tsumiki-crypto` defines `CryptoProvider`, `CryptoProviderBuilder`,
`InvalidSignature`, `UnsupportedAlgorithm`, and `#[non_exhaustive] pub enum
Error`:

```rust
// in tsumiki-crypto
#[derive(Debug, Clone)]
pub struct CryptoProvider {
    inner: Arc<CryptoProviderInner>, // private: O(1) clone, non-breaking M6/M7 growth
}

impl CryptoProvider {
    pub fn builder() -> CryptoProviderBuilder { /* ... */ }
    pub fn to_builder(&self) -> CryptoProviderBuilder { /* ... */ }
    pub fn verification_algorithms(&self) -> &[Arc<dyn SignatureVerificationAlgorithm>] { /* ... */ }

    /// First-match-wins lookup in registration order.
    pub fn find_verification_algorithm(
        &self,
        public_key_alg: &AlgorithmIdentifier,
        signature_alg: &AlgorithmIdentifier,
    ) -> Option<&dyn SignatureVerificationAlgorithm> { /* ... */ }

    pub fn verify_signature(
        &self,
        public_key_alg: &AlgorithmIdentifier,
        public_key: &[u8],
        signature_alg: &AlgorithmIdentifier,
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), Error> { /* ... */ }
}
```

Keeping `CryptoProvider`'s fields private inside `Arc<CryptoProviderInner>`
allows M6/M7 (`KeyProvider`, `SecureRandom`, signing algorithms) to be added
without breaking changes while keeping `CryptoProvider::clone()` O(1).
`CryptoProvider` intentionally does not implement `Default` to avoid accidental
empty providers.

`Error::UnsupportedAlgorithm(Box<UnsupportedAlgorithm>)` retains both the
public-key and signature `AlgorithmIdentifier`s so curve mismatches and
parameter errors remain diagnosable without inflating `size_of::<Error>()`.

rustls's `SignatureScheme` → algorithm mapping is a TLS-negotiation concern and
is intentionally **not** modeled here; a certificate/CRL toolkit only needs the
`(public_key_alg, signature_alg)` lookup.

## Backend Crates

Each backend crate implements `SignatureVerificationAlgorithm` for its
supported algorithms, re-exports `tsumiki_crypto`, exposes individual verifier
types under `verify::*` for custom `CryptoProviderBuilder` composition, and
provides a `LazyLock`-cached `default_provider()` function (O(1) after first
call, avoiding unnecessary `const` constraints):

```rust
// in tsumiki-crypto-aws-lc-rs
pub use tsumiki_crypto;

pub fn default_provider() -> tsumiki_crypto::CryptoProvider { /* LazyLock-cached */ }

pub mod verify {
    pub struct Ed25519;
    pub struct EcdsaP256Sha256;
    pub struct RsaPkcs1Sha256;
    // plus SHA-384/512 and P-384/P-521
}
```

Because `aws-lc-rs` implicitly accepts SPKI DER wrappers and compressed EC
points, `tsumiki-crypto-aws-lc-rs` explicitly validates raw key shapes before
delegating so behavior stays consistent across backends. Its workspace
dependency matches `rustls 0.23` (`default-features = false`, `aws-lc-sys` +
`prebuilt-nasm`) so `aws-lc-sys` is never compiled twice in the workspace.

## x509 Integration

`x509` depends only on the abstraction (`tsumiki-crypto` + `tsumiki-pkix-types`)
and exposes signature verification as a thin adapter that **receives** a
`CryptoProvider` — it never names a backend crate:

```rust
// in x509 — backend-agnostic (Milestone M3)
use tsumiki_crypto::CryptoProvider;
use tsumiki_pkix_types::SubjectPublicKeyInfo;

impl Certificate {
    pub fn verify_signature(
        &self,
        provider: &CryptoProvider,           // backend injected by the caller
        issuer_spki: &SubjectPublicKeyInfo,
    ) -> Result<(), Error>;
}
```

`verify_signature` checks `unused_bits == 0` on both `subject_public_key` and
`signature_value`, enforces strict outer/inner signature algorithm equality,
extracts `tbs_der()`, the issuer's public key, and `signatureValue`, and
delegates to `provider.verify_signature(...)`. If `tbs_der()` is `None` (e.g.,
objects constructed from `Element` or `serde` rather than DER/PEM bytes),
verification MUST fail closed with an explicit error and **never** fall back to
re-encoding parsed structs. `CertificateList` (CRL) gets the same treatment.

The **application (or CLI)** is what chooses a backend — by depending on the
corresponding backend crate and passing its `default_provider()`:

```rust
// in the application / CLI — picks the backend here
let provider = tsumiki_crypto_aws_lc_rs::default_provider();
cert.verify_signature(&provider, &issuer_spki)?;
```

### Swapping the backend

Because `x509` only knows the `CryptoProvider` abstraction, swapping backends
is a change **at the call site only** — `x509` and `tsumiki-crypto` are
untouched:

```rust
let provider = tsumiki_crypto_ring::default_provider();        // ring (future)
// or
let provider = tsumiki_crypto_rustcrypto::default_provider();  // pure Rust (future)
cert.verify_signature(&provider, &issuer_spki)?;
```

A custom backend works the same way: implement
`SignatureVerificationAlgorithm`, assemble a `CryptoProvider` via
`CryptoProvider::builder()`, and pass it in.

This mirrors rustls: the core `rustls` crate does not depend on
`rustls-aws-lc-rs`; the application selects a provider crate and injects it
(`builder_with_provider` / `install_default`). In tsumiki, "pass a
`&CryptoProvider` argument" is that injection point.

## References

- [Roadmap](./ROADMAP.md) — milestone M2 and its dependencies
- rustls `0.24-dev` crate split: `rustls`, `rustls-aws-lc-rs`, `rustls-ring`,
  `rustls-post-quantum`
- [rustls issue #1920](https://github.com/rustls/rustls/issues/1920) — moving
  built-in providers to separate crates
- [RFC 3279](https://datatracker.ietf.org/doc/html/rfc3279) /
  [RFC 4055](https://datatracker.ietf.org/doc/html/rfc4055) — RSA PKCS#1 v1.5
  key/signature algorithm identifiers and parameter handling
- [RFC 5280](https://datatracker.ietf.org/doc/html/rfc5280) — X.509 / CRL
  signature fields (`signatureAlgorithm`, `signatureValue`)
- [RFC 5480](https://datatracker.ietf.org/doc/html/rfc5480) /
  [RFC 5758](https://datatracker.ietf.org/doc/html/rfc5758) /
  [RFC 8032](https://datatracker.ietf.org/doc/html/rfc8032) /
  [RFC 8410](https://datatracker.ietf.org/doc/html/rfc8410) — ECDSA and Ed25519
  signatures and algorithm identifiers

