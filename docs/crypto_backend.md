# Cryptographic Backend (tsumiki-crypto)

This document records the design decisions for tsumiki's cryptographic backend,
the foundation for signature verification (and later signing). It corresponds to
milestone **M2** in the [Roadmap](./ROADMAP.md).

> Status: **M2 shipped** (`tsumiki-crypto` and `tsumiki-crypto-aws-lc-rs` implemented; `ring` / RustCrypto backends, shared `crypto/conformance/` crate, and M3 `tsumiki-x509` integration follow separately).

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

The first cut implements **signature verification only** as a pure,
deterministic capability (`SignatureVerifier`). Effectful capabilities —
`SecureRandom`, `KeyGenerator<Spec>`, and `Signer` / `SigningKey` — are
deferred to M6/M7 as separate orthogonal traits so that backends with partial
capabilities (for example, `ring` lacking RSA key generation) fail at
**compile time** rather than runtime.

## Crate Structure

The providers are split into **separate crates** (mirroring rustls `0.24-dev`),
rather than feature-gated modules inside a single crate. To keep the repository
root uncluttered, all crypto crates are grouped as sibling directories under
`crypto/` and registered directly in the root workspace `Cargo.toml` (no nested
`crypto/Cargo.toml`):

| Directory | Crate | Role |
|---|---|---|
| `pkix-types/` | **tsumiki-pkix-types** | Pure PKIX data types (`AlgorithmIdentifier`, `SubjectPublicKeyInfo`, etc.). No crypto traits. |
| `crypto/core/` | **tsumiki-crypto** | `VerificationScheme` / `VerificationAlgorithm` (Open-Closed ADT with strict 3-stage `parse()`), validated `VerificationInput` newtypes, `VerifyError`, and `SignatureVerifier` capability trait; (later) optional verifier combinators and orthogonal signing/keygen traits. Zero crypto library dependencies. |
| `crypto/aws-lc-rs/` | **tsumiki-crypto-aws-lc-rs** | Default backend: `pub struct AwsLcProvider`, `pub const DEFAULT_PROVIDER`, `SignatureVerifier` impl, `pub use tsumiki_crypto;`, and end-to-end PKIX DER integration tests (`tests/pkix_integration.rs`). |
| `crypto/ring/` | **tsumiki-crypto-ring** | `ring` backend (`RingProvider`, future) |
| `crypto/rustcrypto/` | **tsumiki-crypto-rustcrypto** | Pure-Rust backend over RustCrypto crates (`RustCryptoProvider`, future) |
| `crypto/conformance/` | **tsumiki-crypto-conformance** | Unpublished (`publish = false`) inverted-dependency conformance test suite (future — to be introduced alongside Backend #2) |

Unlike rustls — which places `SignatureVerificationAlgorithm` in
`rustls-pki-types` to avoid a cycle between `rustls` and `rustls-webpki` —
tsumiki has a strictly acyclic `x509 --> tsumiki-crypto --> pkix-types` graph.
Consolidating all crypto abstractions inside **`tsumiki-crypto`** keeps
`pkix-types` purely data-focused while giving consumers and custom backend
implementors a single abstraction crate.

Placing `crypto/core/` and each backend (`crypto/aws-lc-rs/`, etc.) as sibling
directories (rather than nesting backends under the `tsumiki-crypto` package
root) also prevents path-based release tools (`release-plz`) from treating
backend edits as changes to `tsumiki-crypto`. In M2, end-to-end DER SPKI
integration tests live directly in `crypto/aws-lc-rs/tests/pkix_integration.rs`
(run automatically under `just test`, which invokes `--tests`). Once a second
backend crate lands, cross-backend vectors will be moved into an unpublished
`crypto/conformance/` crate excluded in `.github/release-plz.toml`, with
internal `tsumiki-*` dependencies declaring both `version` and `path`
(`tools/check-versions.rs`).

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
B"). Dashed edges denote planned M3+ / Backend #2+ integrations.

```mermaid
graph TD
    app["downstream application"] --> x509["tsumiki-x509"]
    app --> awslc["tsumiki-crypto-aws-lc-rs<br/>(default backend)"]

    cli["tsumiki-cli"] --> x509
    cli -. "M3" .-> awslc

    conf["tsumiki-crypto-conformance<br/>(future, publish = false)"] -.-> crypto
    conf -.-> awslc

    x509 -. "M3" .-> crypto["tsumiki-crypto<br/>(crypto/core)"]
    x509 --> pkix["tsumiki-pkix-types"]

    awslc --> crypto
    awslc --> awslclib["aws-lc-rs"]

    ring["tsumiki-crypto-ring (future)"] -.-> crypto
    ring -.-> ringlib["ring"]

    rc["tsumiki-crypto-rustcrypto (future)"] -.-> crypto
    rc -.-> rclibs["rsa / p256 / p384 / p521 / ecdsa / ed25519-dalek / sha2"]

    crypto --> pkix
```

`tsumiki-crypto-ring` and `tsumiki-crypto-rustcrypto` are planned as
alternative backends; the application selects one by depending on it instead of
`tsumiki-crypto-aws-lc-rs`.

Backend crates depend on their crypto library plus `tsumiki-crypto` (never
exposing any underlying crypto-library types or errors in their public API;
`tsumiki-pkix-types` is only needed as a dev-dependency or if a backend handles
`Custom` OIDs).

**`x509` always depends only on the pure abstraction (`tsumiki-crypto` +
`tsumiki-pkix-types`), never on a backend crate.** Because `tsumiki-crypto`
carries zero cryptographic library dependencies, `x509` does not need a
`verify` feature gate; parse-only consumers remain 100% pure Rust with no C
toolchain required.

## Core Type Design (`tsumiki-crypto`)

All cryptographic abstractions live in **`tsumiki-crypto`** (`crypto/core/`).
The design follows *Parse, Don't Validate*, *Standard Trait First* (`From`,
`TryFrom`, `AsRef`, `Display`), and capability-trait separation:

### 1. Parse-Once Open-Closed Algorithm ADT

Rather than having every backend independently parse `AlgorithmIdentifier`
(which risks parser differentials across backends and forces linear scans),
`tsumiki-crypto` parses `(public_key_alg, signature_alg)` **once** at the
boundary into an Open-Closed ADT:

```rust
// in tsumiki-crypto
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DigestAlgorithm {
    Sha256,
    Sha384,
    Sha512,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum EcCurve {
    P256,
    P384,
    P521,
}

/// Closed standard ADT eliminating invalid (key, signature) pairings by construction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum VerificationScheme {
    RsaPkcs1(DigestAlgorithm),
    Ecdsa { curve: EcCurve, digest: DigestAlgorithm },
    Ed25519,
    // Future: RsaPss { digest, mgf1_digest, salt_len }, Ed448, MlDsa65, ...
}

/// Fast, strictly validated standard schemes + open escape hatch for custom OIDs / HSM / PQC.
/// Implements `Display` and `From<VerificationScheme>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerificationAlgorithm<'a> {
    Known(VerificationScheme),
    Custom {
        public_key_alg: &'a AlgorithmIdentifier,
        signature_alg: &'a AlgorithmIdentifier,
    },
}
```

`VerificationAlgorithm::parse(public_key_alg, signature_alg)` is the single
source of truth for RFC parameter rules:

- **Three-stage parse contract (anti-downgrade & key/algorithm confusion defense)**:
  1. **Malformed parameters on any recognized OID**: if any recognized standard
     OID carries RFC-invalid parameters (e.g., `Some(_)` on Ed25519 or
     `ecdsa-with-SHA*`, omitted / `Null` / non-OID `specifiedCurve` on
     `ecPublicKey`, `Other` on RSA), `parse` MUST fail closed with
     `Err(VerifyError::InvalidParameters)` and **never** fall back to `Custom`.
  2. **Cross-family mismatch between known OIDs**: if both OIDs are recognized
     standard OIDs belonging to incompatible families (e.g., `rsaEncryption` +
     `ecdsa-with-SHA256`, `ecPublicKey` + `sha256WithRSAEncryption`, `Ed25519`
     + non-Ed25519 known signature), `parse` MUST fail closed with
     `Err(VerifyError::InvalidParameters)` and **never** fall back to `Custom`.
  3. **Custom escape hatch**: `Ok(VerificationAlgorithm::Custom { .. })` is
     returned **only** when all recognized OIDs have RFC-valid parameters and
     at least one OID (or `ecPublicKey`'s `namedCurve` OID) lies outside
     `VerificationScheme` (e.g., `rsaEncryption(Null)` + `id-RSASSA-PSS` /
     `sha1WithRSAEncryption`, or `ecPublicKey(brainpoolP256r1 / secp256k1)` +
     `ecdsa-with-SHA256(None)`). Every backend's `DEFAULT_PROVIDER` rejects all
     `Custom` values with `VerifyError::UnsupportedAlgorithm`, so weak or
     unrecognized algorithms are never accepted by default.
- **RSA PKCS#1 v1.5**:
  - Signature algorithm OIDs (`sha256/384/512WithRSAEncryption`): accept both
    `Some(AlgorithmParameters::Null)` and omitted `None` per RFC 4055 §5;
    reject `Other`.
  - SPKI `rsaEncryption`: RFC 3279 §2.3.1 / RFC 4055 §1.2 specify `Null`, while
    verification `parse` pragmatically also accepts omitted `None` for legacy
    interoperability and rejects `Other`.
  - This relaxation applies **only** to `VerificationAlgorithm::parse`: M3's
    `tbs.signature == outer.signature_algorithm` check (RFC 5280 §4.1.1.2)
    compares strictly without normalizing `None` vs `Some(Null)`, and future
    signing/encoding (M6/M7) always emits `Some(AlgorithmParameters::Null)`.
- **ECDSA**: requires `NamedCurve` on `ecPublicKey` (RFC 5480) and strictly
  `None` on `ecdsa-with-SHA*` (RFC 5758). While `VerificationScheme::Ecdsa`
  can represent any `(curve, digest)` pair, each backend's `DEFAULT_PROVIDER`
  accepts only matched strengths (`P-256/SHA-256`, `P-384/SHA-384`,
  `P-521/SHA-512`) and rejects cross-hash pairings as `UnsupportedAlgorithm`.
- **Ed25519**: strictly `None` on both public key and signature algorithm
  (RFC 8410).

### 2. Validated Borrowed Input Newtypes & Cross-Backend Contract

To prevent argument-order confusion (three adjacent `&[u8]` slices) and
enforce octet alignment (`BitString::unused_bits() == 0`) at the type boundary,
verification inputs are wrapped in zero-cost borrowed newtypes constructed via
standard traits (`TryFrom` / `From`) and exposing `as_bytes()` + `AsRef<[u8]>`:

```rust
// in tsumiki-crypto
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SubjectPublicKeyBytes<'a>(&'a [u8]);
// TryFrom<&'a [u8]>, TryFrom<&'a BitString>, TryFrom<&'a SubjectPublicKeyInfo>
// Enforces non-empty and (for BitString/SPKI) unused_bits() == 0.

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TbsBytes<'a>(&'a [u8]);
// From<&'a [u8]> — domain separation from re-encoded structs; empty slices permitted for raw vectors.

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SignatureBytes<'a>(&'a [u8]);
// TryFrom<&'a [u8]>, TryFrom<&'a BitString>
// Enforces non-empty and (for BitString) unused_bits() == 0.

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct VerificationInput<'a> {
    public_key: SubjectPublicKeyBytes<'a>,
    tbs: TbsBytes<'a>,
    signature: SignatureBytes<'a>,
}
```

- **Byte encodings**:
  - `SubjectPublicKeyBytes`: raw `BIT STRING` contents of
    `SubjectPublicKeyInfo.subjectPublicKey` — PKCS#1 `RSAPublicKey` DER for
    RSA, uncompressed SEC1 point `0x04 || X || Y` (65 / 97 / 133 bytes) for
    ECDSA, raw 32-byte key for Ed25519 (**not** a full SPKI DER wrapper).
  - `TbsBytes`: exact original to-be-signed bytes (e.g.,
    `Certificate::tbs_der()`, `CertificateList::tbs_der()`).
  - `SignatureBytes`: raw `BIT STRING` contents of `signatureValue` — raw bytes
    for RSA/Ed25519, ASN.1 DER `Ecdsa-Sig-Value` for ECDSA.
- **Default security policy (all backends; verified in `tsumiki-crypto-aws-lc-rs` unit & `tests/pkix_integration.rs` suites, and future shared `crypto/conformance/` once Backend #2 lands)**:
  - **Weak algorithms rejected by default**: MD5, SHA-1, and RSA keys smaller
    than 2048 bits are excluded from every backend's `DEFAULT_PROVIDER`.
  - **RSA key bounds**: the modulus MUST be an odd integer whose bit length is
    within `2048..=8192` bits (matching `aws-lc-rs` / `ring` and preventing CPU
    DoS from oversized keys in future RustCrypto backends), and invalid public
    exponents (even or `< 3`) MUST be rejected. `AwsLcProvider` enforces odd
    public exponents with bit length in `2..=33` bits (`3 <= e < 2^33`),
    matching AWS-LC / BoringSSL / `ring` defaults.
  - **ECDSA (`Ecdsa-Sig-Value`)**: MUST require strict DER encoding (rejecting
    non-minimal lengths/integers, negative values, trailing bytes, raw fixed
    `r || s`, and zero or out-of-range `r`/`s`) while **accepting both low-`s`
    and high-`s`** signatures for X.509 CA interoperability.
  - **Ed25519 (RFC 8032 §5.1.7)**: MUST enforce exact lengths (32-byte public
    key, 64-byte signature) and reject malleable scalars `S >= L`. Where
    backends differ on small-order or non-canonical point encodings (cofactored
    vs cofactorless verification), each backend documents its exact semantics:
    `AwsLcProvider` delegates to AWS-LC's **cofactorless** verifier
    (`[S]B - [k]A == R`), which does not perform a small-order subgroup check
    (so small-order public keys can verify whenever the cofactorless equation
    holds, e.g., `A = identity, R = identity, S = 0`).

### 3. Capability Trait & Error Algebra

```rust
// in tsumiki-crypto
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
#[non_exhaustive]
pub enum VerifyError {
    /// Verifier does not handle this algorithm (eligible for fallback).
    #[error("unsupported algorithm")]
    UnsupportedAlgorithm,
    /// RFC algorithm parameter violation or incompatible key/signature family.
    #[error("invalid algorithm parameters")]
    InvalidParameters,
    /// Malformed key, non-zero `BIT STRING` unused bits, or key-size violation.
    #[error("invalid public key")]
    InvalidPublicKey,
    /// Verification failed, malformed signature, or non-zero `BIT STRING` unused bits.
    #[error("invalid signature")]
    InvalidSignature,
    /// Rejected by caller policy.
    #[error("algorithm disallowed by policy")]
    DisallowedByPolicy,
}

/// Pure, deterministic, object-safe verification capability trait.
pub trait SignatureVerifier: Send + Sync + std::fmt::Debug {
    fn verify(
        &self,
        algorithm: VerificationAlgorithm<'_>,
        input: VerificationInput<'_>,
    ) -> Result<(), VerifyError>;
}

// Blanket impls for `&V`, `Box<V>`, `Arc<V>` where `V: SignatureVerifier + ?Sized`
// allow seamless static (&AwsLcProvider) and dynamic (&dyn SignatureVerifier) dispatch.
```

Separating `VerifyError::UnsupportedAlgorithm` from hard failures (`InvalidParameters`, `InvalidPublicKey`, `InvalidSignature`, `DisallowedByPolicy`) preserves safe non-fallback semantics: any fallback wrapper MUST delegate to a secondary verifier **only** on `Err(VerifyError::UnsupportedAlgorithm)` and short-circuit immediately on all hard failures to prevent cross-backend differential bypasses.

> **Deferred to M5+ (YAGNI)**: Higher-order combinator wrappers (`RejectAll`,
> `OrElse`, `Restrict` / `SignatureVerifierExt`) were intentionally omitted from
> M2; callers needing custom fallback or policy gating can implement
> `SignatureVerifier` directly, and standard combinators will be revisited in
> M5+ if concrete multi-backend demand arises.

Cryptographic failure internals (e.g., RSA padding details) are always
collapsed into `VerifyError::InvalidSignature` to avoid cryptographic oracles.
Inside `SignatureVerifier::verify`, algorithm-support dispatch runs before
backend key/signature format checks — unsupported algorithms MUST return
`VerifyError::UnsupportedAlgorithm` even when the constructed
`VerificationInput` contains key or signature bytes that fail backend format or
length validation (empty slices and non-octet-aligned `BIT STRING`s are
rejected earlier during `SubjectPublicKeyBytes` / `SignatureBytes`
construction). For **supported** algorithms, syntactic/shape/key-size policy
violations (SPKI DER wrappers, compressed/hybrid EC points, wrong key lengths,
out-of-range RSA moduli or invalid/oversized exponents) MUST return
`VerifyError::InvalidPublicKey`, whereas mathematically invalid keys detected
only inside the underlying crypto primitive (e.g., off-curve EC points or P-521
out-of-field coordinates where `aws-lc-rs` returns a single opaque error) MAY
return either `InvalidPublicKey` or `InvalidSignature` — both are hard
non-fallback errors.
Keeping `VerifyError` a `Copy` unit-variant enum avoids allocating and cloning
`AlgorithmIdentifier` on fallback paths; callers at the application or
higher-level crate boundary (such as M3's `tsumiki_x509::error::Error`) already
hold both `AlgorithmIdentifier`s and can attach rich diagnostic context when
verification fails.

rustls's `SignatureScheme` → algorithm mapping is a TLS-negotiation concern and
is intentionally **not** modeled here; a certificate/CRL toolkit only needs
PKIX `(public_key_alg, signature_alg)` resolution.

## Backend Crates

Each backend crate defines its own zero-sized provider type (e.g.,
`AwsLcProvider`, future `RingProvider`, `RustCryptoProvider`), exposes a
true `const DEFAULT_PROVIDER` (zero heap allocation, no `LazyLock` needed),
implements `SignatureVerifier` with O(1) `match` dispatch over
`VerificationScheme`, and re-exports `tsumiki_crypto`:

```rust
// in tsumiki-crypto-aws-lc-rs
pub use tsumiki_crypto;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct AwsLcProvider;

pub const DEFAULT_PROVIDER: AwsLcProvider = AwsLcProvider;

impl tsumiki_crypto::SignatureVerifier for AwsLcProvider {
    fn verify(
        &self,
        algorithm: VerificationAlgorithm<'_>,
        input: VerificationInput<'_>,
    ) -> Result<(), VerifyError> { /* O(1) match over VerificationScheme */ }
}
```

Giving each backend a distinct type also enables **compile-time capability
safety** in M6/M7: `AwsLcProvider` and `RustCryptoProvider` implement
`KeyGenerator<RsaKeyGen>`, `KeyGenerator<EcKeyGen>`, and
`KeyGenerator<Ed25519KeyGen>`, whereas `RingProvider` omits
`KeyGenerator<RsaKeyGen>` so unsupported key generation is caught at compile
time.

Because `aws-lc-rs` implicitly accepts SPKI DER wrappers and compressed/hybrid
EC points, `tsumiki-crypto-aws-lc-rs` explicitly validates raw key shapes
before delegating (32-byte Ed25519 keys / 64-byte signatures, 65 / 97 / 133-byte
uncompressed `0x04 || X || Y` ECDSA points, and strict PKCS#1 `RSAPublicKey`
DER with `2048..=8192`-bit odd moduli and `2..=33`-bit odd exponents) so
behavior stays consistent across backends. Its workspace dependency matches
`rustls 0.23` (`default-features = false`, `aws-lc-sys` + `prebuilt-nasm`) so
`aws-lc-sys` is never compiled twice in the workspace.

## x509 Integration (Planned: M3)

`x509` depends only on the abstraction (`tsumiki-crypto` + `tsumiki-pkix-types`)
and accepts any `V: SignatureVerifier + ?Sized` — it never names a backend
crate:

```rust
// in x509 — backend-agnostic (Milestone M3)
use tsumiki_crypto::SignatureVerifier;
use tsumiki_pkix_types::SubjectPublicKeyInfo;

impl Certificate {
    pub fn verify_signature<V: SignatureVerifier + ?Sized>(
        &self,
        verifier: &V,
        issuer_spki: &SubjectPublicKeyInfo,
    ) -> Result<VerifiedSignature, Error>;
}
```

To avoid monomorphization bloat, `x509` outlines all non-generic preparation
into a private helper (`prepare_verification`):

1. Fail closed if `tbs_der()` is `None` (objects decoded from `Element` or
   `serde` MUST return an explicit error and **never** fall back to re-encoding
   parsed structs).
2. Enforce strict outer/inner algorithm equality (`tbs.signature ==
   outer.signature_algorithm` per RFC 5280 §4.1.1.2 / §5.1.1.2).
3. Parse `(issuer_spki.algorithm(), self.signature_algorithm())` into
   `VerificationAlgorithm` and build `VerificationInput` via
   `SubjectPublicKeyBytes::try_from(issuer_spki)` and
   `SignatureBytes::try_from(self.signature_value())` (enforcing
   `unused_bits == 0` on both `BIT STRING`s).
4. Delegate to `verifier.verify(alg, input)` and return a lightweight
   `VerifiedSignature` witness (constructed only inside `tsumiki-x509`; no
   `#[must_use]` on the witness itself so `cert.verify_signature(...)?;`
   produces no warnings while M5 `VerifiedChain` and CLI output can consume the
   verified scheme). `CertificateList` (CRL) gets the same treatment.

Stateful higher-level types in M5 (such as `CertValidator`) store
`Arc<dyn SignatureVerifier>` internally so generic parameters do not leak
throughout application code.

The **application (or CLI)** chooses a backend by depending on the
corresponding backend crate and passing its `DEFAULT_PROVIDER`:

```rust
// in the application / CLI — picks the backend here
use tsumiki_crypto_aws_lc_rs::DEFAULT_PROVIDER;
cert.verify_signature(&DEFAULT_PROVIDER, &issuer_spki)?;
```

### Swapping Backends

Because `x509` only knows `SignatureVerifier`, swapping backends is a change
**at the call site only** — `x509` and `tsumiki-crypto` are untouched:

```rust
// Swap backend at the call site (future backends):
cert.verify_signature(&tsumiki_crypto_ring::DEFAULT_PROVIDER, &issuer_spki)?;       // ring (future)
cert.verify_signature(&tsumiki_crypto_rustcrypto::DEFAULT_PROVIDER, &issuer_spki)?; // pure Rust (future)

// Runtime backend selection (e.g., CLI flag):
let verifier: Arc<dyn SignatureVerifier> = select_backend()?;
cert.verify_signature(&verifier, &issuer_spki)?;
```

Callers who need policy restriction or HSM/PQC fallback can wrap any
`SignatureVerifier` in a small custom struct implementing `SignatureVerifier`
(delegating only on `Err(VerifyError::UnsupportedAlgorithm)` and returning
`Err(VerifyError::DisallowedByPolicy)` when rejected by policy).

This mirrors rustls's dependency inversion while leveraging Rust capability
traits, zero-cost borrowed newtypes, and strict error algebra.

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

