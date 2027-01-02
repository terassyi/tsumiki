# Roadmap

This document outlines the planned evolution of tsumiki beyond what is already
shipped in the crate. The intent is to make the order of upcoming work and its
dependencies legible to contributors and users.

For the current implementation status (what already works), see the
**Implemented** section of the project [README](../README.md). This document
focuses on what comes next and why.

## Current Status (Summary)

```
[Shipped]
├─ Core traits (Encoder/Decoder) and base crates: der, asn1, pem, pkix-types
├─ X.509 v1/v2/v3 certificate parse and encode
├─ X.509 v3 extensions (17 types: BasicConstraints, KeyUsage, SAN/IAN,
│   AKI/SKI, EKU, AIA/SIA, NameConstraints, CertificatePolicies, PolicyMappings,
│   PolicyConstraints, InhibitAnyPolicy, CRLDistributionPoints, FreshestCRL,
│   SubjectDirectoryAttributes)
├─ Certificate chain handling
├─ PKCS#1 / PKCS#8 / SEC1 keys (parse and encode only — no generation yet)
├─ rustls-pki-types integration
├─ JSON/YAML serde for all public types
├─ CRL (Certificate Revocation List) parse and encode (RFC 5280 §5):
│   CertificateList / TBSCertList / RevokedCertificate, CRL-specific and
│   entry extensions, PEM `X509 CRL` label
├─ Cryptographic backend (`tsumiki-crypto` + `tsumiki-crypto-aws-lc-rs`):
│   `SignatureVerifier`, `VerificationAlgorithm::parse`, validated input
│   newtypes, RSA PKCS#1 v1.5 (SHA-256/384/512), ECDSA (P-256/P-384/P-521),
│   and Ed25519 verification
└─ CLI: `tsumiki {cert, crl, der, asn1, pkcs} inspect`, TLS remote fetch

[Next]
├─ M3: Signature Verification (`Certificate` / `CertificateList` verification
│   on top of `tsumiki-crypto`)
└─ M4: OCSP (RFC 6960)
```

With **M1 (CRL Support)** and **M2 (Cryptographic Backend)** shipped, tsumiki
now provides both X.509/CRL parsing and a pluggable signature verification
backend (`tsumiki-crypto` + `tsumiki-crypto-aws-lc-rs`). The next milestone
(**M3**) wires `Certificate` and `CertificateList` signature verification
directly to `SignatureVerifier` over preserved `tbs_der()` bytes.

## Milestone Roadmap

```
                                  [Shipped: Cert v3 parse]
                                          │
                  ┌───────────────────────┼───────────────────────┐
                  │                       │                       │
        [Shipped: CRL parse]       [Planned: Key gen]      [Planned: OCSP]
        (Issue #67/#68)            (PKCS#1/#8/SEC1)         (RFC 6960)
                  │                       │                       │
                  │                       │                       │
                  └───────────┬───────────┘                       │
                              │                                   │
                  ┌───────────┴────────────────────┐              │
                  ▼                                ▼              │
   [Signature verification]            [Certificate signing]      │
   ※ M2 verify backend shipped         ※ requires signing backend │
                  │                                │              │
                  └────────────────┬───────────────┘              │
                                   ▼                              │
                       [Certificate validation]  ◀────────────────┘
                       (chain + revocation + expiry, integrated)
                                   │
                  ┌────────────────┼────────────────┐
                  ▼                ▼                ▼
            [PKCS#7 / CMS]    [PKCS#12]       [Downstream uses]
            (signed data)      (key+cert bundle) (TLS, mTLS, S/MIME, ...)
```

### M1. CRL Support (shipped)

- **Scope**: Parse and encode `CertificateList` / `TBSCertList` /
  `RevokedCertificate` per [RFC 5280 §5]. CRL-specific extensions (cRLNumber,
  deltaCRLIndicator, issuingDistributionPoint, reasonCode, invalidityDate,
  certificateIssuer). PEM `X509 CRL` label. `tsumiki crl inspect` subcommand.
- **Crypto required**: No.
- **Tracking**: GitHub milestone "CRL Support" (Issues
  [#67](https://github.com/terassyi/tsumiki/issues/67),
  [#68](https://github.com/terassyi/tsumiki/issues/68)).
- **Out of scope (deferred)**: signature verification of the CRL itself,
  delta-CRL merging, indirect-CRL chain traversal.

### M2. Cryptographic Backend (shipped)

- **Scope**: Introduced `tsumiki-crypto` (`crypto/core/`) as a zero-crypto-dep
  abstraction crate (`VerificationScheme` / `VerificationAlgorithm` Open-Closed
  ADT with strict 3-stage `parse()`, validated `VerificationInput` newtypes,
  `VerifyError`, and `SignatureVerifier` capability trait) paired with the
  default `tsumiki-crypto-aws-lc-rs` (`crypto/aws-lc-rs/`, `AwsLcProvider` /
  `const DEFAULT_PROVIDER`) backend covering RSA PKCS#1 v1.5 (SHA-256/384/512),
  ECDSA (P-256 + SHA-256, P-384 + SHA-384, P-521 + SHA-512), and Ed25519, plus
  end-to-end PKIX DER integration tests. See
  [docs/crypto_backend.md](./crypto_backend.md) for the full design.
- **Crypto required**: This *is* the crypto layer.
- **Tracking**: GitHub milestone
  [Cryptographic Backend](https://github.com/terassyi/tsumiki/milestone/2)
  (Issues
  [#106](https://github.com/terassyi/tsumiki/issues/106),
  [#107](https://github.com/terassyi/tsumiki/issues/107),
  [#108](https://github.com/terassyi/tsumiki/issues/108),
  [#109](https://github.com/terassyi/tsumiki/issues/109)).
- **Out of scope (deferred)**: alternative `ring` and pure-Rust RustCrypto
  backend crates, the shared `crypto/conformance/` test crate (to be introduced
  when Backend #2 lands), algebraic verifier combinators (`or_else` /
  `restrict` / `RejectAll`, deferred to M5+ per YAGNI), and signing/key-gen
  capabilities (M6/M7).

### M3. Signature Verification

- **Scope**: Verify `signatureValue` over `tbsCertificate` and `tbsCertList`
  using the issuer's public key. Used both standalone and as a building block
  for M5.
- **Crypto required**: Yes (depends on M2).
- **Notes**: Public API on `Certificate` / `CertificateList`, e.g.
  `cert.verify_signature(&DEFAULT_PROVIDER, &issuer_spki)` accepting any
  `V: SignatureVerifier + ?Sized` and returning a lightweight
  `VerifiedSignature` witness (exact `tbs_der()` bytes already shipped in
  [#104](https://github.com/terassyi/tsumiki/pull/104)).

### M4. OCSP (RFC 6960)

- **Scope**: Parse and encode `OCSPRequest`, `OCSPResponse`, `BasicOCSPResponse`,
  `SingleResponse`. Construct OCSP requests from a certificate, parse stapled
  responses. CLI: `tsumiki ocsp {request, response}` or similar.
- **Crypto required**: Optional for parse-only mode; needed to verify the
  response signature.
- **Relationship with CRL**: `SingleResponse.certStatus.revoked` mirrors
  `RevokedCertificate`. M1's work on time encodings, reason codes, and
  invalidity date carries over directly.

### M5. Certificate Validation (RFC 5280 §6)

- **Scope**: Path validation. Build a chain from an end-entity cert + a trust
  store, verify each signature, check validity periods, name constraints,
  policy constraints, basic-constraints `pathLen`, key usage, and revocation
  via CRL and/or OCSP.
- **Crypto required**: Yes.
- **Depends on**: M1, M2, M3, ideally M4.
- **Notes**: Likely a new `tsumiki-validate` crate or a `validation` module
  under `tsumiki-x509`. Should integrate cleanly with rustls's existing
  verifier interfaces.

### M6. Key Generation

- **Scope**: Generate new RSA / EC / Ed25519 keys in PKCS#1, PKCS#8, and SEC1
  formats. Today these formats are only parseable, not generatable.
- **Crypto required**: Yes (RNG and primitive key generation in M2).
- **Notes**: API should yield both the private-key DER/PEM and a parsed
  `PrivateKey` type ready for downstream use.

### M7. Certificate Signing

- **Scope**: PKCS#10 CSR parse/encode. Mint a new `Certificate` from a CSR or
  from raw fields, sign it with an issuer key. Likewise mint a CRL.
- **Crypto required**: Yes.
- **Depends on**: M2, M6 (to have a private key to sign with).
- **Notes**: This is the largest single milestone in scope — it touches name
  building, extension assembly, serial-number policy, and signing all at once.

### M8. PKCS#7 / CMS (RFC 5652)

- **Scope**: SignedData, EnvelopedData, EncryptedData, DigestedData. Required
  for S/MIME, Authenticode, document signing, time-stamping (RFC 3161),
  and many enterprise PKI workflows.
- **Crypto required**: Yes.
- **Depends on**: M3 (signature verify), M7 (cert/CRL embedding inside
  SignedData).
- **Notes**: ASN.1 here uses `ANY DEFINED BY` extensively — expect some
  enhancements to `tsumiki-asn1` to land alongside.

### M9. PKCS#12 (RFC 7292)

- **Scope**: Parse and emit `.p12` / `.pfx` bundles (private key + cert chain,
  password-protected via PBE/HMAC).
- **Crypto required**: Yes — PBKDF, symmetric cipher, MAC.
- **Depends on**: M2, M6.

## Cross-cutting Concerns

These topics span multiple milestones and may produce their own follow-up work:

- **Error model consolidation**: errors currently fan out per crate and per
  feature. As OCSP and CMS land, the surface needs a cohesion pass.
- **Crypto backend selection**: M2's main design decision. Agreed design is a
  pluggable, per-backend-crate split modeled on rustls, defaulting to
  `aws-lc-rs` with `ring` / RustCrypto as alternatives — see
  [docs/crypto_backend.md](./crypto_backend.md).
- **ASN.1 extensions**: M1 added `ENUMERATED` support to `tsumiki-asn1`. M8
  (CMS) will likely require richer `ANY DEFINED BY` modeling. M9 needs PBE
  parameter structures.
- **CLI growth**: each milestone gains a subcommand
  (`tsumiki crl ...`, `tsumiki ocsp ...`, `tsumiki validate ...`,
  `tsumiki sign ...`, `tsumiki gen ...`). UX consistency with
  `tsumiki cert inspect` is the standing target.
- **Performance / streaming**: CRLs and CMS payloads can be large (10 MB+).
  Up to and including M5, the codebase loads structures fully into memory.
  Streaming variants are a non-blocking later optimization.

## Proposed Short-term Sequencing

With M1 (CRL Support) and M2 (Cryptographic Backend) shipped, the recommended
order is:

1. **M3 Signature Verification** and **M4 OCSP** in parallel. M3 is small now
   that `tsumiki-crypto` and `tsumiki-crypto-aws-lc-rs` exist; M4 reuses the
   structural learnings from M1.
2. **M5 Certificate Validation** — synthesizes everything above into the
   first end-to-end revocation-aware verifier.
3. **M6 Key Generation** then **M7 Certificate Signing** — completes the
   "tsumiki can mint a PKI from scratch" story.
4. **M8 PKCS#7 / CMS** and **M9 PKCS#12** — order driven by user demand.

### Why this order over alternatives

- *"Do Certificate Signing first"* — Requires M2 (sign), M3 (verify what you
  just signed), and M6 (the key to sign with). Skipping forward forces all
  three to be built without the integration step (M5) that makes them
  exercise-worthy.
- *"Do CMS / PKCS#7 early"* — High user value but parses without semantic
  verification become misleading. Pulling M3 forward is more useful.
- *"Do OCSP before CRL"* — Possible, but CRL's structure is a strict subset
  of the patterns OCSP uses (revoked certificate entries, revocation reasons,
  invalidity dates). Doing CRL first reduces rework on OCSP.

## Roadmap Management

- Each milestone above corresponds to (or will correspond to) a **GitHub
  Milestone** on the [terassyi/tsumiki](https://github.com/terassyi/tsumiki)
  repository.
- Issues for in-progress milestones are labeled with the relevant crate
  (`x509`, `asn1`, `pem`, `cli`, ...) plus a feature label (`crl`, ...).
- This document is updated when milestone scope, ordering, or status changes
  meaningfully. It is **not** the authoritative source for fine-grained task
  status; that lives on the GitHub Milestone pages and their issues.

[RFC 5280 §5]: https://datatracker.ietf.org/doc/html/rfc5280#section-5
