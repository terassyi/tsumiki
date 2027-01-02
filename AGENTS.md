# AGENTS.md

Guidance for AI coding agents and human contributors working on **tsumiki** — a pure Rust, type-safe, RFC-compliant PKI toolkit and library for X.509, ASN.1/DER, PEM, and PKCS standards.

This file is the **single source of truth** for repository engineering standards and the mandatory dual-expert review workflow.

---

## 1. Repository Map & Architecture

Workspace toolchain: **Rust 2024 edition**, MSRV **`1.94.1`** (`rust-toolchain.toml` tracks `stable` with `rustfmt` and `clippy`).

```text
tsumiki (core traits: Encoder / Decoder)
   |
  pem --> der --> asn1 --> pkix-types --> x509 --> cli
                                |                  ^
                                +--> pkcs ---------+
                                |
                                +--> tsumiki-crypto --> tsumiki-crypto-aws-lc-rs
```

| Directory | Crate | Responsibility |
| --- | --- | --- |
| `tsumiki/` | `tsumiki` | Core conversion traits (`Encoder`, `Decoder`, `EncodableTo`, `DecodableFrom`) |
| `pem/` | `tsumiki-pem` | PEM parsing/encoding (RFC 7468) |
| `der/` | `tsumiki-der` | DER TLV parser/encoder using `nom` (ITU-T X.690) |
| `asn1/` | `tsumiki-asn1` | ASN.1 `Element` / `ASN1Object` representation (ITU-T X.680) |
| `pkix-types/` | `tsumiki-pkix-types` | Pure PKIX data types (`AlgorithmIdentifier`, `Name`, `SubjectPublicKeyInfo`, `Time`, etc.) |
| `crypto/core/` | `tsumiki-crypto` | Zero-crypto-dep verification abstractions (`VerificationScheme`, `VerificationAlgorithm`, `VerificationInput`, `VerifyError`, `SignatureVerifier`) |
| `crypto/aws-lc-rs/` | `tsumiki-crypto-aws-lc-rs` | Default `aws-lc-rs` verification backend (`AwsLcProvider`, `DEFAULT_PROVIDER`) |
| `pkcs/` | `tsumiki-pkcs` | PKCS#1 (RFC 8017), PKCS#8 (RFC 5958), PKCS#9 (RFC 2985), SEC1 (RFC 5915), optional `rustls` feature |
| `x509/` | `tsumiki-x509` | X.509 v1/v2/v3 certificates (`cert`), CRLs (`crl`), shared extensions (`extensions`), optional `rustls` feature |
| `cli/` | `tsumiki-cli` | `tsumiki` CLI binary (`cert`, `crl`, `der`, `asn1`, `pkcs` inspect + remote TLS fetch) |
| `examples/` | `tsumiki-examples` | Unpublished mTLS / rustls integration examples |

### Crypto Layer Architecture (`docs/crypto_backend.md`)

M2 shipped `crypto/core/` (`tsumiki-crypto`) and `crypto/aws-lc-rs/` (`tsumiki-crypto-aws-lc-rs`). Future alternative backends (`crypto/ring/`, `crypto/rustcrypto/`), an unpublished shared `crypto/conformance/` test crate (introduced when Backend #2 lands), and optional verifier combinators (`or_else` / `restrict` / `RejectAll`, deferred to M5+ per YAGNI) follow the same boundaries:
- **Dependency inversion is strict**: `tsumiki-pkix-types` stays pure data types; `VerificationScheme` / `VerificationAlgorithm` (Open-Closed ADT), validated `VerificationInput` newtypes, `VerifyError`, and the `SignatureVerifier` capability trait live in `tsumiki-crypto` (`crypto/core/`, zero crypto library dependencies); concrete crypto implementations live in separate sibling crates under `crypto/` registered directly in the root workspace `Cargo.toml` (no nested `crypto/Cargo.toml`).
- **`x509` and `pkix-types` MUST NEVER depend on a concrete backend crate** (`aws-lc-rs`, `ring`, or RustCrypto). `x509` accepts `<V: SignatureVerifier + ?Sized>` (and stateful M5 types erase to `Arc<dyn SignatureVerifier>`); callers (apps / `cli`) select and inject a backend provider (e.g., `&tsumiki_crypto_aws_lc_rs::DEFAULT_PROVIDER`).
- **Pure-Rust isolation**: depending only on `tsumiki-crypto-rustcrypto` must never pull C/assembly dependencies into the dependency tree.

### Key Documentation

- [docs/design.md](docs/design.md) — Architecture, conversion chain, and extension patterns
- [docs/ROADMAP.md](docs/ROADMAP.md) — Milestone plan (M1 CRL & M2 Crypto Backend shipped; M3 Signature Verification next)
- [docs/crypto_backend.md](docs/crypto_backend.md) — Pluggable crypto provider architecture and backend contract
- [docs/RELEASE.md](docs/RELEASE.md) — `release-plz` release process and Conventional Commits rules

---

## 2. Continuous Dual-Expert Review Workflow (Mandatory)

All significant design and code changes MUST be reviewed in parallel by two independent specialist reviewers backed by project skills under `.agents/skills/`:

1. **Crypto & PKI Security Reviewer** — `.agents/skills/crypto-pki-review/SKILL.md`
   - Owns RFC/standards compliance, DER canonicalization, adversarial untrusted-input & parser-differential security, cryptographic correctness, secret protection, X.509/CRL/PKCS semantics, and negative tests / test vectors / interoperability.
2. **Rust Architecture & Quality Reviewer** — `.agents/skills/rust-review/SKILL.md`
   - Owns unsafe-free & panic-free Rust, multi-crate dependency boundaries, feature-flag & pure-Rust isolation, public API / SemVer / `serde` / `rustls` ergonomics, idiomatic performance, test/doc quality, and (conditionally) CLI UX & doc sync.

### Review Gates

#### Gate 1: Design-Phase Parallel Review (Before Writing Code)
Run **both** reviewers in parallel on the proposed design/plan BEFORE writing implementation code whenever a task involves any of:
- Cryptographic backends, algorithms, signature verification/signing, key generation, or secret handling
- New or modified RFC / ASN.1 / DER / PEM / X.509 / CRL / PKCS / OCSP parsing, encoding, or validation semantics
- New workspace crates, cross-crate dependency changes, or feature-flag architecture
- Public API breaking changes or `serde` representation changes

#### Gate 2: Pre-Completion / Pre-PR Parallel Review (Before Finishing)
Run **both** reviewers in parallel on the actual `git diff` and surrounding code BEFORE reporting task completion, committing, or opening a PR for **every non-trivial code change**.
- Only trivial edits with zero semantic or code impact (e.g., typo fixes, formatting-only tweaks, link updates) may skip Gate 2.

### How to Execute Reviews

1. **Invoke both reviewers in parallel as independent read-only subagents** using the host agent's subagent mechanism (e.g., `invoke_subagent` with `research` in Antigravity, `Agent` in Claude Code, or subagents in Codex).
   - Provide each subagent with:
     - The exact skill file to read and follow (`.agents/skills/crypto-pki-review/SKILL.md` or `.agents/skills/rust-review/SKILL.md`)
     - The review mode (`Design Review` or `Code Review`)
     - The scope: design doc / plan (Gate 1) or `git diff` + list of modified/related files (Gate 2)
   - Keep reviewers read-only and independent so neither anchors the other.
   - **Fallback**: Only if the host environment does not support subagents, perform two explicit, separate-pass reviews (one strictly per `crypto-pki-review`, one strictly per `rust-review`) and clearly note that subagents were unavailable.
2. **Enforce the Severity Resolution Loop**:
   - **Blocker** — Security vulnerability, RFC violation that weakens verification/validation, soundness/panic bug in library code, broken crate dependency boundary, or CI failure. **Must be fixed before proceeding.**
   - **Major** — Significant RFC edge-case gap, missing negative/adversarial tests, poor public API / SemVer hazard, feature/MSRV breakage, or major maintainability/performance flaw. **Must be fixed before proceeding** (or explicitly deferred only with user approval and a tracked follow-up).
   - **Minor** — Localized improvement, secondary edge case, doc polish. Fix when straightforward; otherwise document clearly.
   - **Nit** — Style/naming preference. Optional.
3. **Re-review after fixes**:
   - Whenever any `Blocker` or `Major` finding is fixed, re-run the affected reviewer(s) on the updated diff until both return `APPROVE` (or all remaining items are `Minor`/`Nit` or explicitly approved deferrals).
4. **Report transparently to the user**:
   - Summarize the verdicts of both reviewers, key findings addressed, and any remaining `Minor`/`Nit` or deferred items (written in the user's conversation language).

### Responding to Review Feedback (`.agents/skills/review-response/SKILL.md`)

When handling findings from any reviewer (Gate 1/2 subagents, GitHub Copilot, or human PR reviews), follow `.agents/skills/review-response/SKILL.md`:
- **Never comply blindly**: verify every claim against primary sources (code, RFCs, tests) and **push back** with evidence when a premise is wrong or harms a stronger invariant.
- **Elevate symptoms into root design improvements** before applying superficial wording/workaround patches, while checking second-order effects (security, type safety, crate boundaries) and guarding PR scope (`<= ~400` lines).
- Explicitly classify each item as `Elevate`, `Accept`, `Pushback`, `Defer`, or `Clarify` and report the rationale transparently.

---

## 3. Engineering & Coding Standards

### Safety & Correctness
- **Zero `unsafe` code**: Every library crate should enforce `#![forbid(unsafe_code)]`. Never introduce `unsafe`.
- **Zero panics in library code**: No `.unwrap()`, `.expect()`, `panic!()`, `todo!()`, `unimplemented!()`, or direct slice/vec indexing (`bytes[i]`, `&bytes[a..b]`) in non-test library code. Use `?`, `.ok_or(...)`, `.get(...)`, `.first()`, pattern matching, and checked arithmetic (`checked_add`, `checked_sub`, etc.).
- **Exact TBS bytes invariant**: Signature verification over `Certificate` and `CertificateList` MUST operate on the preserved original DER bytes of `tbsCertificate` / `tbsCertList` — never by re-encoding parsed Rust structs.
- **No secret leakage**: Never include private key material or raw secret bytes in error messages, logs, or unintended `Display` outputs.

### Type Safety & Domain Modeling
- **Parse, Don't Validate (smart constructors & domain newtypes)**: Avoid adjacent raw `&[u8]` / `String` / primitive parameters where roles can be swapped or invariants must hold. Wrap validated data in zero-cost borrowed/owned newtypes whose constructors enforce invariants at the boundary (e.g., `SubjectPublicKeyBytes` / `SignatureBytes` enforcing `BitString::unused_bits() == 0` and non-empty slices, `TbsBytes` separating original DER from re-encoded structs).
- **Make illegal states unrepresentable (ADTs)**: Parse runtime-discovered structures (such as `(public_key_alg, signature_alg)` pairs or RFC parameter variants) once at the boundary into algebraic data types (`enum`) rather than re-parsing raw `AlgorithmIdentifier`s across layers. Where open extensibility is required, use an Open-Closed ADT (`Known(...) | Custom { .. }`) and fail closed on recognized OIDs with malformed parameters or cross-family mismatches.
- **Compile-time capability separation & pragmatic erasure**: Separate pure operations (`SignatureVerifier`) from effectful/secret-bearing capabilities (`SecureRandom`, `KeyGenerator<Spec>`, `Signer`) into orthogonal minimal traits so unsupported backend capabilities fail at compile time. Accept `<T: Trait + ?Sized>` at stateless method boundaries (outlining non-generic preparation to avoid monomorphization bloat), avoid type-parameterizing runtime-heterogeneous domain values (such as `Certificate`), and erase to `Arc<dyn Trait>` inside stateful higher-level structs (e.g., `CertValidator`) to stop generic proliferation.
- **Error algebra & non-fallback failures**: Distinguish recoverable "not handled" errors (e.g., `UnsupportedAlgorithm`) from hard failures (`InvalidParameters`, `InvalidPublicKey`, `InvalidSignature`, `DisallowedByPolicy`) in the type system so fallback wrappers short-circuit safely without cross-backend bypasses.
- **Lightweight witnesses for chained invariants**: When downstream operations depend on prior verification/validation (e.g., assembling a `VerifiedChain`), prefer returning an opaque crate-constructed witness (e.g., `VerifiedSignature`) over discarding proof into `()`.

### Rust Style & Patterns
- **Conversion pipeline**: Follow `tsumiki::decoder::Decoder` / `tsumiki::encoder::Encoder` (`Pem -> Vec<u8> -> Der -> ASN1Object -> Domain Type`) and marker traits (`DecodableFrom` / `EncodableTo`).
- **Functional & immutable preference**: Prefer iterators/combinators over imperative mutation; avoid `let mut` where a clear functional expression works.
- **Standard traits & API hygiene**: Prefer standard traits (`From`, `TryFrom`, `AsRef`, `Display`, `PartialEq`, `Eq`, `Hash`, `Clone`, `Default`) and cohesive domain types over ad-hoc constructors, stray free functions, or `macro_rules!`. Mark pure getters/constructors with `#[must_use]`. Add `#[non_exhaustive]` to public enums and error types likely to expand.
- **Module-qualified types in `x509`**: Keep `tsumiki_x509::{cert, crl, extensions, error}` cleanly separated.
- **Error handling**: Define per-crate `Error` enums using `thiserror` 2.0; wrap lower-level errors with `#[from]` where appropriate.
- **Serialization**: Maintain `serde::Serialize` / `Deserialize` support across public PKI types (note `asn1`'s optional `serde` feature enabled by default).

### Testing Standards
- Use **`rstest`** for parameterized unit tests.
- **Negative tests are mandatory** for all parsers, encoders, extensions, and crypto code: test malformed/non-canonical DER, truncated inputs, trailing bytes, invalid OIDs/parameters, unknown critical extensions, boundary timestamps, and tampered signatures.
- Test **encode/decode round-trips** and, for crypto/PKI behavior, cross-check against standard test vectors (RFC examples, Wycheproof, NIST PKITS, OpenSSL) where applicable.
- Use **`assert_cmd` + `predicates`** for CLI end-to-end tests (`cli/tests/`).

### Workspace & Cargo Hygiene
- Every internal `tsumiki*` dependency in any `Cargo.toml` MUST declare **both** `version` and `path`, matching the target crate's exact version (enforced by CI via `just check-versions`).
- Reuse dependencies defined in `[workspace.dependencies]` in root `Cargo.toml`.
- Keep Cargo features strictly additive; verify `--no-default-features` and `--all-features` when modifying feature-gated code (`asn1`, `pkcs`, `x509`, and future `tsumiki-crypto*`).

---

## 4. Verification Commands & Git Conventions

Run the relevant checks before invoking the Gate 2 pre-completion review (or right after addressing review feedback):

```bash
just format-check            # cargo fmt -- --check
just lint                    # cargo clippy --all-targets --all-features -- -D warnings
just test                    # cargo test --workspace --exclude tsumiki-cli --all-features --tests
just e2e                     # cargo test --package tsumiki-cli --test '*'
just test-doc                # RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --all-features && cargo test --all-features --doc
just check-versions          # rust-script tools/check-versions.rs (run when touching Cargo.toml)
just test-rustls-integration # mTLS echo server/client (run when touching rustls/pkcs/x509)
```

For quick full local verification: `just ci` (`format-check`, `lint`, `test`, `e2e`) plus `just test-doc`.

### Commit & PR Title Format

PR titles are validated by `.github/workflows/pr-title.yml` using Conventional Commits:

```text
<type>(<scope>): <subject>
```

- **Allowed types**: `feat`, `fix`, `docs`, `style`, `refactor`, `perf`, `test`, `build`, `ci`, `chore`, `revert`
- **Allowed scopes** (optional): `tsumiki`, `pem`, `der`, `asn1`, `pkix-types`, `pkcs`, `x509`, `crl`, `crypto`, `cli`, `deps`
- Remember that `release-plz` computes semantic version bumps and changelogs from commit/PR types.
