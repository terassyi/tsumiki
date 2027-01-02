//! Pluggable, backend-agnostic cryptographic abstractions for tsumiki.
//!
//! Carries **zero cryptographic library dependencies**: higher-level crates
//! (e.g., `tsumiki-x509`) depend only on `tsumiki-crypto`, while callers inject
//! a concrete [`SignatureVerifier`] backend at the application boundary.

#![forbid(unsafe_code)]

pub mod algorithm;
pub mod combinator;
pub mod error;
pub mod input;
pub mod verifier;

pub use algorithm::{DigestAlgorithm, EcCurve, VerificationAlgorithm, VerificationScheme};
pub use combinator::{OrElse, RejectAll, Restrict, SignatureVerifierExt};
pub use error::VerifyError;
pub use input::{SignatureBytes, SubjectPublicKeyBytes, TbsBytes, VerificationInput};
pub use verifier::SignatureVerifier;
