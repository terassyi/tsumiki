//! Error types for cryptographic signature verification.

/// Error returned when signature verification or input validation fails.
///
/// Only [`VerifyError::UnsupportedAlgorithm`] is eligible for fallback composition;
/// all other variants are hard non-fallback failures.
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
