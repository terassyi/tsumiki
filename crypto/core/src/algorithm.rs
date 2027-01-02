//! Open-Closed ADT for PKIX signature verification algorithms.

use tsumiki_pkix_types::AlgorithmIdentifier;

/// Cryptographic hash algorithm used in a signature scheme (FIPS 180-4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DigestAlgorithm {
    /// SHA-256.
    Sha256,
    /// SHA-384.
    Sha384,
    /// SHA-512.
    Sha512,
}

/// Elliptic curve domain parameters for ECDSA verification (RFC 5480).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum EcCurve {
    /// NIST P-256 (`secp256r1`).
    P256,
    /// NIST P-384 (`secp384r1`).
    P384,
    /// NIST P-521 (`secp521r1`).
    P521,
}

/// Standard PKIX signature scheme making cross-family mismatches unrepresentable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum VerificationScheme {
    /// RSASSA-PKCS1-v1_5 (RFC 3279 / RFC 4055).
    RsaPkcs1(DigestAlgorithm),
    /// ECDSA over a NIST curve and digest (RFC 5480 / RFC 5758).
    Ecdsa {
        curve: EcCurve,
        digest: DigestAlgorithm,
    },
    /// Ed25519 (RFC 8032 / RFC 8410).
    Ed25519,
}

/// Open-Closed algorithm descriptor passed to [`crate::SignatureVerifier::verify`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerificationAlgorithm<'a> {
    /// Recognized standard PKIX verification scheme.
    Known(VerificationScheme),
    /// Escape hatch preserving raw [`AlgorithmIdentifier`] references for custom OIDs.
    Custom {
        public_key_alg: &'a AlgorithmIdentifier,
        signature_alg: &'a AlgorithmIdentifier,
    },
}

impl VerificationAlgorithm<'_> {
    /// Returns the recognized [`VerificationScheme`], or `None` for [`Self::Custom`].
    #[must_use]
    pub const fn known(&self) -> Option<VerificationScheme> {
        match self {
            Self::Known(scheme) => Some(*scheme),
            Self::Custom { .. } => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;
    use tsumiki_asn1::ObjectIdentifier;

    #[test]
    fn known_returns_scheme_only_for_known_variant() {
        let id = AlgorithmIdentifier::new(ObjectIdentifier::from_str("1.2.3.4").unwrap());
        let known = VerificationAlgorithm::Known(VerificationScheme::Ed25519);
        let custom = VerificationAlgorithm::Custom {
            public_key_alg: &id,
            signature_alg: &id,
        };
        assert_eq!(known.known(), Some(VerificationScheme::Ed25519));
        assert_eq!(custom.known(), None);
    }
}
