//! Open-Closed ADT for PKIX signature verification algorithms.

use std::fmt;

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

impl fmt::Display for DigestAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::Sha256 => "SHA-256",
            Self::Sha384 => "SHA-384",
            Self::Sha512 => "SHA-512",
        };
        f.write_str(name)
    }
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

impl fmt::Display for EcCurve {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::P256 => "P-256",
            Self::P384 => "P-384",
            Self::P521 => "P-521",
        };
        f.write_str(name)
    }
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

impl fmt::Display for VerificationScheme {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RsaPkcs1(digest) => write!(f, "RSA-PKCS1-{digest}"),
            Self::Ecdsa { curve, digest } => write!(f, "ECDSA-{curve}-{digest}"),
            Self::Ed25519 => f.write_str("Ed25519"),
        }
    }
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

impl From<VerificationScheme> for VerificationAlgorithm<'_> {
    fn from(scheme: VerificationScheme) -> Self {
        Self::Known(scheme)
    }
}

impl fmt::Display for VerificationAlgorithm<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Known(scheme) => fmt::Display::fmt(scheme, f),
            Self::Custom {
                public_key_alg,
                signature_alg,
            } => write!(f, "custom(key={public_key_alg}, sig={signature_alg})"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;
    use std::str::FromStr;
    use tsumiki_asn1::ObjectIdentifier;
    use tsumiki_pkix_types::AlgorithmParameters;

    #[test]
    fn known_returns_scheme_only_for_known_variant() {
        let id = AlgorithmIdentifier::new(ObjectIdentifier::from_str("1.2.3.4").unwrap());
        let known = VerificationAlgorithm::from(VerificationScheme::Ed25519);
        let custom = VerificationAlgorithm::Custom {
            public_key_alg: &id,
            signature_alg: &id,
        };
        assert_eq!(known.known(), Some(VerificationScheme::Ed25519));
        assert_eq!(custom.known(), None);
    }

    #[rstest]
    #[case(
        VerificationScheme::RsaPkcs1(DigestAlgorithm::Sha256),
        "RSA-PKCS1-SHA-256"
    )]
    #[case(
        VerificationScheme::RsaPkcs1(DigestAlgorithm::Sha384),
        "RSA-PKCS1-SHA-384"
    )]
    #[case(
        VerificationScheme::RsaPkcs1(DigestAlgorithm::Sha512),
        "RSA-PKCS1-SHA-512"
    )]
    #[case(
        VerificationScheme::Ecdsa { curve: EcCurve::P256, digest: DigestAlgorithm::Sha256 },
        "ECDSA-P-256-SHA-256"
    )]
    #[case(
        VerificationScheme::Ecdsa { curve: EcCurve::P384, digest: DigestAlgorithm::Sha384 },
        "ECDSA-P-384-SHA-384"
    )]
    #[case(
        VerificationScheme::Ecdsa { curve: EcCurve::P521, digest: DigestAlgorithm::Sha512 },
        "ECDSA-P-521-SHA-512"
    )]
    #[case(VerificationScheme::Ed25519, "Ed25519")]
    fn display_formats_schemes(#[case] scheme: VerificationScheme, #[case] expected: &str) {
        assert_eq!(scheme.to_string(), expected);
        assert_eq!(VerificationAlgorithm::from(scheme).to_string(), expected);
    }

    #[test]
    fn display_formats_custom_algorithm() {
        let pk_alg = AlgorithmIdentifier::new_with_params(
            ObjectIdentifier::from_str("1.2.3.4").unwrap(),
            AlgorithmParameters::Null,
        );
        let sig_alg = AlgorithmIdentifier::new(ObjectIdentifier::from_str("1.2.3.5").unwrap());
        let custom = VerificationAlgorithm::Custom {
            public_key_alg: &pk_alg,
            signature_alg: &sig_alg,
        };
        assert_eq!(
            custom.to_string(),
            "custom(key=1.2.3.4 (Null), sig=1.2.3.5)"
        );
    }
}
