//! Open-Closed ADT for PKIX signature verification algorithms.

use std::fmt;

use tsumiki_asn1::Element;
use tsumiki_pkix_types::{AlgorithmIdentifier, AlgorithmParameters, NamedCurve};

use crate::error::VerifyError;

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

impl From<EcCurve> for NamedCurve {
    fn from(curve: EcCurve) -> Self {
        match curve {
            EcCurve::P256 => Self::Secp256r1,
            EcCurve::P384 => Self::Secp384r1,
            EcCurve::P521 => Self::Secp521r1,
        }
    }
}

impl TryFrom<NamedCurve> for EcCurve {
    type Error = VerifyError;

    fn try_from(curve: NamedCurve) -> Result<Self, Self::Error> {
        match curve {
            NamedCurve::Secp256r1 => Ok(Self::P256),
            NamedCurve::Secp384r1 => Ok(Self::P384),
            NamedCurve::Secp521r1 => Ok(Self::P521),
            _ => Err(VerifyError::UnsupportedAlgorithm),
        }
    }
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

impl<'a> VerificationAlgorithm<'a> {
    /// Parses a `(public_key_alg, signature_alg)` pair into a [`VerificationAlgorithm`]
    /// following a strict three-stage contract:
    ///
    /// 1. **Stage 1 (parameter & slot validation)**: Every recognized standard OID on
    ///    both sides is validated before any `Custom` fallback is considered. Malformed
    ///    parameters (e.g., `Some(_)` on Ed25519 or `ecdsa-with-SHA*`, omitted / `Null` /
    ///    non-OID `specifiedCurve` on `ecPublicKey`, `Other` on RSA) or misplaced OIDs
    ///    (a key-only OID in `signature_alg` or a signature-only OID in `public_key_alg`)
    ///    fail closed with [`VerifyError::InvalidParameters`].
    /// 2. **Stage 2 (cross-family check)**: Incompatible known families (e.g., RSA key
    ///    with ECDSA/Ed25519 signature, EC key — including unrecognized `namedCurve` OIDs —
    ///    with RSA/Ed25519 signature, Ed25519 key with RSA/ECDSA signature) fail closed
    ///    with [`VerifyError::InvalidParameters`].
    /// 3. **Stage 3 (`Known` vs `Custom`)**: Compatible standard pairs resolve to
    ///    [`Self::Known`]; pairs with valid parameters and at least one unrecognized OID
    ///    (or non-NIST `ecPublicKey` `namedCurve` OID) resolve to [`Self::Custom`].
    ///
    /// # RFC parameter rules
    ///
    /// - **RSA PKCS#1 v1.5** (`rsaEncryption`, `sha{256,384,512}WithRSAEncryption`):
    ///   accepts `Some(AlgorithmParameters::Null)` or omitted `None` (RFC 4055 §5;
    ///   legacy interop on `rsaEncryption`); rejects `Some(AlgorithmParameters::Other(_))`.
    /// - **ECDSA** (`ecPublicKey` RFC 5480 §2.1.1, `ecdsa-with-SHA{256,384,512}`
    ///   RFC 5758 §3.2): `ecPublicKey` requires `namedCurve` (`OBJECT IDENTIFIER`);
    ///   `ecdsa-with-SHA*` requires strictly `None`. Cross-hash NIST pairs parse as
    ///   [`VerificationScheme::Ecdsa`] and are subject to backend policy.
    /// - **Ed25519** (RFC 8410 §3): requires strictly `None` on both identifiers.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::str::FromStr;
    /// use tsumiki_asn1::ObjectIdentifier;
    /// use tsumiki_crypto::{
    ///     DigestAlgorithm, VerificationAlgorithm, VerificationScheme, VerifyError,
    /// };
    /// use tsumiki_pkix_types::{AlgorithmIdentifier, AlgorithmParameters};
    ///
    /// let rsa_key = AlgorithmIdentifier::new_with_params(
    ///     ObjectIdentifier::from_str(AlgorithmIdentifier::OID_RSA_ENCRYPTION)?,
    ///     AlgorithmParameters::Null,
    /// );
    /// let rsa_sig = AlgorithmIdentifier::new_with_params(
    ///     ObjectIdentifier::from_str(AlgorithmIdentifier::OID_SHA256_WITH_RSA_ENCRYPTION)?,
    ///     AlgorithmParameters::Null,
    /// );
    /// assert_eq!(
    ///     VerificationAlgorithm::parse(&rsa_key, &rsa_sig)?,
    ///     VerificationAlgorithm::Known(VerificationScheme::RsaPkcs1(DigestAlgorithm::Sha256)),
    /// );
    ///
    /// let ed_with_null = AlgorithmIdentifier::new_with_params(
    ///     ObjectIdentifier::from_str(AlgorithmIdentifier::OID_ED25519)?,
    ///     AlgorithmParameters::Null,
    /// );
    /// assert_eq!(
    ///     VerificationAlgorithm::parse(&ed_with_null, &ed_with_null),
    ///     Err(VerifyError::InvalidParameters),
    /// );
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn parse(
        public_key_alg: &'a AlgorithmIdentifier,
        signature_alg: &'a AlgorithmIdentifier,
    ) -> Result<Self, VerifyError> {
        let key_alg = ParsedPublicKeyAlg::try_from(public_key_alg)?;
        let sig_alg = ParsedSignatureAlg::try_from(signature_alg)?;

        match (key_alg, sig_alg) {
            (ParsedPublicKeyAlg::Rsa, ParsedSignatureAlg::RsaPkcs1(digest)) => {
                Ok(Self::Known(VerificationScheme::RsaPkcs1(digest)))
            }
            (ParsedPublicKeyAlg::Ec(Some(curve)), ParsedSignatureAlg::Ecdsa(digest)) => {
                Ok(Self::Known(VerificationScheme::Ecdsa { curve, digest }))
            }
            (ParsedPublicKeyAlg::Ed25519, ParsedSignatureAlg::Ed25519) => {
                Ok(Self::Known(VerificationScheme::Ed25519))
            }
            (
                ParsedPublicKeyAlg::Rsa,
                ParsedSignatureAlg::Ecdsa(_) | ParsedSignatureAlg::Ed25519,
            )
            | (
                ParsedPublicKeyAlg::Ec(_),
                ParsedSignatureAlg::RsaPkcs1(_) | ParsedSignatureAlg::Ed25519,
            )
            | (
                ParsedPublicKeyAlg::Ed25519,
                ParsedSignatureAlg::RsaPkcs1(_) | ParsedSignatureAlg::Ecdsa(_),
            ) => Err(VerifyError::InvalidParameters),
            (ParsedPublicKeyAlg::Ec(None), ParsedSignatureAlg::Ecdsa(_))
            | (ParsedPublicKeyAlg::Custom, _)
            | (_, ParsedSignatureAlg::Custom) => Ok(Self::Custom {
                public_key_alg,
                signature_alg,
            }),
        }
    }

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParsedPublicKeyAlg {
    Rsa,
    /// `Some(curve)` for NIST P-256/384/521; `None` for any other valid `namedCurve` OID.
    Ec(Option<EcCurve>),
    Ed25519,
    Custom,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParsedSignatureAlg {
    RsaPkcs1(DigestAlgorithm),
    Ecdsa(DigestAlgorithm),
    Ed25519,
    Custom,
}

fn require_absent_params(alg: &AlgorithmIdentifier) -> Result<(), VerifyError> {
    match alg.parameters() {
        None => Ok(()),
        Some(_) => Err(VerifyError::InvalidParameters),
    }
}

fn require_null_or_absent_params(alg: &AlgorithmIdentifier) -> Result<(), VerifyError> {
    match alg.parameters() {
        None | Some(AlgorithmParameters::Null) => Ok(()),
        Some(AlgorithmParameters::Other(_)) => Err(VerifyError::InvalidParameters),
    }
}

fn parse_ec_public_key_params(alg: &AlgorithmIdentifier) -> Result<Option<EcCurve>, VerifyError> {
    match alg.parameters() {
        Some(AlgorithmParameters::Other(raw)) => match raw.element() {
            Element::ObjectIdentifier(curve_oid) => Ok(NamedCurve::try_from(curve_oid)
                .ok()
                .and_then(|named| EcCurve::try_from(named).ok())),
            _ => Err(VerifyError::InvalidParameters),
        },
        None | Some(AlgorithmParameters::Null) => Err(VerifyError::InvalidParameters),
    }
}

impl TryFrom<&AlgorithmIdentifier> for ParsedPublicKeyAlg {
    type Error = VerifyError;

    fn try_from(alg: &AlgorithmIdentifier) -> Result<Self, Self::Error> {
        match alg.algorithm().to_string().as_str() {
            AlgorithmIdentifier::OID_RSA_ENCRYPTION => {
                require_null_or_absent_params(alg).map(|()| Self::Rsa)
            }
            AlgorithmIdentifier::OID_EC_PUBLIC_KEY => parse_ec_public_key_params(alg).map(Self::Ec),
            AlgorithmIdentifier::OID_ED25519 => require_absent_params(alg).map(|()| Self::Ed25519),
            // Recognized signature-only OIDs are never valid in SPKI.algorithm.
            AlgorithmIdentifier::OID_SHA256_WITH_RSA_ENCRYPTION
            | AlgorithmIdentifier::OID_SHA384_WITH_RSA_ENCRYPTION
            | AlgorithmIdentifier::OID_SHA512_WITH_RSA_ENCRYPTION
            | AlgorithmIdentifier::OID_ECDSA_WITH_SHA256
            | AlgorithmIdentifier::OID_ECDSA_WITH_SHA384
            | AlgorithmIdentifier::OID_ECDSA_WITH_SHA512 => Err(VerifyError::InvalidParameters),
            _ => Ok(Self::Custom),
        }
    }
}

impl TryFrom<&AlgorithmIdentifier> for ParsedSignatureAlg {
    type Error = VerifyError;

    fn try_from(alg: &AlgorithmIdentifier) -> Result<Self, Self::Error> {
        match alg.algorithm().to_string().as_str() {
            AlgorithmIdentifier::OID_SHA256_WITH_RSA_ENCRYPTION => {
                require_null_or_absent_params(alg).map(|()| Self::RsaPkcs1(DigestAlgorithm::Sha256))
            }
            AlgorithmIdentifier::OID_SHA384_WITH_RSA_ENCRYPTION => {
                require_null_or_absent_params(alg).map(|()| Self::RsaPkcs1(DigestAlgorithm::Sha384))
            }
            AlgorithmIdentifier::OID_SHA512_WITH_RSA_ENCRYPTION => {
                require_null_or_absent_params(alg).map(|()| Self::RsaPkcs1(DigestAlgorithm::Sha512))
            }
            AlgorithmIdentifier::OID_ECDSA_WITH_SHA256 => {
                require_absent_params(alg).map(|()| Self::Ecdsa(DigestAlgorithm::Sha256))
            }
            AlgorithmIdentifier::OID_ECDSA_WITH_SHA384 => {
                require_absent_params(alg).map(|()| Self::Ecdsa(DigestAlgorithm::Sha384))
            }
            AlgorithmIdentifier::OID_ECDSA_WITH_SHA512 => {
                require_absent_params(alg).map(|()| Self::Ecdsa(DigestAlgorithm::Sha512))
            }
            AlgorithmIdentifier::OID_ED25519 => require_absent_params(alg).map(|()| Self::Ed25519),
            // Recognized key-only OIDs are never valid as X.509 signature algorithms.
            AlgorithmIdentifier::OID_RSA_ENCRYPTION | AlgorithmIdentifier::OID_EC_PUBLIC_KEY => {
                Err(VerifyError::InvalidParameters)
            }
            _ => Ok(Self::Custom),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use AlgorithmIdentifier as Alg;
    use rstest::rstest;
    use std::str::FromStr;
    use tsumiki_asn1::{Integer, ObjectIdentifier, OctetString};
    use tsumiki_pkix_types::RawAlgorithmParameter;

    const RSA_KEY: &str = Alg::OID_RSA_ENCRYPTION;
    const RSA_256: &str = Alg::OID_SHA256_WITH_RSA_ENCRYPTION;
    const RSA_384: &str = Alg::OID_SHA384_WITH_RSA_ENCRYPTION;
    const RSA_512: &str = Alg::OID_SHA512_WITH_RSA_ENCRYPTION;
    const RSA_SHA1: &str = Alg::OID_SHA1_WITH_RSA_ENCRYPTION;
    const EC_KEY: &str = Alg::OID_EC_PUBLIC_KEY;
    const EC_256: &str = Alg::OID_ECDSA_WITH_SHA256;
    const EC_384: &str = Alg::OID_ECDSA_WITH_SHA384;
    const EC_512: &str = Alg::OID_ECDSA_WITH_SHA512;
    const ED25519: &str = Alg::OID_ED25519;
    const RSASSA_PSS: &str = "1.2.840.113549.1.1.10";
    const SECP256K1: &str = "1.3.132.0.10";
    const BRAINPOOL: &str = "1.3.36.3.3.2.8.1.1.7";
    const UNK_KEY: &str = "1.2.3.4.5.1";
    const UNK_SIG: &str = "1.2.3.4.5.2";

    fn alg_none(oid: &str) -> AlgorithmIdentifier {
        Alg::new(ObjectIdentifier::from_str(oid).unwrap())
    }

    fn alg_null(oid: &str) -> AlgorithmIdentifier {
        Alg::new_with_params(
            ObjectIdentifier::from_str(oid).unwrap(),
            AlgorithmParameters::Null,
        )
    }

    fn alg_other(oid: &str, elem: Element) -> AlgorithmIdentifier {
        Alg::new_with_params(
            ObjectIdentifier::from_str(oid).unwrap(),
            AlgorithmParameters::Other(RawAlgorithmParameter::new(elem)),
        )
    }

    fn ec_key(curve_oid: &str) -> AlgorithmIdentifier {
        alg_other(
            EC_KEY,
            Element::ObjectIdentifier(ObjectIdentifier::from_str(curve_oid).unwrap()),
        )
    }

    fn p256() -> AlgorithmIdentifier {
        ec_key(NamedCurve::Secp256r1.oid_str())
    }

    fn int_elem() -> Element {
        Element::Integer(Integer::from(vec![1]))
    }

    #[test]
    fn known_returns_scheme_only_for_known_variant() {
        let id = alg_none("1.2.3.4");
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
        let pk_alg = alg_null("1.2.3.4");
        let sig_alg = alg_none("1.2.3.5");
        let custom = VerificationAlgorithm::Custom {
            public_key_alg: &pk_alg,
            signature_alg: &sig_alg,
        };
        assert_eq!(
            custom.to_string(),
            "custom(key=1.2.3.4 (Null), sig=1.2.3.5)"
        );
    }

    #[rstest]
    #[case(EcCurve::P256, NamedCurve::Secp256r1)]
    #[case(EcCurve::P384, NamedCurve::Secp384r1)]
    #[case(EcCurve::P521, NamedCurve::Secp521r1)]
    fn ec_curve_named_curve_roundtrip(#[case] ec: EcCurve, #[case] named: NamedCurve) {
        assert_eq!(NamedCurve::from(ec), named);
        assert_eq!(EcCurve::try_from(named), Ok(ec));
    }

    #[rstest]
    #[case(NamedCurve::Secp192r1)]
    #[case(NamedCurve::Secp224r1)]
    #[case(NamedCurve::Sect163k1)]
    #[case(NamedCurve::Sect571r1)]
    fn ec_curve_rejects_non_standard_named_curves(#[case] named: NamedCurve) {
        assert_eq!(
            EcCurve::try_from(named),
            Err(VerifyError::UnsupportedAlgorithm)
        );
    }

    #[rstest]
    #[case(RSA_256, DigestAlgorithm::Sha256)]
    #[case(RSA_384, DigestAlgorithm::Sha384)]
    #[case(RSA_512, DigestAlgorithm::Sha512)]
    fn parse_known_rsa_accepts_null_and_absent(
        #[case] sig_oid: &str,
        #[case] digest: DigestAlgorithm,
        #[values(true, false)] key_null: bool,
        #[values(true, false)] sig_null: bool,
    ) {
        let pk = if key_null {
            alg_null(RSA_KEY)
        } else {
            alg_none(RSA_KEY)
        };
        let sig = if sig_null {
            alg_null(sig_oid)
        } else {
            alg_none(sig_oid)
        };
        assert_eq!(
            VerificationAlgorithm::parse(&pk, &sig),
            Ok(VerificationAlgorithm::Known(VerificationScheme::RsaPkcs1(
                digest
            )))
        );
    }

    #[rstest]
    fn parse_known_ecdsa_all_curve_digest_combinations(
        #[values(EcCurve::P256, EcCurve::P384, EcCurve::P521)] curve: EcCurve,
        #[values(
            (EC_256, DigestAlgorithm::Sha256),
            (EC_384, DigestAlgorithm::Sha384),
            (EC_512, DigestAlgorithm::Sha512),
        )]
        sig_spec: (&str, DigestAlgorithm),
    ) {
        let pk = ec_key(NamedCurve::from(curve).oid_str());
        let sig = alg_none(sig_spec.0);
        assert_eq!(
            VerificationAlgorithm::parse(&pk, &sig),
            Ok(VerificationAlgorithm::Known(VerificationScheme::Ecdsa {
                curve,
                digest: sig_spec.1,
            }))
        );
    }

    #[test]
    fn parse_known_ed25519() {
        let ed = alg_none(ED25519);
        assert_eq!(
            VerificationAlgorithm::parse(&ed, &ed),
            Ok(VerificationAlgorithm::Known(VerificationScheme::Ed25519))
        );
    }

    #[rstest]
    // Malformed RSA params (with known and unknown counterpart)
    #[case::rsa_key_other_int(alg_other(RSA_KEY, int_elem()), alg_null(RSA_256))]
    #[case::rsa_key_other_null(alg_other(RSA_KEY, Element::Null), alg_null(RSA_256))]
    #[case::rsa_key_other_custom(alg_other(RSA_KEY, Element::Sequence(vec![])), alg_none(RSASSA_PSS))]
    #[case::rsa_sig_256_other(alg_null(RSA_KEY), alg_other(RSA_256, int_elem()))]
    #[case::rsa_sig_384_other(alg_null(RSA_KEY), alg_other(RSA_384, Element::Null))]
    #[case::rsa_sig_512_custom(alg_none(UNK_KEY), alg_other(RSA_512, Element::Sequence(vec![])))]
    // Malformed EC public key params (absent, implicitCurve Null, specifiedCurve Sequence, etc.)
    #[case::ec_key_absent(alg_none(EC_KEY), alg_none(EC_256))]
    #[case::ec_key_null_custom(alg_null(EC_KEY), alg_none(UNK_SIG))]
    #[case::ec_key_specified_curve(alg_other(EC_KEY, Element::Sequence(vec![])), alg_none(EC_256))]
    #[case::ec_key_specified_custom(alg_other(EC_KEY, Element::Sequence(vec![])), alg_none(UNK_SIG))]
    #[case::ec_key_int(alg_other(EC_KEY, int_elem()), alg_none(EC_256))]
    #[case::ec_key_octets(alg_other(EC_KEY, Element::OctetString(OctetString::from(vec![1]))), alg_none(EC_256))]
    #[case::ec_key_other_null(alg_other(EC_KEY, Element::Null), alg_none(EC_256))]
    // Malformed ECDSA signature params (RFC 5758 requires absent)
    #[case::ecdsa_256_null(p256(), alg_null(EC_256))]
    #[case::ecdsa_384_null(ec_key(NamedCurve::Secp384r1.oid_str()), alg_null(EC_384))]
    #[case::ecdsa_512_other(ec_key(NamedCurve::Secp521r1.oid_str()), alg_other(EC_512, Element::Sequence(vec![])))]
    #[case::ecdsa_256_null_custom(alg_none(UNK_KEY), alg_null(EC_256))]
    // Malformed Ed25519 params (RFC 8410 requires absent on both)
    #[case::ed25519_key_null(alg_null(ED25519), alg_none(ED25519))]
    #[case::ed25519_key_other_custom(alg_other(ED25519, int_elem()), alg_none(UNK_SIG))]
    #[case::ed25519_sig_null(alg_none(ED25519), alg_null(ED25519))]
    #[case::ed25519_sig_null_custom(alg_none(UNK_KEY), alg_null(ED25519))]
    fn parse_stage1_malformed_params_fail_closed(
        #[case] pk: AlgorithmIdentifier,
        #[case] sig: AlgorithmIdentifier,
    ) {
        assert_eq!(
            VerificationAlgorithm::parse(&pk, &sig),
            Err(VerifyError::InvalidParameters)
        );
    }

    #[rstest]
    #[case::rsa256_in_key(alg_null(RSA_256), alg_null(RSA_256))]
    #[case::rsa384_in_key_custom(alg_none(RSA_384), alg_none(UNK_SIG))]
    #[case::rsa512_in_key(alg_null(RSA_512), alg_null(RSA_KEY))]
    #[case::ecdsa256_in_key(alg_none(EC_256), p256())]
    #[case::ecdsa384_in_key_custom(alg_none(EC_384), alg_none(UNK_SIG))]
    #[case::ecdsa512_in_key(alg_none(EC_512), alg_none(EC_512))]
    #[case::rsa_key_in_sig(alg_null(RSA_KEY), alg_null(RSA_KEY))]
    #[case::rsa_key_in_sig_custom(alg_none(UNK_KEY), alg_null(RSA_KEY))]
    #[case::ec_key_in_sig(p256(), p256())]
    #[case::ec_custom_in_sig(alg_none(UNK_KEY), ec_key(BRAINPOOL))]
    fn parse_stage1_misplaced_oids_fail_closed(
        #[case] pk: AlgorithmIdentifier,
        #[case] sig: AlgorithmIdentifier,
    ) {
        assert_eq!(
            VerificationAlgorithm::parse(&pk, &sig),
            Err(VerifyError::InvalidParameters)
        );
    }

    #[rstest]
    #[case::rsa_ecdsa(alg_null(RSA_KEY), alg_none(EC_256))]
    #[case::rsa_ed25519(alg_null(RSA_KEY), alg_none(ED25519))]
    #[case::ec_p256_rsa(p256(), alg_null(RSA_256))]
    #[case::ec_p384_ed25519(ec_key(NamedCurve::Secp384r1.oid_str()), alg_none(ED25519))]
    #[case::ec_brainpool_rsa(ec_key(BRAINPOOL), alg_null(RSA_256))]
    #[case::ec_brainpool_ed25519(ec_key(BRAINPOOL), alg_none(ED25519))]
    #[case::ec_secp256k1_rsa(ec_key(SECP256K1), alg_none(RSA_384))]
    #[case::ed25519_rsa(alg_none(ED25519), alg_null(RSA_256))]
    #[case::ed25519_ecdsa(alg_none(ED25519), alg_none(EC_256))]
    fn parse_stage2_cross_family_mismatches_fail_closed(
        #[case] pk: AlgorithmIdentifier,
        #[case] sig: AlgorithmIdentifier,
    ) {
        assert_eq!(
            VerificationAlgorithm::parse(&pk, &sig),
            Err(VerifyError::InvalidParameters)
        );
    }

    #[rstest]
    #[case::rsa_sha1(alg_null(RSA_KEY), alg_null(RSA_SHA1))]
    #[case::rsa_pss(alg_null(RSA_KEY), alg_other(RSASSA_PSS, Element::Sequence(vec![])))]
    #[case::ec_secp192r1(ec_key(NamedCurve::Secp192r1.oid_str()), alg_none(EC_256))]
    #[case::ec_secp224r1(ec_key(NamedCurve::Secp224r1.oid_str()), alg_none(EC_256))]
    #[case::ec_secp256k1(ec_key(SECP256K1), alg_none(EC_256))]
    #[case::ec_brainpool(ec_key(BRAINPOOL), alg_none(EC_256))]
    #[case::ec_p256_unknown_sig(p256(), alg_none(UNK_SIG))]
    #[case::ed25519_unknown_sig(alg_none(ED25519), alg_none(UNK_SIG))]
    #[case::unknown_key_rsa_sig(alg_none(UNK_KEY), alg_null(RSA_256))]
    #[case::unknown_key_ecdsa_sig(alg_none(UNK_KEY), alg_none(EC_256))]
    #[case::unknown_key_ed25519_sig(alg_none(UNK_KEY), alg_none(ED25519))]
    #[case::unknown_both(alg_null(UNK_KEY), alg_other(UNK_SIG, Element::Sequence(vec![])))]
    fn parse_stage3_custom_escape_hatch(
        #[case] pk: AlgorithmIdentifier,
        #[case] sig: AlgorithmIdentifier,
    ) {
        let parsed = VerificationAlgorithm::parse(&pk, &sig).unwrap();
        assert_eq!(
            parsed,
            VerificationAlgorithm::Custom {
                public_key_alg: &pk,
                signature_alg: &sig,
            }
        );
        assert_eq!(parsed.known(), None);
        if let VerificationAlgorithm::Custom {
            public_key_alg,
            signature_alg,
        } = parsed
        {
            assert!(std::ptr::eq(public_key_alg, &pk));
            assert!(std::ptr::eq(signature_alg, &sig));
        }
    }
}
