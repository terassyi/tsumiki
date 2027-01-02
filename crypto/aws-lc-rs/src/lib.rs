//! `aws-lc-rs` cryptographic backend for the **tsumiki** PKI toolkit.
//!
//! Exposes the zero-sized [`AwsLcProvider`] and [`DEFAULT_PROVIDER`] constant
//! implementing [`tsumiki_crypto::SignatureVerifier`]. Underlying `aws-lc-rs`
//! types are kept strictly internal to preserve backend portability.

#![forbid(unsafe_code)]

pub use tsumiki_crypto;

mod ecdsa;
mod ed25519;
mod rsa;

use tsumiki_crypto::{
    SignatureVerifier, VerificationAlgorithm, VerificationInput, VerificationScheme, VerifyError,
};

/// Zero-sized cryptographic provider backed by `aws-lc-rs`.
///
/// # Algorithm Verification Semantics
///
/// - **Ed25519**: enforces raw 32-byte public keys and 64-byte signatures
///   (rejecting full SPKI DER wrappers with [`VerifyError::InvalidPublicKey`])
///   and delegates to AWS-LC's **cofactorless** Ed25519 verifier, which rejects
///   malleable scalars (`S >= L`) per RFC 8032 §5.1.7 but does not reject
///   small-order public keys when the cofactorless equation holds
///   (e.g., `A = identity, R = identity, S = 0`).
/// - **ECDSA (P-256 + SHA-256)**: enforces uncompressed SEC1 points
///   (`0x04 || X || Y`, 65 bytes; rejecting compressed, hybrid, and SPKI DER
///   keys with [`VerifyError::InvalidPublicKey`]) and verifies strict ASN.1 DER
///   `Ecdsa-Sig-Value` signatures (accepting both low-`s` and high-`s`).
/// - **RSA PKCS#1 v1.5 (SHA-256)**: enforces raw PKCS#1 `RSAPublicKey` DER
///   (`2048..=8192`-bit odd modulus and `2..=33`-bit odd public exponent;
///   rejecting SPKI DER wrappers and undersized/oversized/malformed keys with
///   [`VerifyError::InvalidPublicKey`]).
///
/// # Example
///
/// ```
/// use tsumiki_crypto::{
///     SignatureBytes, SignatureVerifier, SubjectPublicKeyBytes, TbsBytes,
///     VerificationAlgorithm, VerificationInput, VerificationScheme,
/// };
/// use tsumiki_crypto_aws_lc_rs::DEFAULT_PROVIDER;
///
/// // RFC 8032 §7.1 TEST 1 (empty message)
/// let pk: [u8; 32] = [
///     0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07,
///     0x3a, 0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07,
///     0x51, 0x1a,
/// ];
/// let sig: [u8; 64] = [
///     0xe5, 0x56, 0x43, 0x00, 0xc3, 0x60, 0xac, 0x72, 0x90, 0x86, 0xe2, 0xcc, 0x80, 0x6e, 0x82,
///     0x8a, 0x84, 0x87, 0x7f, 0x1e, 0xb8, 0xe5, 0xd9, 0x74, 0xd8, 0x73, 0xe0, 0x65, 0x22, 0x49,
///     0x01, 0x55, 0x5f, 0xb8, 0x82, 0x15, 0x90, 0xa3, 0x3b, 0xac, 0xc6, 0x1e, 0x39, 0x70, 0x1c,
///     0xf9, 0xb4, 0x6b, 0xd2, 0x5b, 0xf5, 0xf0, 0x59, 0x5b, 0xbe, 0x24, 0x65, 0x51, 0x41, 0x43,
///     0x8e, 0x7a, 0x10, 0x0b,
/// ];
/// let input = VerificationInput::new(
///     SubjectPublicKeyBytes::try_from(pk.as_slice())?,
///     TbsBytes::from(b"".as_slice()),
///     SignatureBytes::try_from(sig.as_slice())?,
/// );
/// DEFAULT_PROVIDER.verify(VerificationAlgorithm::from(VerificationScheme::Ed25519), input)?;
/// # Ok::<(), tsumiki_crypto::VerifyError>(())
/// ```
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct AwsLcProvider;

/// Default zero-allocation `aws-lc-rs` provider instance.
pub const DEFAULT_PROVIDER: AwsLcProvider = AwsLcProvider;

impl SignatureVerifier for AwsLcProvider {
    fn verify(
        &self,
        algorithm: VerificationAlgorithm<'_>,
        input: VerificationInput<'_>,
    ) -> Result<(), VerifyError> {
        match algorithm {
            VerificationAlgorithm::Known(VerificationScheme::Ed25519) => {
                ed25519::Ed25519Verifier.verify(input)
            }
            VerificationAlgorithm::Known(VerificationScheme::Ecdsa { curve, digest }) => {
                ecdsa::EcdsaVerifier::try_from((curve, digest))?.verify(input)
            }
            VerificationAlgorithm::Known(VerificationScheme::RsaPkcs1(digest)) => {
                rsa::RsaPkcs1Verifier::try_from(digest)?.verify(input)
            }
            VerificationAlgorithm::Known(_) | VerificationAlgorithm::Custom { .. } => {
                Err(VerifyError::UnsupportedAlgorithm)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;
    use std::collections::HashSet;
    use std::str::FromStr;
    use tsumiki_asn1::ObjectIdentifier;
    use tsumiki_crypto::{
        DigestAlgorithm, EcCurve, SignatureBytes, SubjectPublicKeyBytes, TbsBytes,
    };
    use tsumiki_pkix_types::AlgorithmIdentifier;

    fn sample_input() -> VerificationInput<'static> {
        VerificationInput::new(
            SubjectPublicKeyBytes::try_from([0xaa; 32].as_slice()).unwrap(),
            TbsBytes::from(b"tbs".as_slice()),
            SignatureBytes::try_from([0xbb; 64].as_slice()).unwrap(),
        )
    }

    fn default_of<T: Default>() -> T {
        T::default()
    }

    #[test]
    fn provider_traits_and_dyn_dispatch() {
        assert_eq!(default_of::<AwsLcProvider>(), DEFAULT_PROVIDER);
        assert_eq!(HashSet::from([DEFAULT_PROVIDER, AwsLcProvider]).len(), 1);
        let dyn_verifier: &dyn SignatureVerifier = &DEFAULT_PROVIDER;
        let id = AlgorithmIdentifier::new(ObjectIdentifier::from_str("1.2.3.4").unwrap());
        let custom = VerificationAlgorithm::Custom {
            public_key_alg: &id,
            signature_alg: &id,
        };
        assert_eq!(
            dyn_verifier.verify(custom, sample_input()),
            Err(VerifyError::UnsupportedAlgorithm)
        );
    }

    #[rstest]
    #[case(VerificationScheme::RsaPkcs1(DigestAlgorithm::Sha384))]
    #[case(VerificationScheme::RsaPkcs1(DigestAlgorithm::Sha512))]
    #[case(VerificationScheme::Ecdsa { curve: EcCurve::P384, digest: DigestAlgorithm::Sha384 })]
    #[case(VerificationScheme::Ecdsa { curve: EcCurve::P521, digest: DigestAlgorithm::Sha512 })]
    fn unimplemented_schemes_return_unsupported(#[case] scheme: VerificationScheme) {
        assert_eq!(
            DEFAULT_PROVIDER.verify(VerificationAlgorithm::from(scheme), sample_input()),
            Err(VerifyError::UnsupportedAlgorithm)
        );
    }
}
