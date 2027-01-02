//! ECDSA signature verification (RFC 5480 / RFC 5758) backed by `aws-lc-rs`.

use aws_lc_rs::signature;
use tsumiki_crypto::{
    DigestAlgorithm, EcCurve, SubjectPublicKeyBytes, VerificationInput, VerifyError,
};

const SEC1_UNCOMPRESSED_TAG: u8 = 0x04;
const P256_UNCOMPRESSED_POINT_LEN: usize = 65; // 0x04 || X (32B) || Y (32B)

/// Matched-strength ECDSA verifier bound to a supported NIST curve and digest.
#[derive(Clone, Copy)]
pub(crate) struct EcdsaVerifier {
    curve: EcCurve,
    alg: &'static signature::EcdsaVerificationAlgorithm,
}

impl TryFrom<(EcCurve, DigestAlgorithm)> for EcdsaVerifier {
    type Error = VerifyError;

    fn try_from((curve, digest): (EcCurve, DigestAlgorithm)) -> Result<Self, Self::Error> {
        match (curve, digest) {
            (EcCurve::P256, DigestAlgorithm::Sha256) => Ok(Self {
                curve,
                alg: &signature::ECDSA_P256_SHA256_ASN1,
            }),
            _ => Err(VerifyError::UnsupportedAlgorithm),
        }
    }
}

impl EcdsaVerifier {
    /// Verifies an ASN.1 DER `Ecdsa-Sig-Value` signature (accepting both low-`s`
    /// and high-`s`) against a validated uncompressed SEC1 public key point.
    pub(crate) fn verify(self, input: VerificationInput<'_>) -> Result<(), VerifyError> {
        let public_key = UncompressedSec1Key::try_from((self.curve, input.public_key()))?;

        signature::UnparsedPublicKey::new(self.alg, public_key.as_ref())
            .verify(input.tbs().as_bytes(), input.signature().as_bytes())
            .map_err(|_| VerifyError::InvalidSignature)
    }
}

/// Validated uncompressed SEC1 EC public key point (`0x04 || X || Y`).
///
/// Rejects compressed (`0x02`/`0x03`), hybrid (`0x06`/`0x07`), wrong-length,
/// and full SPKI DER keys (which `aws-lc-rs` otherwise accepts implicitly)
/// with [`VerifyError::InvalidPublicKey`].
struct UncompressedSec1Key<'a>(&'a [u8]);

impl AsRef<[u8]> for UncompressedSec1Key<'_> {
    fn as_ref(&self) -> &[u8] {
        self.0
    }
}

impl<'a> TryFrom<(EcCurve, SubjectPublicKeyBytes<'a>)> for UncompressedSec1Key<'a> {
    type Error = VerifyError;

    fn try_from((curve, bytes): (EcCurve, SubjectPublicKeyBytes<'a>)) -> Result<Self, Self::Error> {
        let expected_len = match curve {
            EcCurve::P256 => P256_UNCOMPRESSED_POINT_LEN,
            _ => return Err(VerifyError::UnsupportedAlgorithm),
        };
        let raw = bytes.as_bytes();
        if raw.len() == expected_len && raw.first() == Some(&SEC1_UNCOMPRESSED_TAG) {
            Ok(Self(raw))
        } else {
            Err(VerifyError::InvalidPublicKey)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::DEFAULT_PROVIDER;
    use rstest::rstest;
    use tsumiki_crypto::{
        SignatureBytes, SignatureVerifier, SubjectPublicKeyBytes, TbsBytes, VerificationAlgorithm,
        VerificationScheme,
    };

    // RFC 6979 §A.2.5 (NIST P-256, SHA-256, message = b"sample")
    const MSG: &[u8] = b"sample";
    const PK_UNCOMPRESSED: &str = "0460fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6\
         7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299";
    const PK_COMPRESSED: &str =
        "0360fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6";
    const PK_HYBRID: &str = "0760fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6\
         7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299";
    // High-s signature directly from RFC 6979 §A.2.5 (s > n / 2)
    const SIG_HIGH_S_DER: &str = "3046022100efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716\
         022100f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8";
    // Low-s counterpart (r, n - s) for the same key and message (s < n / 2)
    const SIG_LOW_S_DER: &str = "3045022100efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716\
         02200834e36ad29a83bf2bc9385e491d6099c8fdf9d1ed67aa7ea5f51f93782857a9";
    // Raw 64-byte r || s (fixed width, non-DER)
    const SIG_RAW_FIXED: &str = "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716\
         0834e36ad29a83bf2bc9385e491d6099c8fdf9d1ed67aa7ea5f51f93782857a9";

    // RFC 5480 P-256 SubjectPublicKeyInfo DER header (26 bytes before 65-byte point)
    const P256_SPKI_PREFIX: [u8; 26] = [
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08,
        0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
    ];

    fn decode_hex(hex: &str) -> Vec<u8> {
        let (pairs, remainder) = hex.as_bytes().as_chunks::<2>();
        assert!(remainder.is_empty());
        pairs
            .iter()
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    }

    fn verify_p256(pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), VerifyError> {
        let input = VerificationInput::new(
            SubjectPublicKeyBytes::try_from(pk).unwrap(),
            TbsBytes::from(msg),
            SignatureBytes::try_from(sig).unwrap(),
        );
        let alg = VerificationAlgorithm::from(VerificationScheme::Ecdsa {
            curve: EcCurve::P256,
            digest: DigestAlgorithm::Sha256,
        });
        DEFAULT_PROVIDER.verify(alg, input)
    }

    #[rstest]
    #[case::high_s_rfc6979(SIG_HIGH_S_DER)]
    #[case::low_s_counterpart(SIG_LOW_S_DER)]
    fn accepts_valid_low_and_high_s_der_signatures(#[case] sig_hex: &str) {
        let pk = decode_hex(PK_UNCOMPRESSED);
        let sig = decode_hex(sig_hex);
        assert_eq!(verify_p256(&pk, MSG, &sig), Ok(()));
    }

    #[test]
    fn rejects_compressed_hybrid_and_spki_public_keys() {
        let sig = decode_hex(SIG_LOW_S_DER);
        assert_eq!(
            verify_p256(&decode_hex(PK_COMPRESSED), MSG, &sig),
            Err(VerifyError::InvalidPublicKey)
        );
        assert_eq!(
            verify_p256(&decode_hex(PK_HYBRID), MSG, &sig),
            Err(VerifyError::InvalidPublicKey)
        );

        let spki_der: Vec<u8> = P256_SPKI_PREFIX
            .into_iter()
            .chain(decode_hex(PK_UNCOMPRESSED))
            .collect();
        assert_eq!(spki_der.len(), 91);
        assert_eq!(
            verify_p256(&spki_der, MSG, &sig),
            Err(VerifyError::InvalidPublicKey)
        );
    }

    #[rstest]
    #[case(1)]
    #[case(32)]
    #[case(33)]
    #[case(64)]
    #[case(66)]
    fn rejects_wrong_public_key_lengths(#[case] len: usize) {
        let mut pk = vec![0x04; len];
        pk[0] = 0x04;
        let sig = decode_hex(SIG_LOW_S_DER);
        assert_eq!(
            verify_p256(&pk, MSG, &sig),
            Err(VerifyError::InvalidPublicKey)
        );
    }

    #[test]
    fn rejects_off_curve_point_and_tampered_inputs() {
        let sig = decode_hex(SIG_LOW_S_DER);
        let mut off_curve = [0u8; 65];
        off_curve[0] = 0x04;
        off_curve[32] = 0x01;
        off_curve[64] = 0x01;
        assert_eq!(
            verify_p256(&off_curve, MSG, &sig),
            Err(VerifyError::InvalidSignature)
        );

        let pk = decode_hex(PK_UNCOMPRESSED);
        assert_eq!(
            verify_p256(&pk, b"samplf", &sig),
            Err(VerifyError::InvalidSignature)
        );
        assert_eq!(
            verify_p256(&pk, b"", &sig),
            Err(VerifyError::InvalidSignature)
        );

        // Tamper r and s bytes in place
        let mut bad_r = sig.clone();
        bad_r[10] ^= 0x01;
        assert_eq!(
            verify_p256(&pk, MSG, &bad_r),
            Err(VerifyError::InvalidSignature)
        );

        let mut bad_s = sig;
        bad_s[50] ^= 0x01;
        assert_eq!(
            verify_p256(&pk, MSG, &bad_s),
            Err(VerifyError::InvalidSignature)
        );
    }

    #[rstest]
    // Trailing garbage byte after valid DER SEQUENCE
    #[case::trailing_byte(format!("{SIG_LOW_S_DER}00"))]
    // Overlong SEQUENCE length (0x81 0x45 instead of 0x45)
    #[case::overlong_length(format!("3081{}", &SIG_LOW_S_DER[2..]))]
    // Indefinite-length BER encoding (0x30 0x80 ... 0x00 0x00)
    #[case::indefinite_length(format!("3080{}0000", &SIG_LOW_S_DER[4..]))]
    // Negative r integer (MSB 1 without leading 0x00)
    #[case::negative_r(
        "30440220efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716\
         02200834e36ad29a83bf2bc9385e491d6099c8fdf9d1ed67aa7ea5f51f93782857a9"
            .to_string()
    )]
    // Non-minimal leading 0x00 on positive s_low (MSB 0)
    #[case::non_minimal_s_padding(
        "3046022100efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716\
         0221000834e36ad29a83bf2bc9385e491d6099c8fdf9d1ed67aa7ea5f51f93782857a9"
            .to_string()
    )]
    // Zero r and zero s
    #[case::zero_r("3006020100020101".to_string())]
    #[case::zero_s("3006020101020100".to_string())]
    // Raw 64-byte fixed r || s instead of DER
    #[case::raw_fixed_rs(SIG_RAW_FIXED.to_string())]
    // Truncated DER signature
    #[case::truncated(SIG_LOW_S_DER[..SIG_LOW_S_DER.len() - 4].to_string())]
    fn rejects_non_canonical_and_malformed_der_signatures(#[case] sig_hex: String) {
        let pk = decode_hex(PK_UNCOMPRESSED);
        let sig = decode_hex(&sig_hex);
        assert_eq!(
            verify_p256(&pk, MSG, &sig),
            Err(VerifyError::InvalidSignature)
        );
    }

    #[rstest]
    #[case(EcCurve::P256, DigestAlgorithm::Sha384)]
    #[case(EcCurve::P256, DigestAlgorithm::Sha512)]
    #[case(EcCurve::P384, DigestAlgorithm::Sha256)]
    #[case(EcCurve::P384, DigestAlgorithm::Sha384)]
    #[case(EcCurve::P521, DigestAlgorithm::Sha256)]
    #[case(EcCurve::P521, DigestAlgorithm::Sha512)]
    fn rejects_cross_hash_and_unimplemented_curves(
        #[case] curve: EcCurve,
        #[case] digest: DigestAlgorithm,
    ) {
        let pk = decode_hex(PK_UNCOMPRESSED);
        let sig = decode_hex(SIG_LOW_S_DER);
        let input = VerificationInput::new(
            SubjectPublicKeyBytes::try_from(pk.as_slice()).unwrap(),
            TbsBytes::from(MSG),
            SignatureBytes::try_from(sig.as_slice()).unwrap(),
        );
        let alg = VerificationAlgorithm::from(VerificationScheme::Ecdsa { curve, digest });
        assert_eq!(
            DEFAULT_PROVIDER.verify(alg, input),
            Err(VerifyError::UnsupportedAlgorithm)
        );
    }
}
