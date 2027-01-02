//! ECDSA signature verification (RFC 5480 / RFC 5758) backed by `aws-lc-rs`.

use aws_lc_rs::signature;
use tsumiki_crypto::{
    DigestAlgorithm, EcCurve, SubjectPublicKeyBytes, VerificationInput, VerifyError,
};

const SEC1_UNCOMPRESSED_TAG: u8 = 0x04;
const P256_UNCOMPRESSED_POINT_LEN: usize = 65; // 0x04 || X (32B) || Y (32B)
const P384_UNCOMPRESSED_POINT_LEN: usize = 97; // 0x04 || X (48B) || Y (48B)
const P521_UNCOMPRESSED_POINT_LEN: usize = 133; // 0x04 || X (66B) || Y (66B)

/// Matched-strength ECDSA verifier bound to a supported NIST curve and digest.
#[derive(Clone, Copy)]
pub(crate) enum EcdsaVerifier {
    P256,
    P384,
    P521,
}

impl TryFrom<(EcCurve, DigestAlgorithm)> for EcdsaVerifier {
    type Error = VerifyError;

    fn try_from((curve, digest): (EcCurve, DigestAlgorithm)) -> Result<Self, Self::Error> {
        match (curve, digest) {
            (EcCurve::P256, DigestAlgorithm::Sha256) => Ok(Self::P256),
            (EcCurve::P384, DigestAlgorithm::Sha384) => Ok(Self::P384),
            (EcCurve::P521, DigestAlgorithm::Sha512) => Ok(Self::P521),
            _ => Err(VerifyError::UnsupportedAlgorithm),
        }
    }
}

impl EcdsaVerifier {
    fn algorithm(self) -> &'static signature::EcdsaVerificationAlgorithm {
        match self {
            Self::P256 => &signature::ECDSA_P256_SHA256_ASN1,
            Self::P384 => &signature::ECDSA_P384_SHA384_ASN1,
            Self::P521 => &signature::ECDSA_P521_SHA512_ASN1,
        }
    }

    fn uncompressed_point_len(self) -> usize {
        match self {
            Self::P256 => P256_UNCOMPRESSED_POINT_LEN,
            Self::P384 => P384_UNCOMPRESSED_POINT_LEN,
            Self::P521 => P521_UNCOMPRESSED_POINT_LEN,
        }
    }

    /// Verifies an ASN.1 DER `Ecdsa-Sig-Value` signature (accepting both low-`s`
    /// and high-`s`) against a validated uncompressed SEC1 public key point.
    pub(crate) fn verify(self, input: VerificationInput<'_>) -> Result<(), VerifyError> {
        let public_key = UncompressedSec1Key::try_from((self, input.public_key()))?;

        signature::UnparsedPublicKey::new(self.algorithm(), public_key.as_ref())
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

impl<'a> TryFrom<(EcdsaVerifier, SubjectPublicKeyBytes<'a>)> for UncompressedSec1Key<'a> {
    type Error = VerifyError;

    fn try_from(
        (verifier, bytes): (EcdsaVerifier, SubjectPublicKeyBytes<'a>),
    ) -> Result<Self, Self::Error> {
        let raw = bytes.as_bytes();
        if raw.len() == verifier.uncompressed_point_len()
            && raw.first() == Some(&SEC1_UNCOMPRESSED_TAG)
        {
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

    const MSG: &[u8] = b"sample";

    #[derive(Clone, Copy)]
    struct CurveVector {
        curve: EcCurve,
        digest: DigestAlgorithm,
        coord_len: usize,
        pk_uncompressed: &'static str,
        pk_compressed: &'static str,
        pk_hybrid: &'static str,
        spki_prefix: &'static [u8],
        sig_high_s: &'static str,
        sig_low_s: &'static str,
        sig_raw_fixed: &'static str,
    }

    // RFC 6979 §A.2.5 (NIST P-256, SHA-256, message = b"sample")
    const P256: CurveVector = CurveVector {
        curve: EcCurve::P256,
        digest: DigestAlgorithm::Sha256,
        coord_len: 32,
        pk_uncompressed: "0460fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6\
            7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299",
        pk_compressed: "0360fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6",
        pk_hybrid: "0760fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6\
            7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299",
        // RFC 5480 P-256 SPKI DER header (26 bytes before 65-byte point)
        spki_prefix: &[
            0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06,
            0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
        ],
        sig_high_s: "3046022100efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716\
            022100f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8",
        sig_low_s: "3045022100efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716\
            02200834e36ad29a83bf2bc9385e491d6099c8fdf9d1ed67aa7ea5f51f93782857a9",
        sig_raw_fixed: "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716\
            0834e36ad29a83bf2bc9385e491d6099c8fdf9d1ed67aa7ea5f51f93782857a9",
    };

    // OpenSSL-generated NIST P-384 (SHA-384, message = b"sample")
    const P384: CurveVector = CurveVector {
        curve: EcCurve::P384,
        digest: DigestAlgorithm::Sha384,
        coord_len: 48,
        pk_uncompressed: "\
            041fa33c4cf05727021df7e2aa08be13b9cbfcff29c9401f8c241705dfd1a564\
            b1501bdd4881213d696e16dde364649ca1a4a48d502e6e010bb25518678196c2\
            3734a8678d66b17b3a168a677423d7c8c85ad45b3d1ea53887e4cc9c51380baa5f",
        pk_compressed: "\
            031fa33c4cf05727021df7e2aa08be13b9cbfcff29c9401f8c241705dfd1a564\
            b1501bdd4881213d696e16dde364649ca1",
        pk_hybrid: "\
            071fa33c4cf05727021df7e2aa08be13b9cbfcff29c9401f8c241705dfd1a564\
            b1501bdd4881213d696e16dde364649ca1a4a48d502e6e010bb25518678196c2\
            3734a8678d66b17b3a168a677423d7c8c85ad45b3d1ea53887e4cc9c51380baa5f",
        // RFC 5480 P-384 SPKI DER header (23 bytes before 97-byte point)
        spki_prefix: &[
            0x30, 0x76, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06,
            0x05, 0x2b, 0x81, 0x04, 0x00, 0x22, 0x03, 0x62, 0x00,
        ],
        sig_high_s: "\
            306502304da7cef067c206de18d9f3916ad8a470e886f726628ca3987c1fbec5\
            6aef41084585a65d47b97f63eed126fc333da4f9\
            023100bf59b81ab25f4a4c04767aa7d312c090a3ff03801535e6550014c70af8\
            753f3dc6b0f49f5300598b32ff1a5c81fa5cd3",
        sig_low_s: "\
            306402304da7cef067c206de18d9f3916ad8a470e886f726628ca3987c1fbec5\
            6aef41084585a65d47b97f63eed126fc333da4f9\
            023040a647e54da0b5b3fb8985582ced3f6f5c00fc7feaca19aac74e8676fbc1\
            eea191691912f5b04defb9ecff0e4acacca0",
        sig_raw_fixed: "\
            4da7cef067c206de18d9f3916ad8a470e886f726628ca3987c1fbec56aef4108\
            4585a65d47b97f63eed126fc333da4f940a647e54da0b5b3fb8985582ced3f6f\
            5c00fc7feaca19aac74e8676fbc1eea191691912f5b04defb9ecff0e4acacca0",
    };

    // OpenSSL-generated NIST P-521 (SHA-512, message = b"sample")
    const P521: CurveVector = CurveVector {
        curve: EcCurve::P521,
        digest: DigestAlgorithm::Sha512,
        coord_len: 66,
        pk_uncompressed: "\
            0401ab86618b62c8be37e40c9abcf19d187d0711beed34effbb04f71f534a67e\
            b9b3e3ea590e7bac21bd0bb2d7abd4db1a23df4998791915f05df8b8071f688d\
            46a28f00b9b50501176f9aae9fb1ece3f52d0cd41549f2c9cd003f5b4d3802b7\
            1b0b521d1459ab3cafeee8d0273e36809f7a0e7175e8b9efae1e07115b31f518\
            aac231e933",
        pk_compressed: "\
            0301ab86618b62c8be37e40c9abcf19d187d0711beed34effbb04f71f534a67e\
            b9b3e3ea590e7bac21bd0bb2d7abd4db1a23df4998791915f05df8b8071f688d\
            46a28f",
        pk_hybrid: "\
            0701ab86618b62c8be37e40c9abcf19d187d0711beed34effbb04f71f534a67e\
            b9b3e3ea590e7bac21bd0bb2d7abd4db1a23df4998791915f05df8b8071f688d\
            46a28f00b9b50501176f9aae9fb1ece3f52d0cd41549f2c9cd003f5b4d3802b7\
            1b0b521d1459ab3cafeee8d0273e36809f7a0e7175e8b9efae1e07115b31f518\
            aac231e933",
        // RFC 5480 P-521 SPKI DER header (25 bytes before 133-byte point)
        spki_prefix: &[
            0x30, 0x81, 0x9b, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
            0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x23, 0x03, 0x81, 0x86, 0x00,
        ],
        sig_high_s: "\
            3081880242013d0aad9e24e270a4578363f7df4771bbeff4a9cb6fedd72a4bf0\
            85839aba5c83a799ba9289979be3936b925c14af0b5bbf6df666369a996d0a60\
            e2d9362125fae7\
            0242010e01d8a6bbed7b2ae77308a7d597b74fa3a0656409faadab9f33111159\
            57e5925062a5ab743e7964d0474d1c203dfa87490a271851777364969b1c5d8b\
            7abe12e4",
        sig_low_s: "\
            3081880242013d0aad9e24e270a4578363f7df4771bbeff4a9cb6fedd72a4bf0\
            85839aba5c83a799ba9289979be3936b925c14af0b5bbf6df666369a996d0a60\
            e2d9362125fae7\
            024200f1fe2759441284d5188cf7582a6848b05c5f9a9bf605525460cceeeea6\
            a81a6da9eee0dc0f80b6319b387ee528b90f1e87318eb1671228e31820535993\
            167a5125",
        sig_raw_fixed: "\
            013d0aad9e24e270a4578363f7df4771bbeff4a9cb6fedd72a4bf085839aba5c\
            83a799ba9289979be3936b925c14af0b5bbf6df666369a996d0a60e2d9362125\
            fae700f1fe2759441284d5188cf7582a6848b05c5f9a9bf605525460cceeeea6\
            a81a6da9eee0dc0f80b6319b387ee528b90f1e87318eb1671228e31820535993\
            167a5125",
    };

    fn decode_hex(hex: &str) -> Vec<u8> {
        let (pairs, remainder) = hex.as_bytes().as_chunks::<2>();
        assert!(remainder.is_empty());
        pairs
            .iter()
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    }

    fn verify_ecdsa(
        curve: EcCurve,
        digest: DigestAlgorithm,
        pk: &[u8],
        msg: &[u8],
        sig: &[u8],
    ) -> Result<(), VerifyError> {
        let input = VerificationInput::new(
            SubjectPublicKeyBytes::try_from(pk).unwrap(),
            TbsBytes::from(msg),
            SignatureBytes::try_from(sig).unwrap(),
        );
        let alg = VerificationAlgorithm::from(VerificationScheme::Ecdsa { curve, digest });
        DEFAULT_PROVIDER.verify(alg, input)
    }

    #[rstest]
    #[case::p256(P256)]
    #[case::p384(P384)]
    #[case::p521(P521)]
    fn accepts_valid_low_and_high_s_der_signatures(#[case] v: CurveVector) {
        let pk = decode_hex(v.pk_uncompressed);
        assert_eq!(
            verify_ecdsa(v.curve, v.digest, &pk, MSG, &decode_hex(v.sig_high_s)),
            Ok(())
        );
        assert_eq!(
            verify_ecdsa(v.curve, v.digest, &pk, MSG, &decode_hex(v.sig_low_s)),
            Ok(())
        );
    }

    #[rstest]
    #[case::p256(P256)]
    #[case::p384(P384)]
    #[case::p521(P521)]
    fn rejects_compressed_hybrid_and_spki_public_keys(#[case] v: CurveVector) {
        let sig = decode_hex(v.sig_low_s);
        assert_eq!(
            verify_ecdsa(v.curve, v.digest, &decode_hex(v.pk_compressed), MSG, &sig),
            Err(VerifyError::InvalidPublicKey)
        );
        assert_eq!(
            verify_ecdsa(v.curve, v.digest, &decode_hex(v.pk_hybrid), MSG, &sig),
            Err(VerifyError::InvalidPublicKey)
        );

        let spki_der: Vec<u8> = v
            .spki_prefix
            .iter()
            .copied()
            .chain(decode_hex(v.pk_uncompressed))
            .collect();
        assert_eq!(
            verify_ecdsa(v.curve, v.digest, &spki_der, MSG, &sig),
            Err(VerifyError::InvalidPublicKey)
        );
    }

    #[rstest]
    #[case::p256(P256, &[1, 32, 33, 64, 66, 97])]
    #[case::p384(P384, &[1, 49, 65, 96, 98, 133])]
    #[case::p521(P521, &[1, 65, 67, 97, 132, 134])]
    fn rejects_wrong_public_key_lengths(#[case] v: CurveVector, #[case] bad_lens: &[usize]) {
        let sig = decode_hex(v.sig_low_s);
        for &len in bad_lens {
            let pk = vec![0x04; len];
            assert_eq!(
                verify_ecdsa(v.curve, v.digest, &pk, MSG, &sig),
                Err(VerifyError::InvalidPublicKey)
            );
        }
    }

    #[rstest]
    #[case::p256(P256)]
    #[case::p384(P384)]
    #[case::p521(P521)]
    fn rejects_off_curve_point_and_tampered_inputs(#[case] v: CurveVector) {
        let sig = decode_hex(v.sig_low_s);
        let mut off_curve = vec![0u8; 1 + 2 * v.coord_len];
        off_curve[0] = 0x04;
        off_curve[v.coord_len] = 0x01;
        off_curve[2 * v.coord_len] = 0x01;
        assert_eq!(
            verify_ecdsa(v.curve, v.digest, &off_curve, MSG, &sig),
            Err(VerifyError::InvalidSignature)
        );

        let pk = decode_hex(v.pk_uncompressed);
        assert_eq!(
            verify_ecdsa(v.curve, v.digest, &pk, b"samplf", &sig),
            Err(VerifyError::InvalidSignature)
        );
        assert_eq!(
            verify_ecdsa(v.curve, v.digest, &pk, b"", &sig),
            Err(VerifyError::InvalidSignature)
        );

        // Tamper r and s bytes in place while preserving DER framing
        let mut bad_r = sig.clone();
        bad_r[10] ^= 0x01;
        assert_eq!(
            verify_ecdsa(v.curve, v.digest, &pk, MSG, &bad_r),
            Err(VerifyError::InvalidSignature)
        );

        let mut bad_s = sig;
        *bad_s.last_mut().unwrap() ^= 0x01;
        assert_eq!(
            verify_ecdsa(v.curve, v.digest, &pk, MSG, &bad_s),
            Err(VerifyError::InvalidSignature)
        );
    }

    #[rstest]
    // Trailing garbage byte after valid DER SEQUENCE
    #[case::p256_trailing_byte(P256, format!("{}00", P256.sig_low_s))]
    #[case::p384_trailing_byte(P384, format!("{}00", P384.sig_low_s))]
    #[case::p521_trailing_byte(P521, format!("{}00", P521.sig_low_s))]
    // Overlong SEQUENCE length (P-256: 0x81 0x45; P-521: 0x82 0x00 0x88)
    #[case::p256_overlong_length(P256, format!("3081{}", &P256.sig_low_s[2..]))]
    #[case::p521_overlong_length(P521, format!("308200{}", &P521.sig_low_s[4..]))]
    // Indefinite-length BER encoding (0x30 0x80 ... 0x00 0x00)
    #[case::p256_indefinite_length(P256, format!("3080{}0000", &P256.sig_low_s[4..]))]
    // Negative r integer (MSB 1 without leading 0x00)
    #[case::p256_negative_r(
        P256,
        "30440220efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716\
         02200834e36ad29a83bf2bc9385e491d6099c8fdf9d1ed67aa7ea5f51f93782857a9"
            .to_string()
    )]
    // Non-minimal leading 0x00 on positive s_low (MSB 0)
    #[case::p256_non_minimal_s_padding(
        P256,
        "3046022100efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716\
         0221000834e36ad29a83bf2bc9385e491d6099c8fdf9d1ed67aa7ea5f51f93782857a9"
            .to_string()
    )]
    // Zero r and zero s
    #[case::p256_zero_r(P256, "3006020100020101".to_string())]
    #[case::p256_zero_s(P256, "3006020101020100".to_string())]
    // Raw fixed r || s instead of DER across all three curves
    #[case::p256_raw_fixed_rs(P256, P256.sig_raw_fixed.to_string())]
    #[case::p384_raw_fixed_rs(P384, P384.sig_raw_fixed.to_string())]
    #[case::p521_raw_fixed_rs(P521, P521.sig_raw_fixed.to_string())]
    // Truncated DER signature across all three curves
    #[case::p256_truncated(P256, P256.sig_low_s[..P256.sig_low_s.len() - 4].to_string())]
    #[case::p384_truncated(P384, P384.sig_low_s[..P384.sig_low_s.len() - 4].to_string())]
    #[case::p521_truncated(P521, P521.sig_low_s[..P521.sig_low_s.len() - 4].to_string())]
    fn rejects_non_canonical_and_malformed_der_signatures(
        #[case] v: CurveVector,
        #[case] sig_hex: String,
    ) {
        let pk = decode_hex(v.pk_uncompressed);
        let sig = decode_hex(&sig_hex);
        assert_eq!(
            verify_ecdsa(v.curve, v.digest, &pk, MSG, &sig),
            Err(VerifyError::InvalidSignature)
        );
    }

    #[rstest]
    #[case::x_top_bit(1)]
    #[case::y_top_bit(67)]
    fn rejects_p521_out_of_field_top_bits(#[case] coord_msb_idx: usize) {
        let mut pk = decode_hex(P521.pk_uncompressed);
        pk[coord_msb_idx] |= 0x02;
        let sig = decode_hex(P521.sig_low_s);
        assert_eq!(
            verify_ecdsa(P521.curve, P521.digest, &pk, MSG, &sig),
            Err(VerifyError::InvalidSignature)
        );
    }

    #[rstest]
    #[case::p256_sha384(P256, DigestAlgorithm::Sha384)]
    #[case::p256_sha512(P256, DigestAlgorithm::Sha512)]
    #[case::p384_sha256(P384, DigestAlgorithm::Sha256)]
    #[case::p384_sha512(P384, DigestAlgorithm::Sha512)]
    #[case::p521_sha256(P521, DigestAlgorithm::Sha256)]
    #[case::p521_sha384(P521, DigestAlgorithm::Sha384)]
    fn rejects_cross_hash_pairings(#[case] v: CurveVector, #[case] digest: DigestAlgorithm) {
        let pk = decode_hex(v.pk_uncompressed);
        let sig = decode_hex(v.sig_low_s);
        assert_eq!(
            verify_ecdsa(v.curve, digest, &pk, MSG, &sig),
            Err(VerifyError::UnsupportedAlgorithm)
        );
    }
}
