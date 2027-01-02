//! Ed25519 signature verification (RFC 8032 / RFC 8410) backed by `aws-lc-rs`.

use aws_lc_rs::signature;
use tsumiki_crypto::{SignatureBytes, SubjectPublicKeyBytes, VerificationInput, VerifyError};

const ED25519_PUBLIC_KEY_LEN: usize = 32;
const ED25519_SIGNATURE_LEN: usize = 64;

/// Ed25519 verifier backed by `aws-lc-rs`.
///
/// # Backend Semantics (RFC 8032 §5.1.7)
///
/// `aws-lc-rs` performs **cofactorless** verification (`[S]B - [k]A == R`)
/// while enforcing canonical scalar bounds (`S < L`). It does **not** reject
/// small-order public keys when the cofactorless equation is satisfied
/// (for example, `A = identity, R = identity, S = 0` verifies as `Ok(())`
/// for any message, whereas `A = identity, R = order-4, S = 0` is rejected).
#[derive(Clone, Copy)]
pub(crate) struct Ed25519Verifier;

impl Ed25519Verifier {
    /// Verifies a raw 32-byte Ed25519 public key and 64-byte signature.
    pub(crate) fn verify(self, input: VerificationInput<'_>) -> Result<(), VerifyError> {
        let public_key = RawEd25519PublicKey::try_from(input.public_key())?;
        let signature = RawEd25519Signature::try_from(input.signature())?;

        signature::UnparsedPublicKey::new(&signature::ED25519, public_key.as_ref())
            .verify(input.tbs().as_bytes(), signature.as_ref())
            .map_err(|_| VerifyError::InvalidSignature)
    }
}

/// Validated raw 32-byte Ed25519 public key.
///
/// Rejects full SPKI DER wrappers (which `aws-lc-rs` otherwise accepts
/// implicitly) and wrong lengths with [`VerifyError::InvalidPublicKey`].
struct RawEd25519PublicKey<'a>(&'a [u8; ED25519_PUBLIC_KEY_LEN]);

impl AsRef<[u8]> for RawEd25519PublicKey<'_> {
    fn as_ref(&self) -> &[u8] {
        self.0
    }
}

impl<'a> TryFrom<SubjectPublicKeyBytes<'a>> for RawEd25519PublicKey<'a> {
    type Error = VerifyError;

    fn try_from(bytes: SubjectPublicKeyBytes<'a>) -> Result<Self, Self::Error> {
        bytes
            .as_bytes()
            .try_into()
            .map(Self)
            .map_err(|_| VerifyError::InvalidPublicKey)
    }
}

/// Validated raw 64-byte Ed25519 signature.
struct RawEd25519Signature<'a>(&'a [u8; ED25519_SIGNATURE_LEN]);

impl AsRef<[u8]> for RawEd25519Signature<'_> {
    fn as_ref(&self) -> &[u8] {
        self.0
    }
}

impl<'a> TryFrom<SignatureBytes<'a>> for RawEd25519Signature<'a> {
    type Error = VerifyError;

    fn try_from(bytes: SignatureBytes<'a>) -> Result<Self, Self::Error> {
        bytes
            .as_bytes()
            .try_into()
            .map(Self)
            .map_err(|_| VerifyError::InvalidSignature)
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

    // RFC 8032 §7.1 TEST 1 (empty message)
    const TV1_PK: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
    const TV1_MSG: &str = "";
    const TV1_SIG: &str = "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
                           5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b";

    // RFC 8032 §7.1 TEST 2 (1-byte message)
    const TV2_PK: &str = "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c";
    const TV2_MSG: &str = "72";
    const TV2_SIG: &str = "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da\
                           085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00";

    // RFC 8032 §7.1 TEST 3 (2-byte message)
    const TV3_PK: &str = "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025";
    const TV3_MSG: &str = "af82";
    const TV3_SIG: &str = "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac\
                           18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a";

    // Ed25519 subgroup order L (RFC 8032 §5.1, little-endian)
    const L_LE: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x10,
    ];

    // RFC 8410 §4 Ed25519 SubjectPublicKeyInfo DER header (12 bytes)
    const ED25519_SPKI_PREFIX: [u8; 12] = [
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    ];

    fn decode_hex(hex: &str) -> Vec<u8> {
        let (pairs, remainder) = hex.as_bytes().as_chunks::<2>();
        assert!(remainder.is_empty());
        pairs
            .iter()
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    }

    fn verify_raw(pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), VerifyError> {
        let input = VerificationInput::new(
            SubjectPublicKeyBytes::try_from(pk).unwrap(),
            TbsBytes::from(msg),
            SignatureBytes::try_from(sig).unwrap(),
        );
        DEFAULT_PROVIDER.verify(
            VerificationAlgorithm::from(VerificationScheme::Ed25519),
            input,
        )
    }

    #[rstest]
    #[case::rfc8032_tv1_empty(TV1_PK, TV1_MSG, TV1_SIG)]
    #[case::rfc8032_tv2_one_byte(TV2_PK, TV2_MSG, TV2_SIG)]
    #[case::rfc8032_tv3_two_bytes(TV3_PK, TV3_MSG, TV3_SIG)]
    fn rfc8032_test_vectors_pass(#[case] pk: &str, #[case] msg: &str, #[case] sig: &str) {
        assert_eq!(
            verify_raw(&decode_hex(pk), &decode_hex(msg), &decode_hex(sig)),
            Ok(())
        );
    }

    #[test]
    fn rejects_spki_der_wrapped_public_key() {
        let raw_pk = decode_hex(TV1_PK);
        let sig = decode_hex(TV1_SIG);
        let spki_der: Vec<u8> = ED25519_SPKI_PREFIX.into_iter().chain(raw_pk).collect();
        assert_eq!(spki_der.len(), 44);
        assert_eq!(
            verify_raw(&spki_der, b"", &sig),
            Err(VerifyError::InvalidPublicKey)
        );
    }

    #[rstest]
    #[case(1)]
    #[case(31)]
    #[case(33)]
    #[case(64)]
    fn rejects_wrong_public_key_lengths(#[case] len: usize) {
        let pk = vec![0x42; len];
        let sig = decode_hex(TV1_SIG);
        assert_eq!(
            verify_raw(&pk, b"", &sig),
            Err(VerifyError::InvalidPublicKey)
        );
    }

    #[rstest]
    #[case(1)]
    #[case(63)]
    #[case(65)]
    #[case(128)]
    fn rejects_wrong_signature_lengths(#[case] len: usize) {
        let pk = decode_hex(TV1_PK);
        let sig = vec![0x42; len];
        assert_eq!(
            verify_raw(&pk, b"", &sig),
            Err(VerifyError::InvalidSignature)
        );
    }

    #[rstest]
    #[case::flip_r_first(0)]
    #[case::flip_r_last(31)]
    #[case::flip_s_first(32)]
    #[case::flip_s_last(63)]
    fn rejects_tampered_signature(#[case] index: usize) {
        let pk = decode_hex(TV1_PK);
        let mut sig = decode_hex(TV1_SIG);
        sig[index] ^= 0x01;
        assert_eq!(
            verify_raw(&pk, b"", &sig),
            Err(VerifyError::InvalidSignature)
        );
    }

    #[test]
    fn rejects_tampered_message_and_wrong_key() {
        let pk1 = decode_hex(TV1_PK);
        let pk2 = decode_hex(TV2_PK);
        let sig1 = decode_hex(TV1_SIG);
        let sig2 = decode_hex(TV2_SIG);

        assert_eq!(
            verify_raw(&pk1, b"x", &sig1),
            Err(VerifyError::InvalidSignature)
        );
        assert_eq!(
            verify_raw(&pk2, b"\x73", &sig2),
            Err(VerifyError::InvalidSignature)
        );
        assert_eq!(
            verify_raw(&pk2, b"", &sig1),
            Err(VerifyError::InvalidSignature)
        );
    }

    #[test]
    fn rejects_malleable_signature_s_ge_l() {
        let pk = decode_hex(TV1_PK);
        let mut sig = decode_hex(TV1_SIG);

        // Replace S with S + L (little-endian), which must be rejected per RFC 8032 §5.1.7.
        let mut carry = 0u16;
        for (s_byte, l_byte) in sig[32..64].iter_mut().zip(L_LE) {
            let sum = u16::from(*s_byte) + u16::from(l_byte) + carry;
            *s_byte = (sum & 0xff) as u8;
            carry = sum >> 8;
        }
        assert_eq!(carry, 0);

        assert_eq!(
            verify_raw(&pk, b"", &sig),
            Err(VerifyError::InvalidSignature)
        );
    }

    #[rstest]
    #[case::empty(b"".as_slice())]
    #[case::nonempty(b"tsumiki-ed25519-identity-key-check".as_slice())]
    fn cofactorless_and_identity_key_semantics(#[case] msg: &[u8]) {
        // Identity point (0, 1) encodes as [0x01, 0, ..., 0].
        let mut identity_pk = [0u8; 32];
        identity_pk[0] = 0x01;

        // R = [0; 32] encodes an order-4 point != identity, so cofactorless
        // verification ([0]B - [k]A = identity != R) rejects it.
        let order4_r_sig = [0u8; 64];
        assert_eq!(
            verify_raw(&identity_pk, msg, &order4_r_sig),
            Err(VerifyError::InvalidSignature)
        );

        // Distinguishing vector: A = identity, R = identity, S = 0 satisfies
        // [0]B - [k]A = identity == R. AWS-LC's cofactorless ED25519_verify
        // accepts this without rejecting small-order public keys.
        let mut identity_r_sig = [0u8; 64];
        identity_r_sig[0] = 0x01;
        assert_eq!(verify_raw(&identity_pk, msg, &identity_r_sig), Ok(()));
    }
}
