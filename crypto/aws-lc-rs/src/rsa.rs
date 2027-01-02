//! RSASSA-PKCS1-v1_5 signature verification (RFC 8017) backed by `aws-lc-rs`.

use aws_lc_rs::signature;
use tsumiki_crypto::{DigestAlgorithm, SubjectPublicKeyBytes, VerificationInput, VerifyError};

const DER_TAG_INTEGER: u8 = 0x02;
const DER_TAG_SEQUENCE: u8 = 0x30;
const MIN_MODULUS_BITS: usize = 2048;
const MAX_MODULUS_BITS: usize = 8192;
// Matches AWS-LC / BoringSSL / ring default public exponent bounds (odd, 3 <= e < 2^33).
const MIN_EXPONENT_BITS: usize = 2;
const MAX_EXPONENT_BITS: usize = 33;

/// RSASSA-PKCS1-v1_5 verifier bound to a supported SHA-2 digest.
#[derive(Clone, Copy)]
pub(crate) struct RsaPkcs1Verifier(&'static signature::RsaParameters);

impl TryFrom<DigestAlgorithm> for RsaPkcs1Verifier {
    type Error = VerifyError;

    fn try_from(digest: DigestAlgorithm) -> Result<Self, Self::Error> {
        match digest {
            DigestAlgorithm::Sha256 => Ok(Self(&signature::RSA_PKCS1_2048_8192_SHA256)),
            DigestAlgorithm::Sha384 => Ok(Self(&signature::RSA_PKCS1_2048_8192_SHA384)),
            DigestAlgorithm::Sha512 => Ok(Self(&signature::RSA_PKCS1_2048_8192_SHA512)),
            _ => Err(VerifyError::UnsupportedAlgorithm),
        }
    }
}

impl RsaPkcs1Verifier {
    /// Verifies `input` after validating its PKCS#1 `RSAPublicKey` DER structure.
    pub(crate) fn verify(self, input: VerificationInput<'_>) -> Result<(), VerifyError> {
        let public_key = Pkcs1PublicKey::try_from(input.public_key())?;

        signature::UnparsedPublicKey::new(self.0, public_key.as_ref())
            .verify(input.tbs().as_bytes(), input.signature().as_bytes())
            .map_err(|_| VerifyError::InvalidSignature)
    }
}

/// Validated raw PKCS#1 `RSAPublicKey` DER (`SEQUENCE { INTEGER(n), INTEGER(e) }`).
///
/// Rejects full SPKI DER wrappers (which `aws-lc-rs` otherwise accepts implicitly),
/// non-canonical DER, out-of-range/even moduli, and invalid or oversized public exponents.
struct Pkcs1PublicKey<'a>(&'a [u8]);

impl AsRef<[u8]> for Pkcs1PublicKey<'_> {
    fn as_ref(&self) -> &[u8] {
        self.0
    }
}

impl<'a> TryFrom<SubjectPublicKeyBytes<'a>> for Pkcs1PublicKey<'a> {
    type Error = VerifyError;

    fn try_from(bytes: SubjectPublicKeyBytes<'a>) -> Result<Self, Self::Error> {
        let (seq_body, outer_rest) = DerSlice::from(bytes.as_bytes()).take_tlv(DER_TAG_SEQUENCE)?;
        outer_rest.ensure_empty()?;

        let (n_bytes, rest) = DerSlice::from(seq_body).take_tlv(DER_TAG_INTEGER)?;
        let (e_bytes, inner_rest) = rest.take_tlv(DER_TAG_INTEGER)?;
        inner_rest.ensure_empty()?;

        let modulus = PositiveDerUint::try_from(n_bytes)?;
        let exponent = PositiveDerUint::try_from(e_bytes)?;

        let valid_modulus = modulus
            .bit_len()
            .is_some_and(|bits| (MIN_MODULUS_BITS..=MAX_MODULUS_BITS).contains(&bits))
            && modulus.is_odd();
        let valid_exponent = exponent
            .bit_len()
            .is_some_and(|bits| (MIN_EXPONENT_BITS..=MAX_EXPONENT_BITS).contains(&bits))
            && exponent.is_odd();

        if valid_modulus && valid_exponent {
            Ok(Self(bytes.as_bytes()))
        } else {
            Err(VerifyError::InvalidPublicKey)
        }
    }
}

/// Immutable zero-copy cursor over strict DER bytes.
#[derive(Clone, Copy)]
struct DerSlice<'a>(&'a [u8]);

impl<'a> From<&'a [u8]> for DerSlice<'a> {
    fn from(bytes: &'a [u8]) -> Self {
        Self(bytes)
    }
}

impl<'a> DerSlice<'a> {
    fn take_tlv(self, expected_tag: u8) -> Result<(&'a [u8], Self), VerifyError> {
        let (&tag, rest) = self.0.split_first().ok_or(VerifyError::InvalidPublicKey)?;
        if tag != expected_tag {
            return Err(VerifyError::InvalidPublicKey);
        }

        let (&first_len, rest) = rest.split_first().ok_or(VerifyError::InvalidPublicKey)?;
        let (len, rest) = if first_len < 0x80 {
            (usize::from(first_len), rest)
        } else {
            let num_bytes = usize::from(first_len & 0x7f);
            if num_bytes == 0 || num_bytes > 4 {
                return Err(VerifyError::InvalidPublicKey);
            }
            let (len_bytes, rest) = rest
                .split_at_checked(num_bytes)
                .ok_or(VerifyError::InvalidPublicKey)?;
            if len_bytes.first() == Some(&0) {
                return Err(VerifyError::InvalidPublicKey);
            }
            let len = len_bytes
                .iter()
                .try_fold(0usize, |acc, &b| {
                    acc.checked_mul(256)?.checked_add(usize::from(b))
                })
                .ok_or(VerifyError::InvalidPublicKey)?;
            if len < 0x80 {
                return Err(VerifyError::InvalidPublicKey);
            }
            (len, rest)
        };

        let (value, trailing) = rest
            .split_at_checked(len)
            .ok_or(VerifyError::InvalidPublicKey)?;
        Ok((value, Self(trailing)))
    }

    fn ensure_empty(self) -> Result<(), VerifyError> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(VerifyError::InvalidPublicKey)
        }
    }
}

/// Strictly minimal, positive big-endian DER `INTEGER` magnitude (first byte non-zero).
#[derive(Clone, Copy)]
struct PositiveDerUint<'a>(&'a [u8]);

impl PositiveDerUint<'_> {
    fn bit_len(self) -> Option<usize> {
        let first = *self.0.first()?;
        self.0
            .len()
            .checked_sub(1)?
            .checked_mul(8)?
            .checked_add(8 - first.leading_zeros() as usize)
    }

    fn is_odd(self) -> bool {
        self.0.last().is_some_and(|&b| b & 1 == 1)
    }
}

impl<'a> TryFrom<&'a [u8]> for PositiveDerUint<'a> {
    type Error = VerifyError;

    fn try_from(bytes: &'a [u8]) -> Result<Self, Self::Error> {
        let (&first, rest) = bytes.split_first().ok_or(VerifyError::InvalidPublicKey)?;
        if first & 0x80 != 0 {
            return Err(VerifyError::InvalidPublicKey);
        }
        if first == 0x00 {
            let &second = rest.first().ok_or(VerifyError::InvalidPublicKey)?;
            if second & 0x80 == 0 {
                return Err(VerifyError::InvalidPublicKey);
            }
            Ok(Self(rest))
        } else {
            Ok(Self(bytes))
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

    const MSG: &[u8] = b"tsumiki-rsa-pkcs1-sha2-vector";

    // OpenSSL-generated 2048-bit PKCS#1 RSAPublicKey DER (270 bytes) and SHA-256/384/512 signatures (256 bytes each)
    const RSA2048_PKCS1: &str = "\
        3082010a0282010100ce5169f27898db106d43f99b66c38063d09edec33c324a\
        2a58fdf1b075b91f8a6637a03248bc4dcd0fc083c4323c99c8c7846024401569\
        8e0af52455809e128d8949883d029f769a44862fdcc665403c74c8bfb624d334\
        fa1eefda8f189c9363289c9b28644c9d4f770722334997193c1acaa86fcd3c11\
        e701325c6a04198570ceb83890137ac7575e5e923d9df31a52b62e340aa1dce5\
        bcf6d199e3e6fd0dc055d420976fdf5db44e6e77e8001516dbc59d1456c27007\
        807a35cfb1c5018011b46a91e7022c48d3149df3ce5c2d7777bd68572d3af196\
        87b69d0f917e5a0db086665a34e6426018448d67bef60f510a208edf0799ef65\
        0397983f851de668a70203010001";
    const RSA2048_SHA256_SIG: &str = "\
        29e8929005e277fb9b7962b909054693b2388e51411b3c8926e0e7efd6a48bff\
        76eae48169d8b8df97b3a5a5f4fc94e2b958108e489198aa67263fc81f8f55e5\
        f30ef811c9e25663023aa34577f8271a096ae954109983950e70834e8c8c96b4\
        15f99e80a839147dabc455401941117f343225e945d7c6a8f06aecc8cc60f3f8\
        85e5ba00df033c1029008a01a8fc18d720c0a327560e423a91f3b85d0463b8f6\
        9bb44aa236020eb27cf3ccaa6d55b8d7b3c26560cadf4932a697288d1b2d6512\
        8c2950790ff9bbe6963d6f2d0a844318fac3d924e1e533f8b6935f826797eab1\
        1a5ec68ed327262c74a8ded91ddca3b322c8dd46a9510d7e8b4b92eca9eb4734";
    const RSA2048_SHA384_SIG: &str = "\
        6f14b535da00a34599cba7594d80a3a4c79288838bf74a2b77bfad3a19be752a\
        1205f78be91e2e8fb4a6a4b44a6227d307d9ede55930821a0189a39075ce3bf7\
        1f83cc97fc9f6aeebb5f7c6cd7f57e9db53b0a0437cc1993ce5432d3b2cad17e\
        9daf21710610a8342c3dfd5c6dc56faf2d48380a1e4413d17ec8197816e78c4b\
        6b4eefe7a7e3b5ab40b45bbc791ae910c3c90cd465e3c0a973558d319e1f5ec5\
        8d4f135f5232c98ed712dbd38d2c547506533a10a6779b4fac8245c9fee7c325\
        c37482ae3fd3608115d61196d37039c1125a30ce5d7ad629df191976b8a0e15c\
        c2f864d5f36b0539ad2398a8ce96c5ab42dc0f38153e0f8e73d78c0b0b97c278";
    const RSA2048_SHA512_SIG: &str = "\
        b59e2d940906eecd4f090a2a2010add1074ba0fe9090e00d45ceb2e54e4bc90f\
        deeb9e229b50373464b4689a654bd427e38932216759be95fe6f5ef0e9e60e8a\
        748d49230fde7eab48a7115815a0b6926e6c1663874ee14bc2dab819e6d7d419\
        97a3e6a72a82812e9dfa5e4c819678fe242d1e1cd1010c31b4d09ed260350b92\
        71bf8968b5cd8387a403104f5d9c54c06f83d6a377328206de7d55337cba3218\
        9bbe537b8bb3a8e931ba60463b2882712cb00a90706814205af0373496ee1084\
        0f4b0e86aa3305d2341569c63aa367b4c92bbd719c072f96e2e5000cb6cc31e2\
        238974a40658eb6c157efbb03ada1989e0689f116d53dfe2b5a1c9d915caefcb";

    // RFC 3279 SPKI DER header wrapping a 270-byte RSAPublicKey (24 bytes)
    const RSA2048_SPKI_PREFIX: [u8; 24] = [
        0x30, 0x82, 0x01, 0x22, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01,
        0x01, 0x01, 0x05, 0x00, 0x03, 0x82, 0x01, 0x0f, 0x00,
    ];

    // OpenSSL-generated 1024-bit PKCS#1 RSAPublicKey DER and matching valid SHA-256 signature
    const RSA1024_PKCS1: &str = "\
        30818902818100b074b7d0772b231e0685fc039629d4b40996d5d329a97f07d6\
        09f93522e204d8dc09f2691473eb0e966aa2fc72922a65a17a2c158b993b11ab\
        80b6eaa19a8e88c0c17f08fff5b440f38ff63bc90147f0649099e34796b04e25\
        b2770f69438ea665443828524b3c622b0298d5c866e11e8f026fbdc5cfb23c8a\
        a794d2887278cb0203010001";
    const RSA1024_SIG: &str = "\
        0bc6796268b53f4f4624ed3780fdacf685a3fb2e4022e331ceb8e82b37ca539d\
        f802ebcbf2f5843cdee2dee22e2e959444bc1ee72fda65d9f5283d80deac62bc\
        557a0063212ba9649db338c8fb21ee192758681e5cd1259fea02de4a671d7523\
        6ce492ff62cfdaeac2940142662a8d0049f4ba206caf8ad785756cfa795daebf";

    fn decode_hex(hex: &str) -> Vec<u8> {
        let (pairs, remainder) = hex.as_bytes().as_chunks::<2>();
        assert!(remainder.is_empty());
        pairs
            .iter()
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    }

    fn encode_der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let len = value.len();
        if len < 0x80 {
            out.push(len as u8);
        } else if len <= 0xff {
            out.extend_from_slice(&[0x81, len as u8]);
        } else {
            out.extend_from_slice(&[0x82, (len >> 8) as u8, (len & 0xff) as u8]);
        }
        out.extend_from_slice(value);
        out
    }

    fn encode_der_uint(mag: &[u8]) -> Vec<u8> {
        let mut val = Vec::with_capacity(mag.len() + 1);
        if mag.first().is_some_and(|&b| b & 0x80 != 0) {
            val.push(0x00);
        }
        val.extend_from_slice(mag);
        encode_der_tlv(DER_TAG_INTEGER, &val)
    }

    fn synthetic_rsa_key(bits: usize, odd_modulus: bool, exp_raw_der_val: &[u8]) -> Vec<u8> {
        let byte_len = bits.div_ceil(8);
        let top_bit = (bits - 1) % 8;
        let mut modulus = vec![0x00; byte_len];
        modulus[0] = 1u8 << top_bit;
        if odd_modulus {
            *modulus.last_mut().unwrap() |= 1;
        }
        let mut body = encode_der_uint(&modulus);
        body.extend_from_slice(&encode_der_tlv(DER_TAG_INTEGER, exp_raw_der_val));
        encode_der_tlv(DER_TAG_SEQUENCE, &body)
    }

    fn verify_rsa(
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
        let alg = VerificationAlgorithm::from(VerificationScheme::RsaPkcs1(digest));
        DEFAULT_PROVIDER.verify(alg, input)
    }

    #[rstest]
    #[case::sha256(DigestAlgorithm::Sha256, RSA2048_SHA256_SIG)]
    #[case::sha384(DigestAlgorithm::Sha384, RSA2048_SHA384_SIG)]
    #[case::sha512(DigestAlgorithm::Sha512, RSA2048_SHA512_SIG)]
    fn accepts_valid_rsa2048_signatures(#[case] digest: DigestAlgorithm, #[case] sig_hex: &str) {
        let pk = decode_hex(RSA2048_PKCS1);
        let sig = decode_hex(sig_hex);
        assert_eq!(verify_rsa(digest, &pk, MSG, &sig), Ok(()));
    }

    #[rstest]
    #[case::sha256_with_sha384_sig(DigestAlgorithm::Sha256, RSA2048_SHA384_SIG)]
    #[case::sha256_with_sha512_sig(DigestAlgorithm::Sha256, RSA2048_SHA512_SIG)]
    #[case::sha384_with_sha256_sig(DigestAlgorithm::Sha384, RSA2048_SHA256_SIG)]
    #[case::sha384_with_sha512_sig(DigestAlgorithm::Sha384, RSA2048_SHA512_SIG)]
    #[case::sha512_with_sha256_sig(DigestAlgorithm::Sha512, RSA2048_SHA256_SIG)]
    #[case::sha512_with_sha384_sig(DigestAlgorithm::Sha512, RSA2048_SHA384_SIG)]
    fn rejects_cross_digest_mismatch(#[case] digest: DigestAlgorithm, #[case] sig_hex: &str) {
        let pk = decode_hex(RSA2048_PKCS1);
        let sig = decode_hex(sig_hex);
        assert_eq!(
            verify_rsa(digest, &pk, MSG, &sig),
            Err(VerifyError::InvalidSignature)
        );
    }

    #[rstest]
    #[case::sha256(DigestAlgorithm::Sha256, RSA2048_SHA256_SIG)]
    #[case::sha384(DigestAlgorithm::Sha384, RSA2048_SHA384_SIG)]
    #[case::sha512(DigestAlgorithm::Sha512, RSA2048_SHA512_SIG)]
    fn rejects_spki_wrapped_and_1024bit_keys(
        #[case] digest: DigestAlgorithm,
        #[case] sig_hex: &str,
    ) {
        let pk2048 = decode_hex(RSA2048_PKCS1);
        let sig2048 = decode_hex(sig_hex);
        let spki_der: Vec<u8> = RSA2048_SPKI_PREFIX.into_iter().chain(pk2048).collect();
        assert_eq!(spki_der.len(), 294);
        assert_eq!(
            verify_rsa(digest, &spki_der, MSG, &sig2048),
            Err(VerifyError::InvalidPublicKey)
        );

        let pk1024 = decode_hex(RSA1024_PKCS1);
        let sig1024 = decode_hex(RSA1024_SIG);
        assert_eq!(
            verify_rsa(digest, &pk1024, MSG, &sig1024),
            Err(VerifyError::InvalidPublicKey)
        );
    }

    #[rstest]
    #[case::too_small_2047(synthetic_rsa_key(2047, true, &[0x01, 0x00, 0x01]))]
    #[case::too_large_8193(synthetic_rsa_key(8193, true, &[0x01, 0x00, 0x01]))]
    #[case::even_modulus(synthetic_rsa_key(2048, false, &[0x01, 0x00, 0x01]))]
    #[case::exp_zero(synthetic_rsa_key(2048, true, &[0x00]))]
    #[case::exp_one(synthetic_rsa_key(2048, true, &[0x01]))]
    #[case::exp_two(synthetic_rsa_key(2048, true, &[0x02]))]
    #[case::exp_even_four(synthetic_rsa_key(2048, true, &[0x04]))]
    #[case::exp_even_65536(synthetic_rsa_key(2048, true, &[0x01, 0x00, 0x00]))]
    #[case::exp_negative(synthetic_rsa_key(2048, true, &[0xff]))]
    #[case::exp_non_minimal_zero(synthetic_rsa_key(2048, true, &[0x00, 0x03]))]
    #[case::exp_34_bits(synthetic_rsa_key(2048, true, &[0x02, 0x00, 0x00, 0x00, 0x01]))]
    fn rejects_invalid_modulus_and_exponent_keys(#[case] key: Vec<u8>) {
        let sig = decode_hex(RSA2048_SHA256_SIG);
        assert_eq!(
            verify_rsa(DigestAlgorithm::Sha256, &key, MSG, &sig),
            Err(VerifyError::InvalidPublicKey)
        );
    }

    #[test]
    fn rejects_exponent_ge_modulus_and_accepts_upper_key_bounds() {
        let sig = decode_hex(RSA2048_SHA256_SIG);

        // e == modulus fails key validation
        let mut eq_mod = vec![0x00; 256];
        eq_mod[0] = 0x80;
        eq_mod[255] = 0x01;
        let mut body = encode_der_uint(&eq_mod);
        body.extend_from_slice(&encode_der_uint(&eq_mod));
        let eq_key = encode_der_tlv(DER_TAG_SEQUENCE, &body);
        assert_eq!(
            verify_rsa(DigestAlgorithm::Sha256, &eq_key, MSG, &sig),
            Err(VerifyError::InvalidPublicKey)
        );

        // 33-bit max odd exponent (2^33 - 1) passes key bounds and fails signature check
        let exp33_key = synthetic_rsa_key(2048, true, &[0x01, 0xff, 0xff, 0xff, 0xff]);
        assert_eq!(
            verify_rsa(DigestAlgorithm::Sha256, &exp33_key, MSG, &sig),
            Err(VerifyError::InvalidSignature)
        );

        // 8192-bit well-formed key passes key bounds and fails signature check
        let key8192 = synthetic_rsa_key(8192, true, &[0x01, 0x00, 0x01]);
        assert_eq!(
            verify_rsa(DigestAlgorithm::Sha256, &key8192, MSG, &sig),
            Err(VerifyError::InvalidSignature)
        );
    }

    #[test]
    fn rejects_malformed_pkcs1_der_keys() {
        let pk = decode_hex(RSA2048_PKCS1);
        let sig = decode_hex(RSA2048_SHA256_SIG);

        // Trailing garbage byte
        let mut trailing = pk.clone();
        trailing.push(0x00);
        assert_eq!(
            verify_rsa(DigestAlgorithm::Sha256, &trailing, MSG, &sig),
            Err(VerifyError::InvalidPublicKey)
        );

        // Truncated key
        assert_eq!(
            verify_rsa(DigestAlgorithm::Sha256, &pk[..pk.len() - 1], MSG, &sig),
            Err(VerifyError::InvalidPublicKey)
        );

        // Extra third element in SEQUENCE
        let (seq_body, _) = DerSlice::from(pk.as_slice())
            .take_tlv(DER_TAG_SEQUENCE)
            .unwrap();
        let mut extra_body = seq_body.to_vec();
        extra_body.extend_from_slice(&[0x02, 0x01, 0x03]);
        let extra = encode_der_tlv(DER_TAG_SEQUENCE, &extra_body);
        assert_eq!(
            verify_rsa(DigestAlgorithm::Sha256, &extra, MSG, &sig),
            Err(VerifyError::InvalidPublicKey)
        );

        // Non-minimal overlong length on exponent (0x02 0x81 0x03 0x01 0x00 0x01)
        let mut bad_exp_len = seq_body[..seq_body.len() - 5].to_vec();
        bad_exp_len.extend_from_slice(&[0x02, 0x81, 0x03, 0x01, 0x00, 0x01]);
        let overlong = encode_der_tlv(DER_TAG_SEQUENCE, &bad_exp_len);
        assert_eq!(
            verify_rsa(DigestAlgorithm::Sha256, &overlong, MSG, &sig),
            Err(VerifyError::InvalidPublicKey)
        );
    }

    #[rstest]
    #[case::sha256(DigestAlgorithm::Sha256, RSA2048_SHA256_SIG)]
    #[case::sha384(DigestAlgorithm::Sha384, RSA2048_SHA384_SIG)]
    #[case::sha512(DigestAlgorithm::Sha512, RSA2048_SHA512_SIG)]
    fn rejects_tampered_message_signature_and_wrong_sig_length(
        #[case] digest: DigestAlgorithm,
        #[case] sig_hex: &str,
    ) {
        let pk = decode_hex(RSA2048_PKCS1);
        let sig = decode_hex(sig_hex);

        assert_eq!(
            verify_rsa(digest, &pk, b"tampered-message", &sig),
            Err(VerifyError::InvalidSignature)
        );

        let mut flipped = sig.clone();
        flipped[128] ^= 0x01;
        assert_eq!(
            verify_rsa(digest, &pk, MSG, &flipped),
            Err(VerifyError::InvalidSignature)
        );

        assert_eq!(
            verify_rsa(digest, &pk, MSG, &sig[..255]),
            Err(VerifyError::InvalidSignature)
        );

        let mut longer = sig;
        longer.push(0x00);
        assert_eq!(
            verify_rsa(digest, &pk, MSG, &longer),
            Err(VerifyError::InvalidSignature)
        );
    }
}
