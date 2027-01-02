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

    const MSG: &[u8] = b"tsumiki-rsa-pkcs1-sha256-vector";

    // OpenSSL-generated 2048-bit PKCS#1 RSAPublicKey DER (270 bytes) and SHA-256 signature (256 bytes)
    const RSA2048_PKCS1: &str = "\
        3082010a0282010100a9b2e8d70abc6ab9b0c3b425a6415a9dcc36146c1cc4b5\
        2f253136ed0faad8f3bd8ae1d7a865f65aaf16ac89a8ae0e48caa1870efb1a1b\
        adbd29d15cd1fdde4b2b61a1180ed5519b49ed2d5ccc350afa0e66162bf582b6\
        d2a1d34cfce8cb38c329d66f1baf4d9bd1da9534cbc53cdc8aedc3d3d23c4399\
        039888f73d4c621b58f001550525a7e6e032c0095269e6e9c36daceb4fe74a5d\
        7a58dbbdbbde3c8ab91ed94f7504a6d118df5bf67a42a63acb9526964f125bf5\
        d5c0482bb93dac0dd684993ce2b53280c3057d4e37be7e9a672989a8a3efc7d4\
        cefe40963569bb07144a8bb6e2fee401c43e8a1e6c0f1a16f304446674d429bd\
        4aa9a076700f2f2d8d0203010001";
    const RSA2048_SIG: &str = "\
        171249a9e6758bfc6e0cee4f4a5a0a503560a12865cdc80973e4c160d93529fe\
        d27345e791f61727d65f2e59545664ffafc36f1c9bcde440825ef488d1978139\
        14e9dfc5cc4ade972fb8c4e757ffa9c40f73e4c06b9b9cd9b92aa993bd71d164\
        cf73db2ee2d89a67e193196c1265f8089f096758633b03c37ad44a6227647d9e\
        d101b0705805419d4957df16e6e1898bb08e68eaba235081982bd60ae9ae4a98\
        28e8c15607ce1d894f96ea043c4eda94d46d3f34d19cc1f24878582470ae4c7d\
        65f2e8a071d702b79ef46dd9bb592569d93e284f57de94ba862d9312b9b4f392\
        041261289084a5b1ae3c3b57fe96e39aa5de9078b469e67c8e6c49f41ac71a4d";

    // RFC 3279 SPKI DER header wrapping a 270-byte RSAPublicKey (24 bytes)
    const RSA2048_SPKI_PREFIX: [u8; 24] = [
        0x30, 0x82, 0x01, 0x22, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01,
        0x01, 0x01, 0x05, 0x00, 0x03, 0x82, 0x01, 0x0f, 0x00,
    ];

    // OpenSSL-generated 1024-bit PKCS#1 RSAPublicKey DER and matching valid SHA-256 signature
    const RSA1024_PKCS1: &str = "\
        30818902818100b75e68cb4410313672a4e870422baa5c0f563b181b194c7eff\
        9f5da03002e6942b9f8397ac3f821c866aebb6c522ade963b6ec034e47b4e639\
        a771275511a0367b756b826dcd2278abef3bae54bd4b9002d47ffbd4ae6ad558\
        5ddc816ca09aad8bb566efc12575063b357b4073589a98ba822cbe2ead6e6227\
        eabd9b3fd57ced0203010001";
    const RSA1024_SIG: &str = "\
        3bc55c0b3883977dea1ac984089f80785d629e4f8ebecc6d6b3bc906eeac4018\
        b6726b0e06db0918b93cf29d888213e6a38806a034a08df4a0d4289ca47ea8ec\
        7dd57b20646bc6d536324e4fba188bbda5088301cf4b31a0d92afd81ec7b0c0b\
        912c1d37774770d0669c6db0049508f5672fe3b6d900e8cfefa6125a88fc0644";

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

    fn verify_rsa256(pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), VerifyError> {
        let input = VerificationInput::new(
            SubjectPublicKeyBytes::try_from(pk).unwrap(),
            TbsBytes::from(msg),
            SignatureBytes::try_from(sig).unwrap(),
        );
        let alg =
            VerificationAlgorithm::from(VerificationScheme::RsaPkcs1(DigestAlgorithm::Sha256));
        DEFAULT_PROVIDER.verify(alg, input)
    }

    #[test]
    fn accepts_valid_rsa2048_sha256_signature() {
        let pk = decode_hex(RSA2048_PKCS1);
        let sig = decode_hex(RSA2048_SIG);
        assert_eq!(verify_rsa256(&pk, MSG, &sig), Ok(()));
    }

    #[test]
    fn rejects_spki_wrapped_and_1024bit_keys() {
        let pk2048 = decode_hex(RSA2048_PKCS1);
        let sig2048 = decode_hex(RSA2048_SIG);
        let spki_der: Vec<u8> = RSA2048_SPKI_PREFIX.into_iter().chain(pk2048).collect();
        assert_eq!(spki_der.len(), 294);
        assert_eq!(
            verify_rsa256(&spki_der, MSG, &sig2048),
            Err(VerifyError::InvalidPublicKey)
        );

        let pk1024 = decode_hex(RSA1024_PKCS1);
        let sig1024 = decode_hex(RSA1024_SIG);
        assert_eq!(
            verify_rsa256(&pk1024, MSG, &sig1024),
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
        let sig = decode_hex(RSA2048_SIG);
        assert_eq!(
            verify_rsa256(&key, MSG, &sig),
            Err(VerifyError::InvalidPublicKey)
        );
    }

    #[test]
    fn rejects_exponent_ge_modulus_and_accepts_upper_key_bounds() {
        let sig = decode_hex(RSA2048_SIG);

        // e == modulus fails key validation
        let mut eq_mod = vec![0x00; 256];
        eq_mod[0] = 0x80;
        eq_mod[255] = 0x01;
        let mut body = encode_der_uint(&eq_mod);
        body.extend_from_slice(&encode_der_uint(&eq_mod));
        let eq_key = encode_der_tlv(DER_TAG_SEQUENCE, &body);
        assert_eq!(
            verify_rsa256(&eq_key, MSG, &sig),
            Err(VerifyError::InvalidPublicKey)
        );

        // 33-bit max odd exponent (2^33 - 1) passes key bounds and fails signature check
        let exp33_key = synthetic_rsa_key(2048, true, &[0x01, 0xff, 0xff, 0xff, 0xff]);
        assert_eq!(
            verify_rsa256(&exp33_key, MSG, &sig),
            Err(VerifyError::InvalidSignature)
        );

        // 8192-bit well-formed key passes key bounds and fails signature check
        let key8192 = synthetic_rsa_key(8192, true, &[0x01, 0x00, 0x01]);
        assert_eq!(
            verify_rsa256(&key8192, MSG, &sig),
            Err(VerifyError::InvalidSignature)
        );
    }

    #[test]
    fn rejects_malformed_pkcs1_der_keys() {
        let pk = decode_hex(RSA2048_PKCS1);
        let sig = decode_hex(RSA2048_SIG);

        // Trailing garbage byte
        let mut trailing = pk.clone();
        trailing.push(0x00);
        assert_eq!(
            verify_rsa256(&trailing, MSG, &sig),
            Err(VerifyError::InvalidPublicKey)
        );

        // Truncated key
        assert_eq!(
            verify_rsa256(&pk[..pk.len() - 1], MSG, &sig),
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
            verify_rsa256(&extra, MSG, &sig),
            Err(VerifyError::InvalidPublicKey)
        );

        // Non-minimal overlong length on exponent (0x02 0x81 0x03 0x01 0x00 0x01)
        let mut bad_exp_len = seq_body[..seq_body.len() - 5].to_vec();
        bad_exp_len.extend_from_slice(&[0x02, 0x81, 0x03, 0x01, 0x00, 0x01]);
        let overlong = encode_der_tlv(DER_TAG_SEQUENCE, &bad_exp_len);
        assert_eq!(
            verify_rsa256(&overlong, MSG, &sig),
            Err(VerifyError::InvalidPublicKey)
        );
    }

    #[test]
    fn rejects_tampered_message_signature_and_wrong_sig_length() {
        let pk = decode_hex(RSA2048_PKCS1);
        let sig = decode_hex(RSA2048_SIG);

        assert_eq!(
            verify_rsa256(&pk, b"tampered-message", &sig),
            Err(VerifyError::InvalidSignature)
        );

        let mut flipped = sig.clone();
        flipped[128] ^= 0x01;
        assert_eq!(
            verify_rsa256(&pk, MSG, &flipped),
            Err(VerifyError::InvalidSignature)
        );

        assert_eq!(
            verify_rsa256(&pk, MSG, &sig[..255]),
            Err(VerifyError::InvalidSignature)
        );

        let mut longer = sig;
        longer.push(0x00);
        assert_eq!(
            verify_rsa256(&pk, MSG, &longer),
            Err(VerifyError::InvalidSignature)
        );
    }

    #[rstest]
    #[case(DigestAlgorithm::Sha384)]
    #[case(DigestAlgorithm::Sha512)]
    fn unimplemented_rsa_digests_return_unsupported(#[case] digest: DigestAlgorithm) {
        let pk = decode_hex(RSA2048_PKCS1);
        let sig = decode_hex(RSA2048_SIG);
        let input = VerificationInput::new(
            SubjectPublicKeyBytes::try_from(pk.as_slice()).unwrap(),
            TbsBytes::from(MSG),
            SignatureBytes::try_from(sig.as_slice()).unwrap(),
        );
        let alg = VerificationAlgorithm::from(VerificationScheme::RsaPkcs1(digest));
        assert_eq!(
            DEFAULT_PROVIDER.verify(alg, input),
            Err(VerifyError::UnsupportedAlgorithm)
        );
    }
}
