//! Validated zero-cost borrowed input newtypes for signature verification.

use tsumiki_asn1::BitString;

use crate::error::VerifyError;

macro_rules! define_validated_bytes {
    ($(#[$meta:meta])* $name:ident, $err:expr, $label:literal) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub struct $name<'a>(&'a [u8]);

        impl<'a> $name<'a> {
            #[doc = concat!("Wraps raw ", $label, " bytes, rejecting empty slices.")]
            pub const fn from_raw(bytes: &'a [u8]) -> Result<Self, VerifyError> {
                if bytes.is_empty() { Err($err) } else { Ok(Self(bytes)) }
            }
            #[doc = concat!("Returns the underlying ", $label, " bytes.")]
            #[must_use]
            pub const fn as_bytes(&self) -> &'a [u8] { self.0 }
        }

        impl AsRef<[u8]> for $name<'_> {
            fn as_ref(&self) -> &[u8] { self.0 }
        }

        impl<'a> TryFrom<&'a BitString> for $name<'a> {
            type Error = VerifyError;
            fn try_from(bs: &'a BitString) -> Result<Self, Self::Error> {
                if bs.unused_bits() != 0 { return Err($err); }
                Self::from_raw(bs.as_bytes())
            }
        }
    };
}

define_validated_bytes!(
    /// Validated `SubjectPublicKeyInfo.subjectPublicKey` `BIT STRING` payload.
    ///
    /// Wire format: PKCS#1 `RSAPublicKey` DER for RSA (not full SPKI DER),
    /// uncompressed SEC1 point `0x04 || X || Y` for ECDSA, or raw 32-byte key
    /// for Ed25519. Non-empty and, via [`TryFrom<&BitString>`], `unused_bits() == 0`.
    SubjectPublicKeyBytes,
    VerifyError::InvalidPublicKey,
    "public key"
);

define_validated_bytes!(
    /// Validated `signatureValue` `BIT STRING` payload.
    ///
    /// Wire format: raw signature bytes for RSA/Ed25519, or strict ASN.1 DER
    /// `Ecdsa-Sig-Value` (accepting low-`s` and high-`s`) for ECDSA. Non-empty
    /// and, via [`TryFrom<&BitString>`], `unused_bits() == 0`.
    SignatureBytes,
    VerifyError::InvalidSignature,
    "signature"
);

/// Exact original to-be-signed DER bytes (empty slices allowed, e.g. RFC 8032 §7.1 TV1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TbsBytes<'a>(&'a [u8]);

impl<'a> TbsBytes<'a> {
    /// Wraps exact to-be-signed DER bytes.
    #[must_use]
    pub const fn from_der(bytes: &'a [u8]) -> Self {
        Self(bytes)
    }
    /// Returns the underlying to-be-signed bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &'a [u8] {
        self.0
    }
}

impl AsRef<[u8]> for TbsBytes<'_> {
    fn as_ref(&self) -> &[u8] {
        self.0
    }
}

/// Bundled, validated inputs for [`crate::SignatureVerifier::verify`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerificationInput<'a> {
    public_key: SubjectPublicKeyBytes<'a>,
    tbs: TbsBytes<'a>,
    signature: SignatureBytes<'a>,
}

impl<'a> VerificationInput<'a> {
    /// Constructs a [`VerificationInput`] from pre-validated components.
    #[must_use]
    pub const fn new(
        public_key: SubjectPublicKeyBytes<'a>,
        tbs: TbsBytes<'a>,
        signature: SignatureBytes<'a>,
    ) -> Self {
        Self {
            public_key,
            tbs,
            signature,
        }
    }

    /// Validates `public_key` and `signature` [`BitString`]s and bundles them with `tbs`.
    pub fn from_bit_strings(
        public_key: &'a BitString,
        tbs: TbsBytes<'a>,
        signature: &'a BitString,
    ) -> Result<Self, VerifyError> {
        Ok(Self::new(
            SubjectPublicKeyBytes::try_from(public_key)?,
            tbs,
            SignatureBytes::try_from(signature)?,
        ))
    }

    /// Returns the validated public key bytes.
    #[must_use]
    pub const fn public_key(&self) -> SubjectPublicKeyBytes<'a> {
        self.public_key
    }
    /// Returns the to-be-signed DER bytes.
    #[must_use]
    pub const fn tbs(&self) -> TbsBytes<'a> {
        self.tbs
    }
    /// Returns the validated signature bytes.
    #[must_use]
    pub const fn signature(&self) -> SignatureBytes<'a> {
        self.signature
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use VerifyError::{InvalidPublicKey as BadPk, InvalidSignature as BadSig};
    use rstest::rstest;

    #[test]
    fn valid_and_empty_inputs() {
        let (pk, sig) = (BitString::new(0, vec![4, 1]), BitString::new(0, vec![0x30]));
        let bs =
            VerificationInput::from_bit_strings(&pk, TbsBytes::from_der(b"\x30"), &sig).unwrap();
        assert_eq!(bs.public_key().as_ref(), &[4, 1]);
        assert_eq!(bs.tbs().as_ref(), b"\x30");
        assert_eq!(bs.signature().as_ref(), &[0x30]);

        const RAW_PK: Result<SubjectPublicKeyBytes<'static>, VerifyError> =
            SubjectPublicKeyBytes::from_raw(&[0xaa]);
        const RAW_SIG: Result<SignatureBytes<'static>, VerifyError> =
            SignatureBytes::from_raw(&[0xbb]);
        let raw =
            VerificationInput::new(RAW_PK.unwrap(), TbsBytes::from_der(b""), RAW_SIG.unwrap());
        assert_eq!(raw.public_key().as_bytes(), &[0xaa]);
        assert_eq!(raw.tbs().as_bytes(), b"");
        assert_eq!(raw.signature().as_bytes(), &[0xbb]);
        assert_eq!(SubjectPublicKeyBytes::from_raw(b""), Err(BadPk));
        assert_eq!(SignatureBytes::from_raw(b""), Err(BadSig));

        let tbs = TbsBytes::from_der(b"t");
        for empty in [BitString::new(0, vec![]), BitString::new(1, vec![])] {
            assert_eq!(SubjectPublicKeyBytes::try_from(&empty), Err(BadPk));
            assert_eq!(SignatureBytes::try_from(&empty), Err(BadSig));
            assert_eq!(
                VerificationInput::from_bit_strings(&empty, tbs, &sig),
                Err(BadPk)
            );
            assert_eq!(
                VerificationInput::from_bit_strings(&pk, tbs, &empty),
                Err(BadSig)
            );
        }
    }

    #[rstest]
    fn nonzero_unused_bits_rejected(#[values(1, 2, 3, 4, 5, 6, 7, 8, u8::MAX)] unused: u8) {
        let (bad, ok, tbs) = (
            BitString::new(unused, vec![1]),
            BitString::new(0, vec![1]),
            TbsBytes::from_der(b"t"),
        );
        let build = VerificationInput::from_bit_strings;
        assert_eq!(SubjectPublicKeyBytes::try_from(&bad), Err(BadPk));
        assert_eq!(SignatureBytes::try_from(&bad), Err(BadSig));
        assert_eq!(build(&bad, tbs, &ok), Err(BadPk));
        assert_eq!(build(&ok, tbs, &bad), Err(BadSig));
        assert_eq!(build(&bad, tbs, &bad), Err(BadPk));
    }
}
