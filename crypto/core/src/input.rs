//! Validated zero-cost borrowed input newtypes for signature verification.

use tsumiki_asn1::BitString;
use tsumiki_pkix_types::SubjectPublicKeyInfo;

use crate::error::VerifyError;

/// Validated `SubjectPublicKeyInfo.subjectPublicKey` `BIT STRING` payload.
///
/// Wire format: PKCS#1 `RSAPublicKey` DER for RSA (not full SPKI DER),
/// uncompressed SEC1 point `0x04 || X || Y` for ECDSA, or raw 32-byte key
/// for Ed25519. Non-empty and, via [`TryFrom<&BitString>`] or
/// [`TryFrom<&SubjectPublicKeyInfo>`], `unused_bits() == 0`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SubjectPublicKeyBytes<'a>(&'a [u8]);

impl<'a> SubjectPublicKeyBytes<'a> {
    /// Returns the underlying public key bytes with the original borrow lifetime.
    #[must_use]
    pub const fn as_bytes(&self) -> &'a [u8] {
        self.0
    }
}

impl AsRef<[u8]> for SubjectPublicKeyBytes<'_> {
    fn as_ref(&self) -> &[u8] {
        self.0
    }
}

impl<'a> TryFrom<&'a [u8]> for SubjectPublicKeyBytes<'a> {
    type Error = VerifyError;

    fn try_from(bytes: &'a [u8]) -> Result<Self, Self::Error> {
        if bytes.is_empty() {
            Err(VerifyError::InvalidPublicKey)
        } else {
            Ok(Self(bytes))
        }
    }
}

impl<'a> TryFrom<&'a BitString> for SubjectPublicKeyBytes<'a> {
    type Error = VerifyError;

    fn try_from(bs: &'a BitString) -> Result<Self, Self::Error> {
        if bs.unused_bits() != 0 {
            return Err(VerifyError::InvalidPublicKey);
        }
        Self::try_from(bs.as_bytes())
    }
}

impl<'a> TryFrom<&'a SubjectPublicKeyInfo> for SubjectPublicKeyBytes<'a> {
    type Error = VerifyError;

    fn try_from(spki: &'a SubjectPublicKeyInfo) -> Result<Self, Self::Error> {
        Self::try_from(spki.subject_public_key())
    }
}

/// Validated `signatureValue` `BIT STRING` payload.
///
/// Wire format: raw signature bytes for RSA/Ed25519, or strict ASN.1 DER
/// `Ecdsa-Sig-Value` (accepting low-`s` and high-`s`) for ECDSA. Non-empty
/// and, via [`TryFrom<&BitString>`], `unused_bits() == 0`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SignatureBytes<'a>(&'a [u8]);

impl<'a> SignatureBytes<'a> {
    /// Returns the underlying signature bytes with the original borrow lifetime.
    #[must_use]
    pub const fn as_bytes(&self) -> &'a [u8] {
        self.0
    }
}

impl AsRef<[u8]> for SignatureBytes<'_> {
    fn as_ref(&self) -> &[u8] {
        self.0
    }
}

impl<'a> TryFrom<&'a [u8]> for SignatureBytes<'a> {
    type Error = VerifyError;

    fn try_from(bytes: &'a [u8]) -> Result<Self, Self::Error> {
        if bytes.is_empty() {
            Err(VerifyError::InvalidSignature)
        } else {
            Ok(Self(bytes))
        }
    }
}

impl<'a> TryFrom<&'a BitString> for SignatureBytes<'a> {
    type Error = VerifyError;

    fn try_from(bs: &'a BitString) -> Result<Self, Self::Error> {
        if bs.unused_bits() != 0 {
            return Err(VerifyError::InvalidSignature);
        }
        Self::try_from(bs.as_bytes())
    }
}

/// Exact original to-be-signed bytes.
///
/// # Security
///
/// For X.509 certificates and CRLs (RFC 5280 §4.1.1.3 / §5.1.1.3), callers
/// **MUST** pass the preserved original DER bytes (e.g., `tbs_der()`) and
/// **MUST NOT** pass re-encoded struct bytes. Empty slices are permitted for
/// raw message verification (e.g., RFC 8032 §7.1 test vector 1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TbsBytes<'a>(&'a [u8]);

impl<'a> TbsBytes<'a> {
    /// Returns the underlying to-be-signed bytes with the original borrow lifetime.
    #[must_use]
    pub const fn as_bytes(&self) -> &'a [u8] {
        self.0
    }
}

impl<'a> From<&'a [u8]> for TbsBytes<'a> {
    /// Wraps exact to-be-signed bytes. See [`TbsBytes`] for the original-DER invariant.
    fn from(bytes: &'a [u8]) -> Self {
        Self(bytes)
    }
}

impl AsRef<[u8]> for TbsBytes<'_> {
    fn as_ref(&self) -> &[u8] {
        self.0
    }
}

/// Bundled, validated inputs for [`crate::SignatureVerifier::verify`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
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

    /// Returns the validated public key bytes.
    #[must_use]
    pub const fn public_key(&self) -> SubjectPublicKeyBytes<'a> {
        self.public_key
    }

    /// Returns the to-be-signed bytes.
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
    use std::collections::HashSet;
    use std::str::FromStr;
    use tsumiki_asn1::ObjectIdentifier;
    use tsumiki_pkix_types::AlgorithmIdentifier;

    fn test_spki(public_key: BitString) -> SubjectPublicKeyInfo {
        let alg = AlgorithmIdentifier::new(
            ObjectIdentifier::from_str(AlgorithmIdentifier::OID_ED25519).unwrap(),
        );
        SubjectPublicKeyInfo::new(alg, public_key)
    }

    #[test]
    fn valid_and_empty_inputs() {
        let (pk_bs, sig_bs) = (BitString::new(0, vec![4, 1]), BitString::new(0, vec![0x30]));
        let spki = test_spki(pk_bs.clone());
        let from_spki = VerificationInput::new(
            SubjectPublicKeyBytes::try_from(&spki).unwrap(),
            TbsBytes::from(b"\x30".as_slice()),
            SignatureBytes::try_from(&sig_bs).unwrap(),
        );
        assert_eq!(from_spki.public_key().as_ref(), &[4, 1]);
        assert_eq!(from_spki.tbs().as_ref(), b"\x30");
        assert_eq!(from_spki.signature().as_ref(), &[0x30]);

        let raw = VerificationInput::new(
            SubjectPublicKeyBytes::try_from([0xaa].as_slice()).unwrap(),
            TbsBytes::from(b"".as_slice()),
            SignatureBytes::try_from([0xbb].as_slice()).unwrap(),
        );
        assert_eq!(raw.public_key().as_bytes(), &[0xaa]);
        assert_eq!(raw.tbs().as_bytes(), b"");
        assert_eq!(raw.signature().as_bytes(), &[0xbb]);
        assert_eq!(SubjectPublicKeyBytes::try_from(b"".as_slice()), Err(BadPk));
        assert_eq!(SignatureBytes::try_from(b"".as_slice()), Err(BadSig));

        let set: HashSet<_> = [from_spki, raw].into_iter().collect();
        assert_eq!(set.len(), 2);

        for empty in [BitString::new(0, vec![]), BitString::new(1, vec![])] {
            let empty_spki = test_spki(empty.clone());
            assert_eq!(SubjectPublicKeyBytes::try_from(&empty), Err(BadPk));
            assert_eq!(SubjectPublicKeyBytes::try_from(&empty_spki), Err(BadPk));
            assert_eq!(SignatureBytes::try_from(&empty), Err(BadSig));
        }
    }

    #[rstest]
    fn nonzero_unused_bits_rejected(#[values(1, 2, 3, 4, 5, 6, 7, 8, u8::MAX)] unused: u8) {
        let bad = BitString::new(unused, vec![1]);
        let bad_spki = test_spki(bad.clone());
        assert_eq!(SubjectPublicKeyBytes::try_from(&bad), Err(BadPk));
        assert_eq!(SubjectPublicKeyBytes::try_from(&bad_spki), Err(BadPk));
        assert_eq!(SignatureBytes::try_from(&bad), Err(BadSig));
    }
}
