//! Signature verification capability trait.

use std::fmt::Debug;
use std::sync::Arc;

use crate::algorithm::VerificationAlgorithm;
use crate::error::VerifyError;
use crate::input::VerificationInput;

/// Pure, deterministic, object-safe signature verification capability.
///
/// ```
/// use tsumiki_crypto::{
///     SignatureBytes, SignatureVerifier, SubjectPublicKeyBytes, TbsBytes,
///     VerificationAlgorithm, VerificationInput, VerificationScheme, VerifyError,
/// };
///
/// #[derive(Debug)]
/// struct Stub;
/// impl SignatureVerifier for Stub {
///     fn verify(
///         &self,
///         _: VerificationAlgorithm<'_>,
///         _: VerificationInput<'_>,
///     ) -> Result<(), VerifyError> {
///         Err(VerifyError::UnsupportedAlgorithm)
///     }
/// }
///
/// let input = VerificationInput::new(
///     SubjectPublicKeyBytes::try_from(b"pk".as_slice())?,
///     TbsBytes::from(b"".as_slice()),
///     SignatureBytes::try_from(b"sig".as_slice())?,
/// );
/// let v: &dyn SignatureVerifier = &Stub;
/// let alg = VerificationAlgorithm::from(VerificationScheme::Ed25519);
/// assert_eq!(v.verify(alg, input), Err(VerifyError::UnsupportedAlgorithm));
/// # Ok::<(), VerifyError>(())
/// ```
pub trait SignatureVerifier: Send + Sync + Debug {
    /// Verifies `input` under `algorithm`.
    ///
    /// Contract across backends:
    /// - Return [`VerifyError::UnsupportedAlgorithm`] when unhandled (including
    ///   [`VerificationAlgorithm::Custom`] in default providers).
    /// - Return [`VerifyError::InvalidPublicKey`] for syntactic/shape/key-size violations.
    /// - Collapse signature-format and cryptographic failures into [`VerifyError::InvalidSignature`].
    fn verify(
        &self,
        algorithm: VerificationAlgorithm<'_>,
        input: VerificationInput<'_>,
    ) -> Result<(), VerifyError>;
}

impl<V: SignatureVerifier + ?Sized> SignatureVerifier for &V {
    fn verify(
        &self,
        algorithm: VerificationAlgorithm<'_>,
        input: VerificationInput<'_>,
    ) -> Result<(), VerifyError> {
        (**self).verify(algorithm, input)
    }
}

impl<V: SignatureVerifier + ?Sized> SignatureVerifier for Box<V> {
    fn verify(
        &self,
        algorithm: VerificationAlgorithm<'_>,
        input: VerificationInput<'_>,
    ) -> Result<(), VerifyError> {
        (**self).verify(algorithm, input)
    }
}

impl<V: SignatureVerifier + ?Sized> SignatureVerifier for Arc<V> {
    fn verify(
        &self,
        algorithm: VerificationAlgorithm<'_>,
        input: VerificationInput<'_>,
    ) -> Result<(), VerifyError> {
        (**self).verify(algorithm, input)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{SignatureBytes, SubjectPublicKeyBytes, TbsBytes, VerificationScheme};
    use VerifyError::{InvalidSignature, UnsupportedAlgorithm};

    #[derive(Debug)]
    struct Mock(Result<(), VerifyError>);

    impl SignatureVerifier for Mock {
        fn verify(
            &self,
            a: VerificationAlgorithm<'_>,
            _: VerificationInput<'_>,
        ) -> Result<(), VerifyError> {
            a.known().map_or(Err(UnsupportedAlgorithm), |_| self.0)
        }
    }

    fn run<V: SignatureVerifier + ?Sized>(
        v: &V,
        a: VerificationAlgorithm<'_>,
        i: VerificationInput<'_>,
    ) -> Result<(), VerifyError> {
        v.verify(a, i)
    }

    #[test]
    fn static_and_dynamic_dispatch_via_blanket_impls() {
        use std::str::FromStr;
        use tsumiki_asn1::ObjectIdentifier;
        use tsumiki_pkix_types::AlgorithmIdentifier;

        let mock = Mock(Ok(()));
        let alg = VerificationAlgorithm::from(VerificationScheme::Ed25519);
        let custom_id = AlgorithmIdentifier::new(ObjectIdentifier::from_str("1.2.3.4").unwrap());
        let custom = VerificationAlgorithm::Custom {
            public_key_alg: &custom_id,
            signature_alg: &custom_id,
        };
        let inp = VerificationInput::new(
            SubjectPublicKeyBytes::try_from([4u8].as_slice()).unwrap(),
            TbsBytes::from(b"tbs".as_slice()),
            SignatureBytes::try_from([0x30u8].as_slice()).unwrap(),
        );
        let dyn_ref: &dyn SignatureVerifier = &mock;
        let boxed: Box<dyn SignatureVerifier> = Box::new(Mock(Ok(())));
        let arced: Arc<dyn SignatureVerifier> = Arc::new(Mock(Err(InvalidSignature)));
        assert_eq!(run(&mock, alg, inp), Ok(()));
        assert_eq!(run(&&mock, alg, inp), Ok(()));
        assert_eq!(run(dyn_ref, alg, inp), Ok(()));
        assert_eq!(run(&dyn_ref, alg, inp), Ok(()));
        assert_eq!(run(&boxed, alg, inp), Ok(()));
        assert_eq!(run(&arced, alg, inp), Err(InvalidSignature));
        assert_eq!(run(dyn_ref, custom, inp), Err(UnsupportedAlgorithm));
        assert_eq!(run(&boxed, custom, inp), Err(UnsupportedAlgorithm));
        assert_eq!(run(&arced, custom, inp), Err(UnsupportedAlgorithm));
    }
}
