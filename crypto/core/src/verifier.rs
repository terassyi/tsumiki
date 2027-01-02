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
///     SubjectPublicKeyBytes::from_raw(b"pk")?,
///     TbsBytes::from_der(b""),
///     SignatureBytes::from_raw(b"sig")?,
/// );
/// let v: &dyn SignatureVerifier = &Stub;
/// let alg = VerificationAlgorithm::Known(VerificationScheme::Ed25519);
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

macro_rules! impl_delegating_verifier {
    ($v:ident => $($ty:ty),+ $(,)?) => {$(
        impl<$v: SignatureVerifier + ?Sized> SignatureVerifier for $ty {
            fn verify(&self, alg: VerificationAlgorithm<'_>, input: VerificationInput<'_>) -> Result<(), VerifyError> {
                (**self).verify(alg, input)
            }
        }
    )+};
}

impl_delegating_verifier!(V => &V, Box<V>, Arc<V>);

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
        let mock = Mock(Ok(()));
        let alg = VerificationAlgorithm::Known(VerificationScheme::Ed25519);
        let inp = VerificationInput::new(
            SubjectPublicKeyBytes::from_raw(&[4]).unwrap(),
            TbsBytes::from_der(b"tbs"),
            SignatureBytes::from_raw(&[0x30]).unwrap(),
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
    }
}
