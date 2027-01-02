//! Algebraic combinators for composing [`SignatureVerifier`] implementations.
//!
//! Because [`VerifyError::UnsupportedAlgorithm`] is separated from hard
//! failures, verifiers compose safely without cross-backend differential
//! bypasses:
//! - [`RejectAll`]: identity element for [`SignatureVerifierExt::or_else`].
//! - [`OrElse`]: falls back **only** on [`VerifyError::UnsupportedAlgorithm`].
//! - [`Restrict`]: pure pre-verification policy gate returning
//!   [`VerifyError::DisallowedByPolicy`].

use std::fmt;

use crate::algorithm::VerificationAlgorithm;
use crate::error::VerifyError;
use crate::input::VerificationInput;
use crate::verifier::SignatureVerifier;

/// Identity verifier rejecting every algorithm with [`VerifyError::UnsupportedAlgorithm`].
///
/// Forms the left and right identity for [`SignatureVerifierExt::or_else`]:
/// `RejectAll.or_else(v)` and `v.or_else(RejectAll)` behave identically to `v`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct RejectAll;

impl SignatureVerifier for RejectAll {
    fn verify(
        &self,
        _algorithm: VerificationAlgorithm<'_>,
        _input: VerificationInput<'_>,
    ) -> Result<(), VerifyError> {
        Err(VerifyError::UnsupportedAlgorithm)
    }
}

/// Fallback verifier combinator created by [`SignatureVerifierExt::or_else`].
///
/// Invokes `primary` first and delegates to `fallback` **only** on
/// [`VerifyError::UnsupportedAlgorithm`]. `Ok(())` and every hard error
/// (`InvalidParameters`, `InvalidPublicKey`, `InvalidSignature`,
/// `DisallowedByPolicy`, or future variants) short-circuit immediately without
/// invoking `fallback`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct OrElse<A, B> {
    primary: A,
    fallback: B,
}

impl<A: SignatureVerifier, B: SignatureVerifier> OrElse<A, B> {
    /// Creates a fallback verifier that tries `primary` before `fallback`.
    #[must_use]
    pub const fn new(primary: A, fallback: B) -> Self {
        Self { primary, fallback }
    }
}

impl<A, B> OrElse<A, B> {
    /// Returns a reference to the primary verifier.
    #[must_use]
    pub const fn primary(&self) -> &A {
        &self.primary
    }

    /// Returns a reference to the fallback verifier.
    #[must_use]
    pub const fn fallback(&self) -> &B {
        &self.fallback
    }

    /// Consumes the combinator and returns `(primary, fallback)`.
    #[must_use]
    pub fn into_inner(self) -> (A, B) {
        (self.primary, self.fallback)
    }
}

impl<A: SignatureVerifier, B: SignatureVerifier> SignatureVerifier for OrElse<A, B> {
    fn verify(
        &self,
        algorithm: VerificationAlgorithm<'_>,
        input: VerificationInput<'_>,
    ) -> Result<(), VerifyError> {
        match self.primary.verify(algorithm, input) {
            Err(VerifyError::UnsupportedAlgorithm) => self.fallback.verify(algorithm, input),
            result => result,
        }
    }
}

/// Policy-gating verifier combinator created by [`SignatureVerifierExt::restrict`].
///
/// Evaluates `predicate(algorithm)` **before** delegating to `inner`, returning
/// [`VerifyError::DisallowedByPolicy`] without calling `inner` when rejected.
///
/// Because `DisallowedByPolicy` is a hard non-fallback error, composition order
/// with [`OrElse`] is significant:
/// - `a.restrict(pred).or_else(b)` short-circuits on `DisallowedByPolicy` and
///   never falls back to `b`.
/// - `a.or_else(b).restrict(pred)` applies `pred` to both `a` and `b`.
#[derive(Clone, Copy)]
pub struct Restrict<V, P> {
    inner: V,
    predicate: P,
}

impl<V, P> Restrict<V, P>
where
    V: SignatureVerifier,
    P: Fn(VerificationAlgorithm<'_>) -> bool + Send + Sync,
{
    /// Wraps `inner` with a pure algorithm policy `predicate`.
    #[must_use]
    pub const fn new(inner: V, predicate: P) -> Self {
        Self { inner, predicate }
    }
}

impl<V, P> Restrict<V, P> {
    /// Returns a reference to the wrapped verifier.
    #[must_use]
    pub const fn inner(&self) -> &V {
        &self.inner
    }
}

impl<V: fmt::Debug, P> fmt::Debug for Restrict<V, P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Restrict")
            .field("inner", &self.inner)
            .finish_non_exhaustive()
    }
}

impl<V, P> SignatureVerifier for Restrict<V, P>
where
    V: SignatureVerifier,
    P: Fn(VerificationAlgorithm<'_>) -> bool + Send + Sync,
{
    fn verify(
        &self,
        algorithm: VerificationAlgorithm<'_>,
        input: VerificationInput<'_>,
    ) -> Result<(), VerifyError> {
        if (self.predicate)(algorithm) {
            self.inner.verify(algorithm, input)
        } else {
            Err(VerifyError::DisallowedByPolicy)
        }
    }
}

/// Extension methods for composing [`SignatureVerifier`] implementations.
///
/// Blanket-implemented for every sized [`SignatureVerifier`], including `&V`,
/// `Box<dyn SignatureVerifier>`, and `Arc<dyn SignatureVerifier>`.
///
/// ```
/// use tsumiki_crypto::{
///     DigestAlgorithm, RejectAll, SignatureBytes, SignatureVerifier, SignatureVerifierExt,
///     SubjectPublicKeyBytes, TbsBytes, VerificationAlgorithm, VerificationInput,
///     VerificationScheme, VerifyError,
/// };
///
/// #[derive(Debug)]
/// struct AcceptEd25519;
/// impl SignatureVerifier for AcceptEd25519 {
///     fn verify(&self, alg: VerificationAlgorithm<'_>, _: VerificationInput<'_>) -> Result<(), VerifyError> {
///         match alg.known() {
///             Some(VerificationScheme::Ed25519) => Ok(()),
///             _ => Err(VerifyError::UnsupportedAlgorithm),
///         }
///     }
/// }
///
/// let input = VerificationInput::new(
///     SubjectPublicKeyBytes::try_from(b"pk".as_slice())?,
///     TbsBytes::from(b"tbs".as_slice()),
///     SignatureBytes::try_from(b"sig".as_slice())?,
/// );
/// assert_eq!(
///     RejectAll.verify(VerificationScheme::Ed25519.into(), input),
///     Err(VerifyError::UnsupportedAlgorithm),
/// );
/// let verifier = RejectAll
///     .or_else(AcceptEd25519)
///     .restrict(|alg| alg.known() == Some(VerificationScheme::Ed25519));
///
/// assert_eq!(verifier.verify(VerificationScheme::Ed25519.into(), input), Ok(()));
/// assert_eq!(
///     verifier.verify(VerificationScheme::RsaPkcs1(DigestAlgorithm::Sha256).into(), input),
///     Err(VerifyError::DisallowedByPolicy),
/// );
/// # Ok::<(), VerifyError>(())
/// ```
pub trait SignatureVerifierExt: SignatureVerifier + Sized {
    /// Delegates to `fallback` only when `self` returns [`VerifyError::UnsupportedAlgorithm`].
    #[must_use]
    fn or_else<B: SignatureVerifier>(self, fallback: B) -> OrElse<Self, B> {
        OrElse::new(self, fallback)
    }

    /// Gates `self` behind a pure policy `predicate`, returning
    /// [`VerifyError::DisallowedByPolicy`] when it evaluates to `false`.
    #[must_use]
    fn restrict<P>(self, predicate: P) -> Restrict<Self, P>
    where
        P: Fn(VerificationAlgorithm<'_>) -> bool + Send + Sync,
    {
        Restrict::new(self, predicate)
    }
}

impl<V: SignatureVerifier> SignatureVerifierExt for V {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        DigestAlgorithm, EcCurve, SignatureBytes, SubjectPublicKeyBytes, TbsBytes,
        VerificationScheme,
    };
    use VerifyError::{
        DisallowedByPolicy as Denied, InvalidParameters as BadParam, InvalidPublicKey as BadPk,
        InvalidSignature as BadSig, UnsupportedAlgorithm as Unsup,
    };
    use rstest::rstest;
    use std::collections::HashSet;
    use std::str::FromStr;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
    use tsumiki_asn1::ObjectIdentifier;
    use tsumiki_pkix_types::AlgorithmIdentifier;

    type Out = Result<(), VerifyError>;

    #[derive(Debug)]
    struct Mock(Out, AtomicUsize);

    impl Mock {
        const fn new(outcome: Out) -> Self {
            Self(outcome, AtomicUsize::new(0))
        }
        fn calls(&self) -> usize {
            self.1.load(Relaxed)
        }
    }

    impl SignatureVerifier for Mock {
        fn verify(&self, _: VerificationAlgorithm<'_>, _: VerificationInput<'_>) -> Out {
            self.1.fetch_add(1, Relaxed);
            self.0
        }
    }

    fn inp() -> VerificationInput<'static> {
        VerificationInput::new(
            SubjectPublicKeyBytes::try_from(b"pk".as_slice()).unwrap(),
            TbsBytes::from(b"tbs".as_slice()),
            SignatureBytes::try_from(b"sig".as_slice()).unwrap(),
        )
    }

    fn verify_ed<V: SignatureVerifier + ?Sized>(v: &V) -> Out {
        v.verify(VerificationScheme::Ed25519.into(), inp())
    }

    fn default_of<T: Default>() -> T {
        T::default()
    }

    #[rstest]
    fn reject_all_known(
        #[values(
            VerificationScheme::RsaPkcs1(DigestAlgorithm::Sha256),
            VerificationScheme::Ecdsa { curve: EcCurve::P256, digest: DigestAlgorithm::Sha256 },
            VerificationScheme::Ed25519
        )]
        scheme: VerificationScheme,
    ) {
        assert_eq!(RejectAll.verify(scheme.into(), inp()), Err(Unsup));
    }

    #[test]
    fn reject_all_custom_and_std_traits() {
        let id = AlgorithmIdentifier::new(ObjectIdentifier::from_str("1.2.3.4").unwrap());
        let custom = VerificationAlgorithm::Custom {
            public_key_alg: &id,
            signature_alg: &id,
        };
        assert_eq!(RejectAll.verify(custom, inp()), Err(Unsup));
        assert_eq!(default_of::<RejectAll>(), RejectAll);
        assert_eq!(HashSet::from([RejectAll, RejectAll]).len(), 1);
    }

    #[rstest]
    fn or_else_fallback_restrict_and_identity(
        #[values(Ok(()), Err(Unsup), Err(BadParam), Err(BadPk), Err(BadSig), Err(Denied))]
        outcome: Out,
    ) {
        let (p, f) = (Mock::new(Err(Unsup)), Mock::new(outcome));
        assert_eq!(verify_ed(&(&p).or_else(&f)), outcome);
        assert_eq!((p.calls(), f.calls()), (1, 1));

        let (d, a) = (Mock::new(outcome), Mock::new(outcome));
        assert_eq!(verify_ed(&(&d).restrict(|_| false)), Err(Denied));
        assert_eq!(d.calls(), 0);
        assert_eq!(verify_ed(&(&a).restrict(|_| true)), outcome);
        assert_eq!(a.calls(), 1);

        let (v1, v2) = (Mock::new(outcome), Mock::new(outcome));
        assert_eq!(verify_ed(&RejectAll.or_else(&v1)), outcome);
        assert_eq!(verify_ed(&(&v2).or_else(RejectAll)), outcome);
        assert_eq!((v1.calls(), v2.calls()), (1, 1));
    }

    #[rstest]
    fn or_else_short_circuits_without_calling_fallback(
        #[values(Ok(()), Err(BadParam), Err(BadPk), Err(BadSig), Err(Denied))] primary_out: Out,
    ) {
        let (p, f) = (Mock::new(primary_out), Mock::new(Ok(())));
        assert_eq!(verify_ed(&(&p).or_else(&f)), primary_out);
        assert_eq!((p.calls(), f.calls()), (1, 0));
    }

    #[test]
    fn restrict_and_or_else_composition_order() {
        let rsa =
            VerificationAlgorithm::from(VerificationScheme::RsaPkcs1(DigestAlgorithm::Sha256));
        let is_ed25519 =
            |alg: VerificationAlgorithm<'_>| alg.known() == Some(VerificationScheme::Ed25519);

        // a.restrict(pred).or_else(b): denied policy MUST short-circuit and NOT call b.
        let (a, b) = (Mock::new(Err(Unsup)), Mock::new(Ok(())));
        let left = (&a).restrict(is_ed25519).or_else(&b);
        assert_eq!(left.verify(rsa, inp()), Err(Denied));
        assert_eq!((a.calls(), b.calls()), (0, 0));
        assert_eq!(verify_ed(&left), Ok(()));
        assert_eq!((a.calls(), b.calls()), (1, 1));

        // a.or_else(b).restrict(pred): policy gates both a and b together.
        let (a2, b2) = (Mock::new(Err(Unsup)), Mock::new(Ok(())));
        let outer = (&a2).or_else(&b2).restrict(is_ed25519);
        assert_eq!(outer.verify(rsa, inp()), Err(Denied));
        assert_eq!((a2.calls(), b2.calls()), (0, 0));
        assert_eq!(verify_ed(&outer), Ok(()));
        assert_eq!((a2.calls(), b2.calls()), (1, 1));
    }

    #[rstest]
    #[case(Err(Unsup), Err(Unsup), Ok(()), (1, 1, 1))]
    #[case(Err(Unsup), Err(BadSig), Ok(()), (1, 1, 0))]
    #[case(Err(Denied), Ok(()), Ok(()), (1, 0, 0))]
    #[case(Ok(()), Err(BadPk), Err(BadSig), (1, 0, 0))]
    fn or_else_is_associative(
        #[case] a_out: Out,
        #[case] b_out: Out,
        #[case] c_out: Out,
        #[case] expected: (usize, usize, usize),
    ) {
        let (a1, b1, c1) = (Mock::new(a_out), Mock::new(b_out), Mock::new(c_out));
        let (a2, b2, c2) = (Mock::new(a_out), Mock::new(b_out), Mock::new(c_out));
        let lhs = verify_ed(&((&a1).or_else(&b1)).or_else(&c1));
        let rhs = verify_ed(&(&a2).or_else((&b2).or_else(&c2)));
        assert_eq!(lhs, rhs);
        assert_eq!((a1.calls(), b1.calls(), c1.calls()), expected);
        assert_eq!((a2.calls(), b2.calls(), c2.calls()), expected);
    }

    #[test]
    fn dynamic_dispatch_non_debug_closure_const_and_accessors() {
        struct NonDebugFlag(bool);
        fn allow_all(_: VerificationAlgorithm<'_>) -> bool {
            true
        }

        const CONST_OR: OrElse<RejectAll, RejectAll> = OrElse::new(RejectAll, RejectAll);
        const CONST_RESTRICT: Restrict<RejectAll, fn(VerificationAlgorithm<'_>) -> bool> =
            Restrict::new(RejectAll, allow_all);
        assert_eq!(default_of::<OrElse<RejectAll, RejectAll>>(), CONST_OR);
        assert_eq!(
            (*CONST_OR.primary(), *CONST_OR.fallback()),
            (RejectAll, RejectAll)
        );
        assert_eq!(CONST_OR.into_inner(), (RejectAll, RejectAll));
        assert_eq!(HashSet::from([CONST_OR]).len(), 1);
        assert_eq!(*CONST_RESTRICT.inner(), RejectAll);

        let flag = NonDebugFlag(true);
        let restricted = Mock::new(Ok(())).restrict(move |alg| match alg {
            VerificationAlgorithm::Known(VerificationScheme::Ed25519) => flag.0,
            VerificationAlgorithm::Custom { public_key_alg, .. } => {
                *public_key_alg.algorithm() == "1.2.3.4"
            }
            _ => false,
        });
        let dbg = format!("{restricted:?}");
        assert!(dbg.contains("Restrict") && dbg.contains("inner"));

        let custom_id = AlgorithmIdentifier::new(ObjectIdentifier::from_str("1.2.3.4").unwrap());
        let custom = VerificationAlgorithm::Custom {
            public_key_alg: &custom_id,
            signature_alg: &custom_id,
        };
        let dyn_ref: &dyn SignatureVerifier = &restricted;
        let boxed: Box<dyn SignatureVerifier> = Box::new(RejectAll.or_else(&restricted));
        assert_eq!(verify_ed(dyn_ref), Ok(()));
        assert_eq!(dyn_ref.verify(custom, inp()), Ok(()));
        assert_eq!(verify_ed(&dyn_ref.or_else(RejectAll)), Ok(()));
        assert_eq!(verify_ed(&boxed.restrict(|a| a.known().is_some())), Ok(()));

        let arced: Arc<dyn SignatureVerifier> = Arc::new(restricted);
        assert_eq!(arced.or_else(RejectAll).verify(custom, inp()), Ok(()));
    }
}
