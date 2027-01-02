//! End-to-end PKIX verification integration tests for `tsumiki-crypto-aws-lc-rs`.
//!
//! Exercises the full cross-crate pipeline:
//! `DER bytes -> tsumiki-der -> tsumiki-asn1 -> SubjectPublicKeyInfo`
//! `-> VerificationAlgorithm::parse + VerificationInput -> &dyn SignatureVerifier`.

use std::str::FromStr;

use rstest::rstest;
use tsumiki::decoder::Decoder;
use tsumiki_asn1::{ASN1Object, BitString, Element, ObjectIdentifier};
use tsumiki_crypto::{
    SignatureBytes, SignatureVerifier, SubjectPublicKeyBytes, TbsBytes, VerificationAlgorithm,
    VerificationInput, VerifyError,
};
use tsumiki_crypto_aws_lc_rs::DEFAULT_PROVIDER;
use tsumiki_der::Der;
use tsumiki_pkix_types::{
    AlgorithmIdentifier, AlgorithmParameters, NamedCurve, RawAlgorithmParameter,
    SubjectPublicKeyInfo,
};

// RFC 8032 §7.1 TV1 (empty message) wrapped in RFC 8410 SubjectPublicKeyInfo DER (44 bytes)
const ED25519_SPKI_DER: &str = "\
    302a300506032b6570032100\
    d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
const ED25519_SIG: &str = "\
    e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
    5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b";

// RFC 6979 §A.2.5 (NIST P-256, SHA-256, msg = b"sample") wrapped in RFC 5480 SPKI DER (91 bytes)
const P256_MSG: &[u8] = b"sample";
const P256_SPKI_DER: &str = "\
    3059301306072a8648ce3d020106082a8648ce3d030107034200\
    0460fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6\
    7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299";
const P256_SIG_HIGH_S: &str = "\
    3046022100efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716\
    022100f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8";
const P256_SIG_LOW_S: &str = "\
    3045022100efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716\
    02200834e36ad29a83bf2bc9385e491d6099c8fdf9d1ed67aa7ea5f51f93782857a9";

// OpenSSL RSA-2048 SHA-256 wrapped in RFC 3279 SPKI DER (294 bytes)
const RSA_MSG: &[u8] = b"tsumiki-rsa-pkcs1-sha256-vector";
const RSA2048_SPKI_DER: &str = "\
    30820122300d06092a864886f70d01010105000382010f00\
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

fn decode_hex(hex: &str) -> Vec<u8> {
    let (pairs, remainder) = hex.as_bytes().as_chunks::<2>();
    assert!(remainder.is_empty());
    pairs
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn decode_spki_bytes(bytes: Vec<u8>) -> SubjectPublicKeyInfo {
    let der: Der = bytes.decode().unwrap();
    let asn1: ASN1Object = der.decode().unwrap();
    let [root] = asn1.elements() else {
        panic!("expected single SPKI element");
    };
    root.decode().unwrap()
}

fn decode_spki_der(hex: &str) -> SubjectPublicKeyInfo {
    decode_spki_bytes(decode_hex(hex))
}

fn alg_id(oid: &str, params: Option<AlgorithmParameters>) -> AlgorithmIdentifier {
    let oid = ObjectIdentifier::from_str(oid).unwrap();
    match params {
        Some(p) => AlgorithmIdentifier::new_with_params(oid, p),
        None => AlgorithmIdentifier::new(oid),
    }
}

fn ec_pk_alg(curve_oid: &str) -> AlgorithmIdentifier {
    let oid = ObjectIdentifier::from_str(curve_oid).unwrap();
    alg_id(
        AlgorithmIdentifier::OID_EC_PUBLIC_KEY,
        Some(AlgorithmParameters::Other(RawAlgorithmParameter::new(
            Element::ObjectIdentifier(oid),
        ))),
    )
}

fn verify_via_pkix(
    spki: &SubjectPublicKeyInfo,
    sig_alg: &AlgorithmIdentifier,
    tbs: &[u8],
    sig_bs: &BitString,
) -> Result<(), VerifyError> {
    let alg = VerificationAlgorithm::parse(spki.algorithm(), sig_alg)?;
    let input = VerificationInput::new(
        SubjectPublicKeyBytes::try_from(spki)?,
        TbsBytes::from(tbs),
        SignatureBytes::try_from(sig_bs)?,
    );
    let verifier: &dyn SignatureVerifier = &DEFAULT_PROVIDER;
    verifier.verify(alg, input)
}

#[rstest]
#[case::ed25519(
    ED25519_SPKI_DER,
    alg_id(AlgorithmIdentifier::OID_ED25519, None),
    b"".as_slice(),
    ED25519_SIG
)]
#[case::ecdsa_p256_high_s(
    P256_SPKI_DER,
    alg_id(AlgorithmIdentifier::OID_ECDSA_WITH_SHA256, None),
    P256_MSG,
    P256_SIG_HIGH_S
)]
#[case::ecdsa_p256_low_s(
    P256_SPKI_DER,
    alg_id(AlgorithmIdentifier::OID_ECDSA_WITH_SHA256, None),
    P256_MSG,
    P256_SIG_LOW_S
)]
#[case::rsa2048_sha256(
    RSA2048_SPKI_DER,
    alg_id(
        AlgorithmIdentifier::OID_SHA256_WITH_RSA_ENCRYPTION,
        Some(AlgorithmParameters::Null)
    ),
    RSA_MSG,
    RSA2048_SIG
)]
fn der_decoded_spki_end_to_end_via_dyn_verifier(
    #[case] spki_hex: &str,
    #[case] sig_alg: AlgorithmIdentifier,
    #[case] tbs: &[u8],
    #[case] sig_hex: &str,
) {
    let spki = decode_spki_der(spki_hex);
    let sig_bytes = decode_hex(sig_hex);
    let sig_bs = BitString::new(0, sig_bytes.clone());
    assert_eq!(verify_via_pkix(&spki, &sig_alg, tbs, &sig_bs), Ok(()));

    // Flip the final byte to preserve ECDSA DER framing while mutating s (and S / RSA LSB).
    let mut tampered_sig = sig_bytes;
    *tampered_sig.last_mut().unwrap() ^= 0x01;
    assert_eq!(
        verify_via_pkix(&spki, &sig_alg, tbs, &BitString::new(0, tampered_sig)),
        Err(VerifyError::InvalidSignature)
    );
    assert_eq!(
        verify_via_pkix(&spki, &sig_alg, b"tampered-tbs", &sig_bs),
        Err(VerifyError::InvalidSignature)
    );
}

#[rstest]
fn rsa_null_and_absent_param_interop_end_to_end(
    #[values(Some(AlgorithmParameters::Null), None)] pk_params: Option<AlgorithmParameters>,
    #[values(Some(AlgorithmParameters::Null), None)] sig_params: Option<AlgorithmParameters>,
) {
    let decoded = decode_spki_der(RSA2048_SPKI_DER);
    let spki = SubjectPublicKeyInfo::new(
        alg_id(AlgorithmIdentifier::OID_RSA_ENCRYPTION, pk_params),
        decoded.subject_public_key().clone(),
    );
    let sig_alg = alg_id(
        AlgorithmIdentifier::OID_SHA256_WITH_RSA_ENCRYPTION,
        sig_params,
    );
    let sig_bs = BitString::new(0, decode_hex(RSA2048_SIG));
    assert_eq!(verify_via_pkix(&spki, &sig_alg, RSA_MSG, &sig_bs), Ok(()));
}

#[rstest]
fn nonzero_bit_string_unused_bits_rejected_before_provider(#[values(1, 3, 7)] unused: u8) {
    let decoded = decode_spki_der(ED25519_SPKI_DER);
    let sig_alg = alg_id(AlgorithmIdentifier::OID_ED25519, None);
    let ok_sig = BitString::new(0, decode_hex(ED25519_SIG));

    // Exercise wire-DER SPKI decoding with a non-zero BIT STRING unused-bits octet.
    let mut raw_spki = decode_hex(ED25519_SPKI_DER);
    raw_spki[11] = unused;
    let mask = !((1u8 << unused) - 1);
    *raw_spki.last_mut().unwrap() &= mask;
    let wire_bad_spki = decode_spki_bytes(raw_spki);
    assert_eq!(
        verify_via_pkix(&wire_bad_spki, &sig_alg, b"", &ok_sig),
        Err(VerifyError::InvalidPublicKey)
    );

    let bad_sig = BitString::new(unused, decode_hex(ED25519_SIG));
    assert_eq!(
        verify_via_pkix(&decoded, &sig_alg, b"", &bad_sig),
        Err(VerifyError::InvalidSignature)
    );
}

#[rstest]
// Stage 1: malformed parameters on recognized OIDs fail closed before provider
#[case::ed25519_with_null(
    alg_id(AlgorithmIdentifier::OID_ED25519, None),
    alg_id(AlgorithmIdentifier::OID_ED25519, Some(AlgorithmParameters::Null))
)]
#[case::ecdsa_with_null(
    ec_pk_alg(NamedCurve::Secp256r1.oid_str()),
    alg_id(AlgorithmIdentifier::OID_ECDSA_WITH_SHA256, Some(AlgorithmParameters::Null)),
)]
#[case::ec_key_missing_curve(
    alg_id(AlgorithmIdentifier::OID_EC_PUBLIC_KEY, None),
    alg_id(AlgorithmIdentifier::OID_ECDSA_WITH_SHA256, None)
)]
#[case::ec_key_specified_curve(
    alg_id(
        AlgorithmIdentifier::OID_EC_PUBLIC_KEY,
        Some(AlgorithmParameters::Other(RawAlgorithmParameter::new(Element::Sequence(vec![])))),
    ),
    alg_id(AlgorithmIdentifier::OID_ECDSA_WITH_SHA256, None),
)]
// Stage 2: cross-family mismatches fail closed before provider
#[case::rsa_key_with_ecdsa_sig(
    alg_id(
        AlgorithmIdentifier::OID_RSA_ENCRYPTION,
        Some(AlgorithmParameters::Null)
    ),
    alg_id(AlgorithmIdentifier::OID_ECDSA_WITH_SHA256, None)
)]
#[case::ec_key_with_rsa_sig(
    ec_pk_alg(NamedCurve::Secp256r1.oid_str()),
    alg_id(AlgorithmIdentifier::OID_SHA256_WITH_RSA_ENCRYPTION, Some(AlgorithmParameters::Null)),
)]
#[case::ed25519_key_with_ecdsa_sig(
    alg_id(AlgorithmIdentifier::OID_ED25519, None),
    alg_id(AlgorithmIdentifier::OID_ECDSA_WITH_SHA256, None)
)]
fn parse_stage1_and_stage2_fail_closed_before_provider(
    #[case] pk_alg: AlgorithmIdentifier,
    #[case] sig_alg: AlgorithmIdentifier,
) {
    let spki = SubjectPublicKeyInfo::new(pk_alg, BitString::new(0, vec![0x00]));
    let sig_bs = BitString::new(0, vec![0x00]);
    assert_eq!(
        verify_via_pkix(&spki, &sig_alg, b"msg", &sig_bs),
        Err(VerifyError::InvalidParameters)
    );
}

#[rstest]
// Custom / weak / unrecognized algorithms with deliberately malformed 1-byte key & sig
#[case::rsa_sha1(
    alg_id(
        AlgorithmIdentifier::OID_RSA_ENCRYPTION,
        Some(AlgorithmParameters::Null)
    ),
    alg_id(
        AlgorithmIdentifier::OID_SHA1_WITH_RSA_ENCRYPTION,
        Some(AlgorithmParameters::Null)
    )
)]
#[case::ec_secp256k1(
    ec_pk_alg("1.3.132.0.10"),
    alg_id(AlgorithmIdentifier::OID_ECDSA_WITH_SHA256, None)
)]
#[case::unknown_oids(alg_id("1.2.3.4", None), alg_id("1.2.3.5", None))]
// Unsupported Known schemes (cross-hash & not-yet-enabled curves/digests) with malformed 1-byte key & sig
#[case::ec_p256_sha384(
    ec_pk_alg(NamedCurve::Secp256r1.oid_str()),
    alg_id(AlgorithmIdentifier::OID_ECDSA_WITH_SHA384, None),
)]
#[case::ec_p256_sha512(
    ec_pk_alg(NamedCurve::Secp256r1.oid_str()),
    alg_id(AlgorithmIdentifier::OID_ECDSA_WITH_SHA512, None),
)]
#[case::ec_p384_sha384(
    ec_pk_alg(NamedCurve::Secp384r1.oid_str()),
    alg_id(AlgorithmIdentifier::OID_ECDSA_WITH_SHA384, None),
)]
#[case::ec_p521_sha512(
    ec_pk_alg(NamedCurve::Secp521r1.oid_str()),
    alg_id(AlgorithmIdentifier::OID_ECDSA_WITH_SHA512, None),
)]
#[case::rsa_sha384(
    alg_id(
        AlgorithmIdentifier::OID_RSA_ENCRYPTION,
        Some(AlgorithmParameters::Null)
    ),
    alg_id(
        AlgorithmIdentifier::OID_SHA384_WITH_RSA_ENCRYPTION,
        Some(AlgorithmParameters::Null)
    )
)]
#[case::rsa_sha512(
    alg_id(
        AlgorithmIdentifier::OID_RSA_ENCRYPTION,
        Some(AlgorithmParameters::Null)
    ),
    alg_id(
        AlgorithmIdentifier::OID_SHA512_WITH_RSA_ENCRYPTION,
        Some(AlgorithmParameters::Null)
    )
)]
fn unsupported_algorithm_takes_precedence_over_malformed_key_and_sig(
    #[case] pk_alg: AlgorithmIdentifier,
    #[case] sig_alg: AlgorithmIdentifier,
) {
    // 1-byte key & signature fail every algorithm's key/signature shape guard;
    // returning UnsupportedAlgorithm proves algorithm dispatch runs first.
    let spki = SubjectPublicKeyInfo::new(pk_alg, BitString::new(0, vec![0x00]));
    let sig_bs = BitString::new(0, vec![0x00]);
    assert_eq!(
        verify_via_pkix(&spki, &sig_alg, b"msg", &sig_bs),
        Err(VerifyError::UnsupportedAlgorithm)
    );
}
