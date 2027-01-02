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
const ECDSA_MSG: &[u8] = b"sample";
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

// OpenSSL NIST P-384 (SHA-384, msg = b"sample") wrapped in RFC 5480 SPKI DER (120 bytes)
const P384_SPKI_DER: &str = "\
    3076301006072a8648ce3d020106052b81040022036200\
    041fa33c4cf05727021df7e2aa08be13b9cbfcff29c9401f8c241705dfd1a564\
    b1501bdd4881213d696e16dde364649ca1a4a48d502e6e010bb25518678196c2\
    3734a8678d66b17b3a168a677423d7c8c85ad45b3d1ea53887e4cc9c51380baa5f";
const P384_SIG_HIGH_S: &str = "\
    306502304da7cef067c206de18d9f3916ad8a470e886f726628ca3987c1fbec5\
    6aef41084585a65d47b97f63eed126fc333da4f9\
    023100bf59b81ab25f4a4c04767aa7d312c090a3ff03801535e6550014c70af8\
    753f3dc6b0f49f5300598b32ff1a5c81fa5cd3";
const P384_SIG_LOW_S: &str = "\
    306402304da7cef067c206de18d9f3916ad8a470e886f726628ca3987c1fbec5\
    6aef41084585a65d47b97f63eed126fc333da4f9\
    023040a647e54da0b5b3fb8985582ced3f6f5c00fc7feaca19aac74e8676fbc1\
    eea191691912f5b04defb9ecff0e4acacca0";

// OpenSSL NIST P-521 (SHA-512, msg = b"sample") wrapped in RFC 5480 SPKI DER (158 bytes)
const P521_SPKI_DER: &str = "\
    30819b301006072a8648ce3d020106052b8104002303818600\
    0401ab86618b62c8be37e40c9abcf19d187d0711beed34effbb04f71f534a67e\
    b9b3e3ea590e7bac21bd0bb2d7abd4db1a23df4998791915f05df8b8071f688d\
    46a28f00b9b50501176f9aae9fb1ece3f52d0cd41549f2c9cd003f5b4d3802b7\
    1b0b521d1459ab3cafeee8d0273e36809f7a0e7175e8b9efae1e07115b31f518\
    aac231e933";
const P521_SIG_HIGH_S: &str = "\
    3081880242013d0aad9e24e270a4578363f7df4771bbeff4a9cb6fedd72a4bf0\
    85839aba5c83a799ba9289979be3936b925c14af0b5bbf6df666369a996d0a60\
    e2d9362125fae7\
    0242010e01d8a6bbed7b2ae77308a7d597b74fa3a0656409faadab9f33111159\
    57e5925062a5ab743e7964d0474d1c203dfa87490a271851777364969b1c5d8b\
    7abe12e4";
const P521_SIG_LOW_S: &str = "\
    3081880242013d0aad9e24e270a4578363f7df4771bbeff4a9cb6fedd72a4bf0\
    85839aba5c83a799ba9289979be3936b925c14af0b5bbf6df666369a996d0a60\
    e2d9362125fae7\
    024200f1fe2759441284d5188cf7582a6848b05c5f9a9bf605525460cceeeea6\
    a81a6da9eee0dc0f80b6319b387ee528b90f1e87318eb1671228e31820535993\
    167a5125";

// OpenSSL RSA-2048 SHA-256/384/512 wrapped in RFC 3279 SPKI DER (294 bytes)
const RSA_MSG: &[u8] = b"tsumiki-rsa-pkcs1-sha2-vector";
const RSA2048_SPKI_DER: &str = "\
    30820122300d06092a864886f70d01010105000382010f00\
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
    ECDSA_MSG,
    P256_SIG_HIGH_S
)]
#[case::ecdsa_p256_low_s(
    P256_SPKI_DER,
    alg_id(AlgorithmIdentifier::OID_ECDSA_WITH_SHA256, None),
    ECDSA_MSG,
    P256_SIG_LOW_S
)]
#[case::ecdsa_p384_high_s(
    P384_SPKI_DER,
    alg_id(AlgorithmIdentifier::OID_ECDSA_WITH_SHA384, None),
    ECDSA_MSG,
    P384_SIG_HIGH_S
)]
#[case::ecdsa_p384_low_s(
    P384_SPKI_DER,
    alg_id(AlgorithmIdentifier::OID_ECDSA_WITH_SHA384, None),
    ECDSA_MSG,
    P384_SIG_LOW_S
)]
#[case::ecdsa_p521_high_s(
    P521_SPKI_DER,
    alg_id(AlgorithmIdentifier::OID_ECDSA_WITH_SHA512, None),
    ECDSA_MSG,
    P521_SIG_HIGH_S
)]
#[case::ecdsa_p521_low_s(
    P521_SPKI_DER,
    alg_id(AlgorithmIdentifier::OID_ECDSA_WITH_SHA512, None),
    ECDSA_MSG,
    P521_SIG_LOW_S
)]
#[case::rsa2048_sha256(
    RSA2048_SPKI_DER,
    alg_id(
        AlgorithmIdentifier::OID_SHA256_WITH_RSA_ENCRYPTION,
        Some(AlgorithmParameters::Null)
    ),
    RSA_MSG,
    RSA2048_SHA256_SIG
)]
#[case::rsa2048_sha384(
    RSA2048_SPKI_DER,
    alg_id(
        AlgorithmIdentifier::OID_SHA384_WITH_RSA_ENCRYPTION,
        Some(AlgorithmParameters::Null)
    ),
    RSA_MSG,
    RSA2048_SHA384_SIG
)]
#[case::rsa2048_sha512(
    RSA2048_SPKI_DER,
    alg_id(
        AlgorithmIdentifier::OID_SHA512_WITH_RSA_ENCRYPTION,
        Some(AlgorithmParameters::Null)
    ),
    RSA_MSG,
    RSA2048_SHA512_SIG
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
    #[values(
        (AlgorithmIdentifier::OID_SHA256_WITH_RSA_ENCRYPTION, RSA2048_SHA256_SIG),
        (AlgorithmIdentifier::OID_SHA384_WITH_RSA_ENCRYPTION, RSA2048_SHA384_SIG),
        (AlgorithmIdentifier::OID_SHA512_WITH_RSA_ENCRYPTION, RSA2048_SHA512_SIG),
    )]
    (sig_oid, sig_hex): (&str, &str),
    #[values(Some(AlgorithmParameters::Null), None)] pk_params: Option<AlgorithmParameters>,
    #[values(Some(AlgorithmParameters::Null), None)] sig_params: Option<AlgorithmParameters>,
) {
    let decoded = decode_spki_der(RSA2048_SPKI_DER);
    let spki = SubjectPublicKeyInfo::new(
        alg_id(AlgorithmIdentifier::OID_RSA_ENCRYPTION, pk_params),
        decoded.subject_public_key().clone(),
    );
    let sig_alg = alg_id(sig_oid, sig_params);
    let sig_bs = BitString::new(0, decode_hex(sig_hex));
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
// Unsupported Known schemes (cross-hash ECDSA pairings) with malformed 1-byte key & sig
#[case::ec_p256_sha384(
    ec_pk_alg(NamedCurve::Secp256r1.oid_str()),
    alg_id(AlgorithmIdentifier::OID_ECDSA_WITH_SHA384, None),
)]
#[case::ec_p256_sha512(
    ec_pk_alg(NamedCurve::Secp256r1.oid_str()),
    alg_id(AlgorithmIdentifier::OID_ECDSA_WITH_SHA512, None),
)]
#[case::ec_p384_sha256(
    ec_pk_alg(NamedCurve::Secp384r1.oid_str()),
    alg_id(AlgorithmIdentifier::OID_ECDSA_WITH_SHA256, None),
)]
#[case::ec_p384_sha512(
    ec_pk_alg(NamedCurve::Secp384r1.oid_str()),
    alg_id(AlgorithmIdentifier::OID_ECDSA_WITH_SHA512, None),
)]
#[case::ec_p521_sha256(
    ec_pk_alg(NamedCurve::Secp521r1.oid_str()),
    alg_id(AlgorithmIdentifier::OID_ECDSA_WITH_SHA256, None),
)]
#[case::ec_p521_sha384(
    ec_pk_alg(NamedCurve::Secp521r1.oid_str()),
    alg_id(AlgorithmIdentifier::OID_ECDSA_WITH_SHA384, None),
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
