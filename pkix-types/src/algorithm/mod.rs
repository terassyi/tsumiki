//! AlgorithmIdentifier type
//!
//! Defined in [RFC 5280 Section 4.1.1.2](https://datatracker.ietf.org/doc/html/rfc5280#section-4.1.1.2)

use std::fmt;

use serde::{Deserialize, Serialize, ser::SerializeStruct};
use tsumiki::decoder::{DecodableFrom, Decoder};
use tsumiki::encoder::{EncodableTo, Encoder};
use tsumiki_asn1::{Element, Integer, ObjectIdentifier};

use crate::OidName;
use crate::algorithm::parameters::ec::NamedCurve;

pub mod error;
pub mod parameters;

pub use error::{Error, Result};
pub use parameters::{AlgorithmParameter, RawAlgorithmParameter};

/// Parameters field in AlgorithmIdentifier
///
/// Wrapped in Option:
/// - None: Field not present (OPTIONAL field omitted, 0 bytes)
/// - Some(AlgorithmParameters::Null): Explicit NULL value (common for RSA)
/// - Some(AlgorithmParameters::Other(RawAlgorithmParameter)): Any other ASN.1 element
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AlgorithmParameters {
    /// Explicit NULL (05 00)
    Null,
    /// Any other ASN.1 element wrapped in RawAlgorithmParameter
    Other(RawAlgorithmParameter),
}

fn fmt_counted(
    f: &mut fmt::Formatter<'_>,
    label: &str,
    count: usize,
    singular: &str,
    plural: &str,
) -> fmt::Result {
    let unit = if count == 1 { singular } else { plural };
    write!(f, "{label}({count} {unit})")
}

fn fmt_integer_summary(f: &mut fmt::Formatter<'_>, label: &str, value: &Integer) -> fmt::Result {
    match value.to_i64() {
        Some(v) => write!(f, "{label}({v})"),
        None => write!(f, "{label}({} bits)", value.bits()),
    }
}

/// Formats algorithm parameters into a concise, human-readable summary.
///
/// Well-known named curve OIDs are formatted using their conventional names
/// (e.g., `secp256r1`), while unrecognized OIDs fall back to dotted-decimal
/// notation. Structured or variable-length ASN.1 elements (such as `Sequence`,
/// `Set`, `OctetString`, `BitString`, and large `Integer`s) are summarized by
/// count or size rather than dumping raw untrusted payloads.
///
/// Formatting is deterministic and does not depend on [`crate::get_use_oid_values`].
///
/// # Example
///
/// ```
/// use tsumiki_asn1::Element;
/// use tsumiki_pkix_types::{AlgorithmParameters, NamedCurve, RawAlgorithmParameter};
///
/// assert_eq!(AlgorithmParameters::Null.to_string(), "Null");
///
/// let curve_oid = NamedCurve::Secp256r1.oid()?;
/// let ec_params = AlgorithmParameters::Other(RawAlgorithmParameter::new(
///     Element::ObjectIdentifier(curve_oid),
/// ));
/// assert_eq!(ec_params.to_string(), "secp256r1");
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
impl fmt::Display for AlgorithmParameters {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AlgorithmParameters::Null => f.write_str("Null"),
            AlgorithmParameters::Other(raw) => match raw.element() {
                Element::ObjectIdentifier(oid) => match NamedCurve::try_from(oid)
                    .ok()
                    .and_then(|curve| curve.oid_name())
                {
                    Some(name) => f.write_str(name),
                    None => write!(f, "{oid}"),
                },
                Element::Sequence(elements) => {
                    fmt_counted(f, "Sequence", elements.len(), "element", "elements")
                }
                Element::Set(elements) => {
                    fmt_counted(f, "Set", elements.len(), "element", "elements")
                }
                Element::OctetString(os) => {
                    fmt_counted(f, "OctetString", os.as_bytes().len(), "byte", "bytes")
                }
                Element::BitString(bs) => {
                    fmt_counted(f, "BitString", bs.as_bytes().len(), "byte", "bytes")
                }
                Element::Integer(n) => fmt_integer_summary(f, "Integer", n),
                Element::Enumerated(n) => fmt_integer_summary(f, "Enumerated", n),
                Element::Boolean(b) => write!(f, "Boolean({b})"),
                Element::Null => f.write_str("Null"),
                Element::UTF8String(_) => f.write_str("UTF8String"),
                Element::PrintableString(_) => f.write_str("PrintableString"),
                Element::IA5String(_) => f.write_str("IA5String"),
                Element::UTCTime(_) => f.write_str("UTCTime"),
                Element::GeneralizedTime(_) => f.write_str("GeneralizedTime"),
                Element::BMPString(_) => f.write_str("BMPString"),
                Element::ContextSpecific { slot, .. } => write!(f, "ContextSpecific([{slot}])"),
                Element::Unimplemented(_) => f.write_str("Unimplemented"),
            },
        }
    }
}

impl Serialize for AlgorithmParameters {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        match self {
            AlgorithmParameters::Null => serializer.serialize_str("Null"),
            AlgorithmParameters::Other(raw) => {
                match raw.element() {
                    Element::ObjectIdentifier(oid) => {
                        let use_oid = crate::get_use_oid_values();
                        let display_value = if use_oid {
                            oid.to_string()
                        } else if let Ok(curve) = NamedCurve::try_from(oid) {
                            curve.oid_name().unwrap_or(&oid.to_string()).to_string()
                        } else {
                            oid.to_string()
                        };
                        serializer.serialize_str(&display_value)
                    }
                    Element::Sequence(elements) => {
                        // For Sequence parameters (e.g., DSA), show structure info
                        let mut state = serializer.serialize_struct("Sequence", 1)?;
                        state.serialize_field("element_count", &elements.len())?;
                        state.end()
                    }
                    Element::OctetString(os) => {
                        // For OctetString parameters, show length
                        let mut state = serializer.serialize_struct("OctetString", 1)?;
                        state.serialize_field("length", &os.as_bytes().len())?;
                        state.end()
                    }
                    Element::Integer(n) => {
                        // For Integer parameters, show the value
                        let mut state = serializer.serialize_struct("Integer", 1)?;
                        state.serialize_field("value", &n.to_string())?;
                        state.end()
                    }
                    _ => {
                        // For other types, just show the type name
                        let type_name = match raw.element() {
                            Element::Boolean(_) => "Boolean",
                            Element::BitString(_) => "BitString",
                            Element::Null => "Null",
                            Element::UTF8String(_) => "UTF8String",
                            Element::Set(_) => "Set",
                            Element::PrintableString(_) => "PrintableString",
                            Element::IA5String(_) => "IA5String",
                            Element::UTCTime(_) => "UTCTime",
                            Element::GeneralizedTime(_) => "GeneralizedTime",
                            Element::BMPString(_) => "BMPString",
                            Element::ContextSpecific { .. } => "ContextSpecific",
                            Element::Unimplemented(_) => "Unimplemented",
                            _ => "Unknown",
                        };
                        serializer.serialize_str(type_name)
                    }
                }
            }
        }
    }
}

impl<'de> Deserialize<'de> for AlgorithmParameters {
    fn deserialize<D>(_deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        Err(serde::de::Error::custom(
            "AlgorithmParameters deserialization not supported",
        ))
    }
}

/// Algorithm Identifier
///
/// Defined in [RFC 5280 Section 4.1.1.2](https://datatracker.ietf.org/doc/html/rfc5280#section-4.1.1.2).
/// Algorithm-specific formats defined in:
/// - [RFC 3279](https://datatracker.ietf.org/doc/html/rfc3279) - Algorithms and Identifiers for X.509 PKI
/// - [RFC 5480](https://datatracker.ietf.org/doc/html/rfc5480) - Elliptic Curve Cryptography SubjectPublicKeyInfo Format
/// - [RFC 8410](https://datatracker.ietf.org/doc/html/rfc8410) - Algorithm Identifiers for Ed25519, Ed448, X25519, and X448
///
/// ```asn1
/// AlgorithmIdentifier ::= SEQUENCE {
///     algorithm   OBJECT IDENTIFIER,
///     parameters  ANY DEFINED BY algorithm OPTIONAL
/// }
/// ```
///
/// Used throughout X.509 (certificates), PKCS#8 (private keys),
/// PKCS#10 (CSRs), and other cryptographic structures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlgorithmIdentifier {
    /// Algorithm OID
    pub algorithm: ObjectIdentifier,
    /// Optional parameters
    /// - None: Field not present (parameter field omitted, e.g., EdDSA)
    /// - Some(AlgorithmParameters::Null): RSA (NULL parameters)
    /// - Some(AlgorithmParameters::Other(...)): EC (curve OID), DSA, or complex structures
    pub parameters: Option<AlgorithmParameters>,
}

impl AlgorithmIdentifier {
    // Common algorithm OID constants (RFC 3279, RFC 5754, RFC 8410, etc.)
    pub const OID_EC_PUBLIC_KEY: &'static str = "1.2.840.10045.2.1";
    pub const OID_ID_DSA: &'static str = "1.2.840.10040.4.1";
    pub const OID_RSA_ENCRYPTION: &'static str = "1.2.840.113549.1.1.1";
    pub const OID_SHA1_WITH_RSA_ENCRYPTION: &'static str = "1.2.840.113549.1.1.5";
    pub const OID_SHA256_WITH_RSA_ENCRYPTION: &'static str = "1.2.840.113549.1.1.11";
    pub const OID_SHA384_WITH_RSA_ENCRYPTION: &'static str = "1.2.840.113549.1.1.12";
    pub const OID_SHA512_WITH_RSA_ENCRYPTION: &'static str = "1.2.840.113549.1.1.13";
    pub const OID_ECDSA_WITH_SHA256: &'static str = "1.2.840.10045.4.3.2";
    pub const OID_ECDSA_WITH_SHA384: &'static str = "1.2.840.10045.4.3.3";
    pub const OID_ECDSA_WITH_SHA512: &'static str = "1.2.840.10045.4.3.4";
    /// Ed25519 key and signature algorithm OID (`id-Ed25519`, [RFC 8410 Section 3](https://datatracker.ietf.org/doc/html/rfc8410#section-3)).
    ///
    /// Per RFC 8410 Section 3, the `parameters` field MUST be absent (`None`, not `AlgorithmParameters::Null`).
    pub const OID_ED25519: &'static str = "1.3.101.112";

    // PKCS#5 Password-Based Encryption Scheme (PBES) OIDs
    // See RFC 2898 and RFC 8018 for details
    pub const OID_PBES1: &'static str = "1.2.840.113549.1.5.1"; // pbeWithMD2AndDES-CBC
    pub const OID_PBES2: &'static str = "1.2.840.113549.1.5.13"; // id-PBES2
    pub const OID_PBES1_MD5_DES: &'static str = "1.2.840.113549.1.5.3"; // pbeWithMD5AndDES-CBC
    pub const OID_PBES1_MD2_RC2: &'static str = "1.2.840.113549.1.5.4"; // pbeWithMD2AndRC2-CBC
    pub const OID_PBES1_MD5_RC2: &'static str = "1.2.840.113549.1.5.6"; // pbeWithMD5AndRC2-CBC
    pub const OID_PBES1_SHA1_DES: &'static str = "1.2.840.113549.1.5.10"; // pbeWithSHA1AndDES-CBC

    // PKCS#12 PBE OIDs (RFC 7292)
    pub const OID_PKCS12_PBE_SHA1_RC4_128: &'static str = "1.2.840.113549.1.12.1.1"; // pbeWithSHA1And128BitRC4
    pub const OID_PKCS12_PBE_SHA1_RC4_40: &'static str = "1.2.840.113549.1.12.1.2"; // pbeWithSHA1And40BitRC4
    pub const OID_PKCS12_PBE_SHA1_3DES: &'static str = "1.2.840.113549.1.12.1.3"; // pbeWithSHA1And3KeyTripleDES-CBC
    pub const OID_PKCS12_PBE_SHA1_2DES: &'static str = "1.2.840.113549.1.12.1.4"; // pbeWithSHA1And2KeyTripleDES-CBC
    pub const OID_PKCS12_PBE_SHA1_RC2_128: &'static str = "1.2.840.113549.1.12.1.5"; // pbeWithSHA1And128BitRC2-CBC
    pub const OID_PKCS12_PBE_SHA1_RC2_40: &'static str = "1.2.840.113549.1.12.1.6"; // pbeWithSHA1And40BitRC2-CBC

    /// Create a new AlgorithmIdentifier with algorithm OID only.
    ///
    /// The parameters field will be `None`, indicating the field is omitted
    /// (not the same as explicit NULL).
    ///
    /// # Example
    ///
    /// ```
    /// use std::str::FromStr;
    /// use tsumiki_asn1::ObjectIdentifier;
    /// use tsumiki_pkix_types::AlgorithmIdentifier;
    ///
    /// let oid = ObjectIdentifier::from_str("1.2.840.10045.4.3.2")?; // ecdsa-with-SHA256
    /// let alg = AlgorithmIdentifier::new(oid);
    /// assert!(alg.parameters().is_none());
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn new(algorithm: ObjectIdentifier) -> Self {
        Self {
            algorithm,
            parameters: None,
        }
    }

    /// Create a new AlgorithmIdentifier with parameters.
    ///
    /// # Example
    ///
    /// ```
    /// use std::str::FromStr;
    /// use tsumiki_asn1::ObjectIdentifier;
    /// use tsumiki_pkix_types::{AlgorithmIdentifier, AlgorithmParameters};
    ///
    /// let oid = ObjectIdentifier::from_str("1.2.840.113549.1.1.1")?; // rsaEncryption
    /// let alg = AlgorithmIdentifier::new_with_params(oid, AlgorithmParameters::Null);
    /// assert!(alg.parameters().is_some());
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn new_with_params(algorithm: ObjectIdentifier, parameters: AlgorithmParameters) -> Self {
        Self {
            algorithm,
            parameters: Some(parameters),
        }
    }

    /// Get the algorithm OID.
    ///
    /// # Example
    ///
    /// ```
    /// use std::str::FromStr;
    /// use tsumiki_asn1::ObjectIdentifier;
    /// use tsumiki_pkix_types::AlgorithmIdentifier;
    ///
    /// let oid = ObjectIdentifier::from_str("1.2.840.113549.1.1.1")?;
    /// let alg = AlgorithmIdentifier::new(oid.clone());
    /// assert_eq!(alg.algorithm(), &oid);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn algorithm(&self) -> &ObjectIdentifier {
        &self.algorithm
    }

    /// Get the parameters.
    ///
    /// Returns `None` if the parameters field is omitted, `Some(AlgorithmParameters::Null)`
    /// if explicitly set to NULL (common for RSA), or `Some(AlgorithmParameters::Other(...))`
    /// for other parameter types.
    pub fn parameters(&self) -> &Option<AlgorithmParameters> {
        &self.parameters
    }

    /// Get typed parameters.
    ///
    /// This method attempts to parse the parameters into a specific type that implements
    /// `AlgorithmParameter` (e.g., `EcParameters`, `DsaParameters`).
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - The parameters are explicitly NULL (cannot convert NULL to typed parameter)
    /// - The parameter format does not match the expected type
    ///
    /// # Example
    ///
    /// ```no_run
    /// use tsumiki_pkix_types::{AlgorithmIdentifier, EcParameters};
    ///
    /// # fn example(alg_id: AlgorithmIdentifier) -> Result<(), Box<dyn std::error::Error>> {
    /// // Try to get EC parameters
    /// if let Some(ec_params) = alg_id.parameter::<EcParameters>()? {
    ///     println!("Curve: {:?}", ec_params.named_curve());
    /// }
    /// # Ok(())
    /// # }
    /// ```
    pub fn parameter<P: AlgorithmParameter>(&self) -> Result<Option<P>> {
        match &self.parameters {
            None => Ok(None),
            Some(AlgorithmParameters::Null) => Err(Error::NullParameterNotSupported),
            Some(AlgorithmParameters::Other(raw)) => {
                Ok(Some(P::parse(raw).map_err(Error::ParameterError)?))
            }
        }
    }
}

impl OidName for AlgorithmIdentifier {
    fn oid_name(&self) -> Option<&'static str> {
        let oid = &self.algorithm;
        match oid.to_string().as_str() {
            AlgorithmIdentifier::OID_EC_PUBLIC_KEY => Some("ecPublicKey"),
            AlgorithmIdentifier::OID_ID_DSA => Some("id-dsa"),
            AlgorithmIdentifier::OID_RSA_ENCRYPTION => Some("rsaEncryption"),
            AlgorithmIdentifier::OID_SHA1_WITH_RSA_ENCRYPTION => Some("sha1WithRSAEncryption"),
            AlgorithmIdentifier::OID_SHA256_WITH_RSA_ENCRYPTION => Some("sha256WithRSAEncryption"),
            AlgorithmIdentifier::OID_SHA384_WITH_RSA_ENCRYPTION => Some("sha384WithRSAEncryption"),
            AlgorithmIdentifier::OID_SHA512_WITH_RSA_ENCRYPTION => Some("sha512WithRSAEncryption"),
            AlgorithmIdentifier::OID_ECDSA_WITH_SHA256 => Some("ecdsa-with-SHA256"),
            AlgorithmIdentifier::OID_ECDSA_WITH_SHA384 => Some("ecdsa-with-SHA384"),
            AlgorithmIdentifier::OID_ECDSA_WITH_SHA512 => Some("ecdsa-with-SHA512"),
            AlgorithmIdentifier::OID_ED25519 => Some("Ed25519"),
            AlgorithmIdentifier::OID_PBES1 => Some("pbeWithMD2AndDES-CBC"),
            AlgorithmIdentifier::OID_PBES2 => Some("id-PBES2"),
            AlgorithmIdentifier::OID_PBES1_MD5_DES => Some("pbeWithMD5AndDES-CBC"),
            AlgorithmIdentifier::OID_PBES1_MD2_RC2 => Some("pbeWithMD2AndRC2-CBC"),
            AlgorithmIdentifier::OID_PBES1_MD5_RC2 => Some("pbeWithMD5AndRC2-CBC"),
            AlgorithmIdentifier::OID_PBES1_SHA1_DES => Some("pbeWithSHA1AndDES-CBC"),
            AlgorithmIdentifier::OID_PKCS12_PBE_SHA1_RC4_128 => Some("pbeWithSHA1And128BitRC4"),
            AlgorithmIdentifier::OID_PKCS12_PBE_SHA1_RC4_40 => Some("pbeWithSHA1And40BitRC4"),
            AlgorithmIdentifier::OID_PKCS12_PBE_SHA1_3DES => {
                Some("pbeWithSHA1And3KeyTripleDES-CBC")
            }
            AlgorithmIdentifier::OID_PKCS12_PBE_SHA1_2DES => {
                Some("pbeWithSHA1And2KeyTripleDES-CBC")
            }
            AlgorithmIdentifier::OID_PKCS12_PBE_SHA1_RC2_128 => Some("pbeWithSHA1And128BitRC2-CBC"),
            AlgorithmIdentifier::OID_PKCS12_PBE_SHA1_RC2_40 => Some("pbeWithSHA1And40BitRC2-CBC"),
            _ => None,
        }
    }
}

/// Formats the algorithm identifier as `<algorithm>` when `parameters` is `None`,
/// or `<algorithm> (<parameters>)` when `parameters` is `Some`.
///
/// Known algorithm OIDs are formatted using their conventional names from
/// [`OidName`]; unrecognized OIDs fall back to dotted-decimal notation.
/// Formatting is deterministic and does not depend on [`crate::get_use_oid_values`].
///
/// # Example
///
/// ```
/// use std::str::FromStr;
/// use tsumiki_asn1::{Element, ObjectIdentifier};
/// use tsumiki_pkix_types::{
///     AlgorithmIdentifier, AlgorithmParameters, NamedCurve, RawAlgorithmParameter,
/// };
///
/// let ed25519 = AlgorithmIdentifier::new(ObjectIdentifier::from_str(
///     AlgorithmIdentifier::OID_ED25519,
/// )?);
/// assert_eq!(ed25519.to_string(), "Ed25519");
///
/// let rsa = AlgorithmIdentifier::new_with_params(
///     ObjectIdentifier::from_str(AlgorithmIdentifier::OID_RSA_ENCRYPTION)?,
///     AlgorithmParameters::Null,
/// );
/// assert_eq!(rsa.to_string(), "rsaEncryption (Null)");
///
/// let ec = AlgorithmIdentifier::new_with_params(
///     ObjectIdentifier::from_str(AlgorithmIdentifier::OID_EC_PUBLIC_KEY)?,
///     AlgorithmParameters::Other(RawAlgorithmParameter::new(
///         Element::ObjectIdentifier(NamedCurve::Secp256r1.oid()?),
///     )),
/// );
/// assert_eq!(ec.to_string(), "ecPublicKey (secp256r1)");
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
impl fmt::Display for AlgorithmIdentifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.oid_name() {
            Some(name) => f.write_str(name)?,
            None => write!(f, "{}", self.algorithm)?,
        }
        if let Some(params) = &self.parameters {
            write!(f, " ({params})")?;
        }
        Ok(())
    }
}

impl Serialize for AlgorithmIdentifier {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let mut state = serializer.serialize_struct("AlgorithmIdentifier", 2)?;

        // Check if we should use OID values
        let use_oid = crate::get_use_oid_values();

        if use_oid {
            // Use OID value directly
            state.serialize_field("algorithm", &self.algorithm)?;
        } else {
            // Use human-readable name if available, otherwise use OID
            let oid_string = self.algorithm.to_string();
            let algorithm_display = self.oid_name().unwrap_or(&oid_string);
            state.serialize_field("algorithm", &algorithm_display)?;
        }

        // Serialize parameters
        if let Some(ref params) = self.parameters {
            state.serialize_field("parameters", params)?;
        }
        state.end()
    }
}

impl<'de> Deserialize<'de> for AlgorithmIdentifier {
    fn deserialize<D>(_deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        Err(serde::de::Error::custom(
            "AlgorithmIdentifier deserialization not supported",
        ))
    }
}

impl DecodableFrom<Element> for AlgorithmIdentifier {}

impl Decoder<Element, AlgorithmIdentifier> for Element {
    type Error = crate::error::Error;

    fn decode(&self) -> crate::error::Result<AlgorithmIdentifier> {
        match self {
            Element::Sequence(elements) => {
                let algorithm = match elements.first() {
                    Some(Element::ObjectIdentifier(oid)) => oid.clone(),
                    Some(_) => {
                        return Err(Error::ExpectedOidForAlgorithm.into());
                    }
                    None => {
                        return Err(Error::EmptyAlgorithmIdentifier.into());
                    }
                };

                let parameters = match elements.get(1) {
                    Some(Element::Null) => Some(AlgorithmParameters::Null),
                    Some(other) => Some(AlgorithmParameters::Other(RawAlgorithmParameter::new(
                        other.clone(),
                    ))),
                    None => None,
                };

                if elements.len() > 2 {
                    return Err(Error::TooManyElements.into());
                }

                Ok(AlgorithmIdentifier {
                    algorithm,
                    parameters,
                })
            }
            _ => Err(Error::ExpectedSequence.into()),
        }
    }
}

impl EncodableTo<AlgorithmIdentifier> for Element {}

impl Encoder<AlgorithmIdentifier, Element> for AlgorithmIdentifier {
    type Error = crate::error::Error;

    fn encode(&self) -> crate::error::Result<Element> {
        let params_elem = self.parameters.as_ref().map(|params| match params {
            AlgorithmParameters::Null => Element::Null,
            AlgorithmParameters::Other(raw) => raw.element().clone(),
        });

        let elements: Vec<_> = std::iter::once(Element::ObjectIdentifier(self.algorithm.clone()))
            .chain(params_elem)
            .collect();

        Ok(Element::Sequence(elements))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;
    use std::str::FromStr;

    #[rstest]
    #[case::rsa_without_params("1.2.840.113549.1.1.1", None)]
    #[case::ec_without_params("1.2.840.10045.2.1", None)]
    fn test_algorithm_identifier_new(
        #[case] oid_str: &str,
        #[case] params: Option<AlgorithmParameters>,
    ) {
        let oid = ObjectIdentifier::from_str(oid_str).unwrap();
        let alg_id = if let Some(p) = params {
            AlgorithmIdentifier::new_with_params(oid.clone(), p)
        } else {
            AlgorithmIdentifier::new(oid.clone())
        };

        assert_eq!(alg_id.algorithm(), &oid);
    }

    #[rstest]
    #[case::rsa_with_null("1.2.840.113549.1.1.1")]
    fn test_algorithm_identifier_with_null_params(#[case] oid_str: &str) {
        let oid = ObjectIdentifier::from_str(oid_str).unwrap();
        let alg_id = AlgorithmIdentifier::new_with_params(oid.clone(), AlgorithmParameters::Null);

        assert_eq!(alg_id.algorithm(), &oid);
        assert!(matches!(
            alg_id.parameters(),
            Some(AlgorithmParameters::Null)
        ));
    }

    #[rstest]
    #[case::ecdsa_sha256("1.2.840.10045.4.3.2")]
    #[case::ecdsa_sha384("1.2.840.10045.4.3.3")]
    fn test_algorithm_identifier_decode_without_params(#[case] oid_str: &str) {
        let oid = ObjectIdentifier::from_str(oid_str).unwrap();
        let elem = Element::Sequence(vec![Element::ObjectIdentifier(oid.clone())]);

        let alg_id: AlgorithmIdentifier = elem.decode().unwrap();
        assert_eq!(alg_id.algorithm(), &oid);
        assert!(alg_id.parameters().is_none());
    }

    #[rstest]
    #[case::rsa_encryption("1.2.840.113549.1.1.1")]
    #[case::sha256_with_rsa("1.2.840.113549.1.1.11")]
    fn test_algorithm_identifier_decode_with_null(#[case] oid_str: &str) {
        let oid = ObjectIdentifier::from_str(oid_str).unwrap();
        let elem = Element::Sequence(vec![Element::ObjectIdentifier(oid.clone()), Element::Null]);

        let alg_id: AlgorithmIdentifier = elem.decode().unwrap();
        assert_eq!(alg_id.algorithm(), &oid);
        assert!(matches!(
            alg_id.parameters(),
            Some(AlgorithmParameters::Null)
        ));
    }

    #[rstest]
    #[case::ec_secp256r1("1.2.840.10045.2.1", "1.2.840.10045.3.1.7")]
    #[case::ec_secp384r1("1.2.840.10045.2.1", "1.3.132.0.34")]
    fn test_algorithm_identifier_decode_with_oid_params(
        #[case] oid_str: &str,
        #[case] curve_oid_str: &str,
    ) {
        let oid = ObjectIdentifier::from_str(oid_str).unwrap();
        let curve_oid = ObjectIdentifier::from_str(curve_oid_str).unwrap();
        let elem = Element::Sequence(vec![
            Element::ObjectIdentifier(oid.clone()),
            Element::ObjectIdentifier(curve_oid.clone()),
        ]);

        let alg_id: AlgorithmIdentifier = elem.decode().unwrap();
        assert_eq!(alg_id.algorithm(), &oid);
        if let Some(AlgorithmParameters::Other(raw)) = alg_id.parameters() {
            if let Element::ObjectIdentifier(param_oid) = raw.element() {
                assert_eq!(param_oid, &curve_oid);
            } else {
                panic!("Expected ObjectIdentifier parameter");
            }
        } else {
            panic!("Expected Other parameter");
        }
    }

    #[rstest]
    #[case::rsa_with_null("1.2.840.113549.1.1.1", AlgorithmParameters::Null)]
    fn test_algorithm_identifier_encode_decode_roundtrip(
        #[case] oid_str: &str,
        #[case] params: AlgorithmParameters,
    ) {
        let oid = ObjectIdentifier::from_str(oid_str).unwrap();
        let alg_id = AlgorithmIdentifier::new_with_params(oid, params);

        let encoded = alg_id.encode().unwrap();
        let decoded: AlgorithmIdentifier = encoded.decode().unwrap();

        assert_eq!(alg_id, decoded);
    }

    #[rstest]
    #[case::rsa_with_null("1.2.840.113549.1.1.1", Some(AlgorithmParameters::Null))]
    #[case::ecdsa_without_params("1.2.840.10045.4.3.2", None)]
    #[case::sha256_with_rsa("1.2.840.113549.1.1.11", Some(AlgorithmParameters::Null))]
    fn test_algorithm_identifier_roundtrip(
        #[case] oid_str: &str,
        #[case] params: Option<AlgorithmParameters>,
    ) {
        let oid = ObjectIdentifier::from_str(oid_str).unwrap();
        let alg_id = if let Some(p) = params {
            AlgorithmIdentifier::new_with_params(oid, p)
        } else {
            AlgorithmIdentifier::new(oid)
        };

        let encoded = alg_id.encode().unwrap();
        let decoded: AlgorithmIdentifier = encoded.decode().unwrap();

        assert_eq!(alg_id, decoded);
    }

    struct UseOidValuesGuard(bool);

    impl UseOidValuesGuard {
        fn set(use_oid: bool) -> Self {
            let previous = crate::get_use_oid_values();
            crate::set_use_oid_values(use_oid);
            Self(previous)
        }
    }

    impl Drop for UseOidValuesGuard {
        fn drop(&mut self) {
            crate::set_use_oid_values(self.0);
        }
    }

    #[rstest]
    #[case::ed25519(AlgorithmIdentifier::OID_ED25519, Some("Ed25519"))]
    #[case::ecdsa_sha256(AlgorithmIdentifier::OID_ECDSA_WITH_SHA256, Some("ecdsa-with-SHA256"))]
    #[case::rsa_encryption(AlgorithmIdentifier::OID_RSA_ENCRYPTION, Some("rsaEncryption"))]
    #[case::unknown("1.2.3.4.5.6.7", None)]
    fn test_algorithm_identifier_oid_name(
        #[case] oid_str: &str,
        #[case] expected: Option<&'static str>,
    ) {
        let oid = ObjectIdentifier::from_str(oid_str).unwrap();
        let alg_id = AlgorithmIdentifier::new(oid);

        assert_eq!(alg_id.oid_name(), expected);
    }

    #[rstest]
    #[case::ed25519(AlgorithmIdentifier::OID_ED25519, "1.3.101.112")]
    fn test_ed25519_roundtrip_omits_parameters(
        #[case] oid_const: &str,
        #[case] expected_oid: &str,
    ) {
        assert_eq!(oid_const, expected_oid);

        let oid = ObjectIdentifier::from_str(oid_const).unwrap();
        let alg_id = AlgorithmIdentifier::new(oid.clone());
        assert!(alg_id.parameters().is_none());

        let encoded = alg_id.encode().unwrap();
        assert_eq!(
            encoded,
            Element::Sequence(vec![Element::ObjectIdentifier(oid)])
        );

        let decoded: AlgorithmIdentifier = encoded.decode().unwrap();
        assert_eq!(decoded, alg_id);
        assert!(decoded.parameters().is_none());
    }

    #[test]
    fn test_ed25519_null_parameters_not_normalized() {
        let oid = ObjectIdentifier::from_str(AlgorithmIdentifier::OID_ED25519).unwrap();
        let with_null_elem =
            Element::Sequence(vec![Element::ObjectIdentifier(oid.clone()), Element::Null]);
        let decoded_with_null: AlgorithmIdentifier = with_null_elem.decode().unwrap();
        let expected_without_params = AlgorithmIdentifier::new(oid);

        assert_eq!(
            decoded_with_null.parameters(),
            &Some(AlgorithmParameters::Null)
        );
        assert_ne!(decoded_with_null, expected_without_params);
    }

    #[rstest]
    #[case::human_readable(false, "Ed25519")]
    #[case::raw_oid(true, "1.3.101.112")]
    fn test_ed25519_serde_serialization(
        #[case] use_oid_values: bool,
        #[case] expected_algorithm: &str,
    ) {
        let _guard = UseOidValuesGuard::set(use_oid_values);
        let oid = ObjectIdentifier::from_str(AlgorithmIdentifier::OID_ED25519).unwrap();
        let alg_id = AlgorithmIdentifier::new(oid);

        let serialized = serde_json::to_value(&alg_id).unwrap();
        assert_eq!(
            serialized,
            serde_json::json!({ "algorithm": expected_algorithm })
        );
    }

    #[rstest]
    #[case::not_sequence(Element::Null, |e: &Error| matches!(e, Error::ExpectedSequence))]
    #[case::empty_sequence(
        Element::Sequence(vec![]),
        |e: &Error| matches!(e, Error::EmptyAlgorithmIdentifier)
    )]
    #[case::non_oid_algorithm(
        Element::Sequence(vec![Element::Null]),
        |e: &Error| matches!(e, Error::ExpectedOidForAlgorithm)
    )]
    #[case::too_many_elements(
        Element::Sequence(vec![
            Element::ObjectIdentifier(ObjectIdentifier::from_str(AlgorithmIdentifier::OID_ED25519).unwrap()),
            Element::Null,
            Element::Null,
        ]),
        |e: &Error| matches!(e, Error::TooManyElements)
    )]
    fn test_algorithm_identifier_decode_invalid(
        #[case] elem: Element,
        #[case] is_expected_err: fn(&Error) -> bool,
    ) {
        let err = Decoder::<Element, AlgorithmIdentifier>::decode(&elem).unwrap_err();
        assert!(
            matches!(err, crate::Error::AlgorithmError(ref inner) if is_expected_err(inner)),
            "unexpected error: {err:?}"
        );
    }

    #[rstest]
    #[case::ed25519(AlgorithmIdentifier::OID_ED25519, "Ed25519")]
    #[case::ecdsa_sha256(AlgorithmIdentifier::OID_ECDSA_WITH_SHA256, "ecdsa-with-SHA256")]
    #[case::ecdsa_sha384(AlgorithmIdentifier::OID_ECDSA_WITH_SHA384, "ecdsa-with-SHA384")]
    #[case::ecdsa_sha512(AlgorithmIdentifier::OID_ECDSA_WITH_SHA512, "ecdsa-with-SHA512")]
    #[case::rsa_without_params(AlgorithmIdentifier::OID_RSA_ENCRYPTION, "rsaEncryption")]
    #[case::unknown_oid("1.2.3.4.5.6.7", "1.2.3.4.5.6.7")]
    fn test_algorithm_identifier_display_without_params(
        #[case] oid_str: &str,
        #[case] expected: &str,
    ) {
        let oid = ObjectIdentifier::from_str(oid_str).unwrap();
        let alg_id = AlgorithmIdentifier::new(oid);

        assert_eq!(alg_id.to_string(), expected);
    }

    #[rstest]
    #[case::rsa_encryption(AlgorithmIdentifier::OID_RSA_ENCRYPTION, "rsaEncryption (Null)")]
    #[case::sha256_with_rsa(
        AlgorithmIdentifier::OID_SHA256_WITH_RSA_ENCRYPTION,
        "sha256WithRSAEncryption (Null)"
    )]
    #[case::ed25519_with_null(AlgorithmIdentifier::OID_ED25519, "Ed25519 (Null)")]
    #[case::ec_with_null(AlgorithmIdentifier::OID_EC_PUBLIC_KEY, "ecPublicKey (Null)")]
    #[case::unknown_oid("1.2.3.4.5.6.7", "1.2.3.4.5.6.7 (Null)")]
    fn test_algorithm_identifier_display_with_null_params(
        #[case] oid_str: &str,
        #[case] expected: &str,
    ) {
        let oid = ObjectIdentifier::from_str(oid_str).unwrap();
        let alg_id = AlgorithmIdentifier::new_with_params(oid, AlgorithmParameters::Null);

        assert_eq!(alg_id.to_string(), expected);
    }

    #[rstest]
    #[case::secp256r1(NamedCurve::Secp256r1.oid_str(), "ecPublicKey (secp256r1)")]
    #[case::secp384r1(NamedCurve::Secp384r1.oid_str(), "ecPublicKey (secp384r1)")]
    #[case::secp521r1(NamedCurve::Secp521r1.oid_str(), "ecPublicKey (secp521r1)")]
    #[case::unknown_curve("1.2.3.4.5", "ecPublicKey (1.2.3.4.5)")]
    fn test_algorithm_identifier_display_ec_curves(
        #[case] curve_oid_str: &str,
        #[case] expected: &str,
    ) {
        let oid = ObjectIdentifier::from_str(AlgorithmIdentifier::OID_EC_PUBLIC_KEY).unwrap();
        let curve_oid = ObjectIdentifier::from_str(curve_oid_str).unwrap();
        let alg_id = AlgorithmIdentifier::new_with_params(
            oid,
            AlgorithmParameters::Other(RawAlgorithmParameter::new(Element::ObjectIdentifier(
                curve_oid,
            ))),
        );

        assert_eq!(alg_id.to_string(), expected);
    }

    #[test]
    fn test_algorithm_parameters_display_null() {
        assert_eq!(AlgorithmParameters::Null.to_string(), "Null");
    }

    #[rstest]
    #[case::other_null(Element::Null, "Null")]
    #[case::named_curve(
        Element::ObjectIdentifier(NamedCurve::Secp256r1.oid().unwrap()),
        "secp256r1"
    )]
    #[case::unknown_oid(
        Element::ObjectIdentifier(ObjectIdentifier::from_str("1.2.3.4.5").unwrap()),
        "1.2.3.4.5"
    )]
    #[case::sequence_empty(Element::Sequence(vec![]), "Sequence(0 elements)")]
    #[case::sequence_single(Element::Sequence(vec![Element::Null]), "Sequence(1 element)")]
    #[case::sequence_multiple(
        Element::Sequence(vec![Element::Null, Element::Null, Element::Null]),
        "Sequence(3 elements)"
    )]
    #[case::set_single(Element::Set(vec![Element::Null]), "Set(1 element)")]
    #[case::set_multiple(Element::Set(vec![Element::Null, Element::Null]), "Set(2 elements)")]
    #[case::octet_string_one_byte(
        Element::OctetString(tsumiki_asn1::OctetString::from(vec![0xaa])),
        "OctetString(1 byte)"
    )]
    #[case::octet_string_multi_bytes(
        Element::OctetString(tsumiki_asn1::OctetString::from(vec![0xde, 0xad, 0xbe, 0xef])),
        "OctetString(4 bytes)"
    )]
    #[case::bit_string(
        Element::BitString(tsumiki_asn1::BitString::new(0, vec![0xff; 4])),
        "BitString(4 bytes)"
    )]
    #[case::bit_string_empty_with_unused_bits(
        Element::BitString(tsumiki_asn1::BitString::new(7, vec![])),
        "BitString(0 bytes)"
    )]
    #[case::bit_string_invalid_unused_bits_no_panic(
        Element::BitString(tsumiki_asn1::BitString::new(255, vec![0xff])),
        "BitString(1 byte)"
    )]
    #[case::integer_small(Element::Integer(Integer::from(vec![0x2a])), "Integer(42)")]
    #[case::integer_negative(Element::Integer(Integer::from(vec![0xff])), "Integer(-1)")]
    #[case::integer_i64_max(
        Element::Integer(Integer::from(i64::MAX.to_be_bytes().to_vec())),
        "Integer(9223372036854775807)"
    )]
    #[case::integer_i64_min(
        Element::Integer(Integer::from(i64::MIN.to_be_bytes().to_vec())),
        "Integer(-9223372036854775808)"
    )]
    #[case::integer_large(
        Element::Integer(Integer::from([vec![0x00, 0x80], vec![0x00; 31]].concat())),
        "Integer(256 bits)"
    )]
    #[case::integer_large_negative(
        Element::Integer(Integer::from([vec![0xff, 0x7f], vec![0x00; 31]].concat())),
        "Integer(256 bits)"
    )]
    #[case::enumerated_small(Element::Enumerated(Integer::from(vec![0x03])), "Enumerated(3)")]
    #[case::enumerated_large(
        Element::Enumerated(Integer::from([vec![0x00, 0x80], vec![0x00; 31]].concat())),
        "Enumerated(256 bits)"
    )]
    #[case::boolean_true(Element::Boolean(true), "Boolean(true)")]
    #[case::boolean_false(Element::Boolean(false), "Boolean(false)")]
    #[case::utf8_string_redacted(
        Element::UTF8String("untrusted-secret-payload".to_string()),
        "UTF8String"
    )]
    #[case::printable_string(Element::PrintableString("hello".to_string()), "PrintableString")]
    #[case::ia5_string(Element::IA5String("user@example.com".to_string()), "IA5String")]
    #[case::bmp_string(
        Element::BMPString(tsumiki_asn1::BMPString::new("abc").unwrap()),
        "BMPString"
    )]
    #[case::utc_time(Element::UTCTime(chrono::NaiveDateTime::default()), "UTCTime")]
    #[case::generalized_time(
        Element::GeneralizedTime(chrono::NaiveDateTime::default()),
        "GeneralizedTime"
    )]
    #[case::context_specific(
        Element::ContextSpecific {
            slot: 0,
            constructed: true,
            element: Box::new(Element::Null),
        },
        "ContextSpecific([0])"
    )]
    fn test_algorithm_parameters_display_other_elements(
        #[case] elem: Element,
        #[case] expected: &str,
    ) {
        let params = AlgorithmParameters::Other(RawAlgorithmParameter::new(elem));
        assert_eq!(params.to_string(), expected);
    }

    #[test]
    fn test_algorithm_identifier_display_with_sequence_params() {
        let oid = ObjectIdentifier::from_str(AlgorithmIdentifier::OID_ID_DSA).unwrap();
        let alg_id = AlgorithmIdentifier::new_with_params(
            oid,
            AlgorithmParameters::Other(RawAlgorithmParameter::new(Element::Sequence(vec![
                Element::Integer(Integer::from(vec![0x01])),
                Element::Integer(Integer::from(vec![0x02])),
                Element::Integer(Integer::from(vec![0x03])),
            ]))),
        );

        assert_eq!(alg_id.to_string(), "id-dsa (Sequence(3 elements))");
    }

    #[rstest]
    #[case::use_oid_false(false)]
    #[case::use_oid_true(true)]
    fn test_display_is_deterministic_regardless_of_use_oid_values(#[case] use_oid_values: bool) {
        let _guard = UseOidValuesGuard::set(use_oid_values);

        let ec = AlgorithmIdentifier::new_with_params(
            ObjectIdentifier::from_str(AlgorithmIdentifier::OID_EC_PUBLIC_KEY).unwrap(),
            AlgorithmParameters::Other(RawAlgorithmParameter::new(Element::ObjectIdentifier(
                NamedCurve::Secp256r1.oid().unwrap(),
            ))),
        );
        assert_eq!(ec.to_string(), "ecPublicKey (secp256r1)");

        let ed25519 = AlgorithmIdentifier::new(
            ObjectIdentifier::from_str(AlgorithmIdentifier::OID_ED25519).unwrap(),
        );
        assert_eq!(ed25519.to_string(), "Ed25519");
    }
}
