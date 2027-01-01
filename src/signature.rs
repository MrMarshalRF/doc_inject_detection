//! Offline signature-value verification. Certificate identity fields are
//! untrusted assertions. No path, time, revocation or trust decision is made.
use cms::{cert::CertificateChoices, signed_data::{SignedData, SignerIdentifier, SignerInfo}};
use der::{asn1::ObjectIdentifier, Encode};
use ring::signature as ring_signature;
use serde::Serialize;
use sha2::{Digest, Sha256};
use x509_cert::{ext::pkix::SubjectKeyIdentifier, Certificate};

#[derive(Debug, Serialize, Default, Clone)]
pub struct Signer {
    pub signature_status: &'static str,
    pub digest_status: &'static str,
    pub algorithm: String,
    pub subject: Option<String>,
    pub issuer: Option<String>,
    pub certificate_sha256: Option<String>,
    /// Profile deviations are independent of the signature-value check.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub profile_warnings: Vec<&'static str>,
}

impl Signer {
    pub(super) fn unavailable(status: &'static str) -> Self {
        Self { signature_status: status, digest_status: "not_checked", ..Default::default() }
    }
}

pub(super) fn verify(
    cert: &Certificate, algorithm: &str, data: &[u8], signature: &[u8],
) -> Signer {
    let mut result = Signer::unavailable("unsupported_algorithm");
    result.algorithm = algorithm.to_owned();
    let tbs = &cert.tbs_certificate;
    let Ok(der) = cert.to_der() else {return Signer::unavailable("invalid_certificate")};
    result.certificate_sha256 = Some(format!("{:x}", Sha256::digest(der)));
    result.subject = Some(tbs.subject.to_string());
    result.issuer = Some(tbs.issuer.to_string());
    let spki = &tbs.subject_public_key_info;
    let Some(key) = spki.subject_public_key.as_bytes() else {
        result.signature_status = "invalid_certificate";
        return result;
    };
    let public_key_type = spki.algorithm.oid.to_string();
    if public_key_type == "1.2.840.113549.1.1.1" && spki.algorithm.parameters.as_ref().is_some_and(|p| p.decode_as::<der::asn1::Null>().is_err()) {
        return result;
    }
    let curve = spki.algorithm.parameters.as_ref().and_then(|p| p.decode_as::<ObjectIdentifier>().ok()).map(|v| v.to_string());
    let verify: &dyn ring_signature::VerificationAlgorithm = match (algorithm, public_key_type.as_str(), curve.as_deref()) {
        ("rsa-sha256", "1.2.840.113549.1.1.1", _) => &ring_signature::RSA_PKCS1_2048_8192_SHA256,
        ("rsa-sha384", "1.2.840.113549.1.1.1", _) => &ring_signature::RSA_PKCS1_2048_8192_SHA384,
        ("rsa-sha512", "1.2.840.113549.1.1.1", _) => &ring_signature::RSA_PKCS1_2048_8192_SHA512,
        ("ed25519", "1.3.101.112", _) if spki.algorithm.parameters.is_none() => &ring_signature::ED25519,
        ("ecdsa-sha256-der", "1.2.840.10045.2.1", Some("1.2.840.10045.3.1.7")) => &ring_signature::ECDSA_P256_SHA256_ASN1,
        ("ecdsa-sha384-der", "1.2.840.10045.2.1", Some("1.3.132.0.34")) => &ring_signature::ECDSA_P384_SHA384_ASN1,
        ("ecdsa-sha256-xml", "1.2.840.10045.2.1", Some("1.2.840.10045.3.1.7")) => &ring_signature::ECDSA_P256_SHA256_FIXED,
        ("ecdsa-sha384-xml", "1.2.840.10045.2.1", Some("1.3.132.0.34")) => &ring_signature::ECDSA_P384_SHA384_FIXED,
        _ => return result,
    };
    result.signature_status = if ring_signature::UnparsedPublicKey::new(verify, key).verify(data, signature).is_ok() {
        "valid"
    } else {"invalid"};
    result
}

fn matches_identifier(cert: &Certificate, identifier: &SignerIdentifier) -> bool {
    let tbs = &cert.tbs_certificate;
    match identifier {
        SignerIdentifier::IssuerAndSerialNumber(id) => id.issuer == tbs.issuer && id.serial_number == tbs.serial_number,
        SignerIdentifier::SubjectKeyIdentifier(id) => tbs.get::<SubjectKeyIdentifier>().ok().flatten().is_some_and(|(_, value)| &value == id),
    }
}

fn cms_algorithm(info: &SignerInfo) -> Option<&'static str> {
    let sig = info.signature_algorithm.oid.to_string();
    let digest = info.digest_alg.oid.to_string();
    const RSA: &str = "1.2.840.113549.1.1.1";
    if info.signature_algorithm.parameters.as_ref().is_some_and(|p| p.decode_as::<der::asn1::Null>().is_err())
        || info.digest_alg.parameters.as_ref().is_some_and(|p| p.decode_as::<der::asn1::Null>().is_err()) {
        return None;
    }
    match (sig.as_str(), digest.as_str()) {
        ("1.2.840.113549.1.1.11", "2.16.840.1.101.3.4.2.1") | (RSA, "2.16.840.1.101.3.4.2.1") => Some("rsa-sha256"),
        ("1.2.840.113549.1.1.12", "2.16.840.1.101.3.4.2.2") | (RSA, "2.16.840.1.101.3.4.2.2") => Some("rsa-sha384"),
        ("1.2.840.113549.1.1.13", "2.16.840.1.101.3.4.2.3") | (RSA, "2.16.840.1.101.3.4.2.3") => Some("rsa-sha512"),
        ("1.2.840.10045.4.3.2", "2.16.840.1.101.3.4.2.1") if info.signature_algorithm.parameters.is_none() => Some("ecdsa-sha256-der"),
        ("1.2.840.10045.4.3.3", "2.16.840.1.101.3.4.2.2") if info.signature_algorithm.parameters.is_none() => Some("ecdsa-sha384-der"),
        // RFC 8419: SHA-512 authenticates the detached content. PureEdDSA
        // verifies the DER-encoded SignedAttrs directly, without prehashing.
        ("1.3.101.112", "2.16.840.1.101.3.4.2.3") if info.signature_algorithm.parameters.is_none() => Some("ed25519"),
        _ => None,
    }
}

pub(super) fn verify_cms(signed: &SignedData, signer: &SignerInfo, content: Option<&[u8]>) -> Signer {
    let Some(algorithm) = cms_algorithm(signer) else {return Signer::unavailable("unsupported_algorithm")};
    if algorithm == "ed25519" && signed.digest_algorithms.iter().any(|a|
        a.oid == signer.digest_alg.oid && a.parameters.as_ref().is_some_and(|p| p.decode_as::<der::asn1::Null>().is_err())) {
        return Signer::unavailable("unsupported_algorithm");
    }
    let Some(certs) = &signed.certificates else {return Signer::unavailable("certificate_missing")};
    let mut candidates = certs.0.iter().filter_map(|choice| match choice {
        CertificateChoices::Certificate(cert) if matches_identifier(cert, &signer.sid) => Some(cert),
        _ => None,
    });
    let Some(cert) = candidates.next() else {return Signer::unavailable("certificate_missing")};
    if candidates.next().is_some() {return Signer::unavailable("ambiguous_certificate");}
    if !signed.digest_algorithms.iter().any(|a| a.oid == signer.digest_alg.oid) {
        return Signer::unavailable("invalid_signed_attributes");
    }
    let mut result = if let Some(attrs) = &signer.signed_attrs {
        let mut types = attrs.iter().filter(|a| a.oid.to_string() == "1.2.840.113549.1.9.3");
        let mut digests = attrs.iter().filter(|a| a.oid.to_string() == "1.2.840.113549.1.9.4");
        let (Some(kind), Some(hash)) = (types.next(), digests.next()) else {return Signer::unavailable("invalid_signed_attributes")};
        if types.next().is_some() || digests.next().is_some() || kind.values.len() != 1 || hash.values.len() != 1 ||
            kind.values.iter().next().and_then(|v| v.decode_as::<ObjectIdentifier>().ok()) != Some(signed.encap_content_info.econtent_type)
            || hash.values.iter().next().and_then(|v| v.decode_as::<der::asn1::OctetString>().ok()).is_none() {
            return Signer::unavailable("invalid_signed_attributes");
        }
        // SignedAttrs is a DER SET OF, not the context-specific [0] wrapper.
        let Ok(der) = attrs.to_der() else {return Signer::unavailable("invalid_signed_attributes")};
        verify(cert, algorithm, &der, signer.signature.as_bytes())
    } else {
        let Some(content) = content else {return Signer::unavailable("unsupported_signed_attributes")};
        let mut result = verify(cert, algorithm, content, signer.signature.as_bytes());
        if matches!(result.signature_status, "valid" | "invalid") {result.digest_status = "direct_signature";}
        result
    };
    if algorithm == "ed25519" {
        // Some CMS producers encode the SHA-512 parameters as NULL. The
        // signature is still checked over the exact signed attributes.
        if signer.digest_alg.parameters.is_some() ||
            signed.digest_algorithms.iter().any(|a| a.oid == signer.digest_alg.oid && a.parameters.is_some()) {
            result.profile_warnings.push("ed25519_sha512_parameters_present");
        }
    }
    result
}
