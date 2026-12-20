//! Post-quantum ML-DSA-65 X.509 certificate chains, TLS 1.3
//! CertificateVerify signing/verification, and standard CMS SignedData
//! signatures.
//!
//! OpenSSL 3.0 and rustls-webpki do not understand ML-DSA X.509 public keys or
//! signatures, so this module implements the required DER parsing, certificate
//! construction, chain validation, rustls `SigningKey`, and CMS SignedData
//! encoding/verification over AWS-LC's FIPS 204 ML-DSA-65 implementation.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use openssl::hash::{hash, MessageDigest};
use openssl::sign::Verifier;
use rustls::sign::{Signer, SigningKey};
use rustls::{SignatureAlgorithm, SignatureScheme};
use rustls_pki_types::SubjectPublicKeyInfoDer;

use crate::der::{
    encode_integer_u64, encode_oid, oid_content, read_exact_tlv, read_tlv, sequence, tlv, DerTlv,
};
use crate::pq::{verify_ml_dsa_65, PqSigner};

const ML_DSA_65_OID: &str = "2.16.840.1.101.3.4.3.18";
const OID_SHA256: &str = "2.16.840.1.101.3.4.2.1";
const OID_SIGNED_DATA: &str = "1.2.840.113549.1.7.2";
const OID_DATA: &str = "1.2.840.113549.1.7.1";
const OID_CONTENT_TYPE: &str = "1.2.840.113549.1.9.3";
const OID_MESSAGE_DIGEST: &str = "1.2.840.113549.1.9.4";
const OID_BASIC_CONSTRAINTS: &str = "2.5.29.19";
const OID_KEY_USAGE: &str = "2.5.29.15";
const OID_EKU: &str = "2.5.29.37";
const OID_SAN: &str = "2.5.29.17";
const OID_SERVER_AUTH: &str = "1.3.6.1.5.5.7.3.1";
const OID_CLIENT_AUTH: &str = "1.3.6.1.5.5.7.3.2";
const OID_COMMON_NAME: &str = "2.5.4.3";
const OID_ECDSA_SHA256: &str = "1.2.840.10045.4.3.2";
const OID_ECDSA_SHA384: &str = "1.2.840.10045.4.3.3";
const OID_ECDSA_SHA512: &str = "1.2.840.10045.4.3.4";
const OID_RSA_SHA256: &str = "1.2.840.113549.1.1.11";
const OID_RSA_SHA384: &str = "1.2.840.113549.1.1.12";
const OID_RSA_SHA512: &str = "1.2.840.113549.1.1.13";
const OID_ED25519: &str = "1.3.101.112";
const MAX_CERT_CHAIN_DEPTH: usize = 16;
const MAX_CMS_BYTES: usize = 16 * 1024 * 1024;

static NEXT_SERIAL: AtomicU64 = AtomicU64::new(1);
static NEXT_SMIME_BOUNDARY: AtomicU64 = AtomicU64::new(1);

fn env_nonempty(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}

fn oid_is(content: &[u8], dotted: &str) -> bool {
    oid_content(dotted).is_ok_and(|expected| expected == content)
}

fn ml_dsa_alg_identifier() -> Vec<u8> {
    sequence(&[&encode_oid(ML_DSA_65_OID).expect("constant OID")])
}

fn sha256_alg_identifier() -> Vec<u8> {
    sequence(&[&encode_oid(OID_SHA256).expect("constant OID")])
}

/// Decode DER OID content bytes to dotted-decimal form.
pub fn oid_to_string_public(content: &[u8]) -> Option<String> {
    oid_to_string(content)
}

fn oid_to_string(content: &[u8]) -> Option<String> {
    if content.is_empty() {
        return None;
    }
    let first = content[0];
    let mut arcs = vec![(first / 40) as u64, (first % 40) as u64];
    let mut value = 0u64;
    let mut in_arc = false;
    for byte in &content[1..] {
        value = value.checked_mul(128)?.checked_add((byte & 0x7f) as u64)?;
        in_arc = true;
        if byte & 0x80 == 0 {
            arcs.push(value);
            value = 0;
            in_arc = false;
        }
    }
    if in_arc {
        return None;
    }
    Some(
        arcs.iter()
            .map(u64::to_string)
            .collect::<Vec<_>>()
            .join("."),
    )
}

fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = year - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = month + if month > 2 { -3 } else { 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = mp + if mp < 10 { 3 } else { -9 };
    (y + if month <= 2 { 1 } else { 0 }, month, day)
}

fn encode_asn1_time(unix_secs: i64) -> Result<Vec<u8>, String> {
    let days = unix_secs.div_euclid(86_400);
    let secs = unix_secs.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let hour = secs / 3600;
    let minute = (secs % 3600) / 60;
    let second = secs % 60;
    if (1950..=2049).contains(&year) {
        let text = format!(
            "{:02}{:02}{:02}{:02}{:02}{:02}Z",
            year % 100,
            month,
            day,
            hour,
            minute,
            second
        );
        Ok(tlv(0x17, text.as_bytes()))
    } else {
        let text = format!("{year:04}{month:02}{day:02}{hour:02}{minute:02}{second:02}Z");
        Ok(tlv(0x18, text.as_bytes()))
    }
}

fn parse_asn1_time(tlv: &DerTlv<'_>) -> Result<i64, String> {
    let text = std::str::from_utf8(tlv.content).map_err(|_| "certificate time is not ASCII")?;
    if !text.ends_with('Z') {
        return Err("certificate time is not UTC (missing Z)".into());
    }
    let digits = &text[..text.len() - 1];
    if !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err("certificate time contains non-digits".into());
    }
    let (year, offset) = match tlv.tag {
        0x17 if digits.len() == 12 => {
            let yy: i64 = digits[0..2].parse().map_err(|_| "bad UTCTime year")?;
            let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            (year, 2)
        }
        0x18 if digits.len() == 14 => {
            let year: i64 = digits[0..4]
                .parse()
                .map_err(|_| "bad GeneralizedTime year")?;
            (year, 4)
        }
        _ => return Err("invalid certificate time encoding".into()),
    };
    let parse2 = |start: usize| -> Result<i64, String> {
        digits[start..start + 2]
            .parse()
            .map_err(|_| "bad certificate time field".to_string())
    };
    let month = parse2(offset)?;
    let day = parse2(offset + 2)?;
    let hour = parse2(offset + 4)?;
    let minute = parse2(offset + 6)?;
    let second = parse2(offset + 8)?;
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&minute)
        || !(0..=60).contains(&second)
    {
        return Err("certificate time fields out of range".into());
    }
    Ok(days_from_civil(year, month, day) * 86_400 + hour * 3600 + minute * 60 + second)
}

fn parse_alg_identifier(content: &[u8]) -> Result<Vec<u8>, String> {
    let mut pos = 0;
    let oid = read_tlv(content, &mut pos, "AlgorithmIdentifier OID")?;
    if oid.tag != 0x06 {
        return Err("AlgorithmIdentifier is missing an OID".into());
    }
    if pos < content.len() {
        let params = read_tlv(content, &mut pos, "AlgorithmIdentifier parameters")?;
        match params.tag {
            0x05 if params.content.is_empty() => {}
            0x06 => {}
            _ => return Err("unsupported AlgorithmIdentifier parameters".into()),
        }
    }
    if pos != content.len() {
        return Err("trailing bytes in AlgorithmIdentifier".into());
    }
    Ok(oid.content.to_vec())
}

#[derive(Default)]
struct ParsedExtensions {
    is_ca: bool,
    has_digital_signature: bool,
    eku: Option<Vec<String>>,
    san_dns: Vec<String>,
    san_ips: Vec<IpAddr>,
}

fn parse_extensions(wrapper_content: &[u8]) -> Result<ParsedExtensions, String> {
    let extensions = read_exact_tlv(wrapper_content, 0x30, "Extensions")?;
    let mut parsed = ParsedExtensions::default();
    let mut pos = 0;
    while pos < extensions.content.len() {
        let ext = read_tlv(extensions.content, &mut pos, "Extension")?;
        if ext.tag != 0x30 {
            return Err("invalid Extension tag".into());
        }
        let mut xpos = 0;
        let oid = read_tlv(ext.content, &mut xpos, "extension OID")?;
        if oid.tag != 0x06 {
            return Err("invalid extension OID tag".into());
        }
        let mut next = read_tlv(ext.content, &mut xpos, "extension value")?;
        if next.tag == 0x01 {
            if next.content.len() != 1 {
                return Err("invalid extension critical boolean".into());
            }
            next = read_tlv(ext.content, &mut xpos, "extnValue")?;
        }
        if next.tag != 0x04 || xpos != ext.content.len() {
            return Err("invalid extension extnValue".into());
        }
        let value = next.content;
        if oid_is(oid.content, OID_BASIC_CONSTRAINTS) {
            let seq = read_exact_tlv(value, 0x30, "BasicConstraints")?;
            let mut p = 0;
            if p < seq.content.len() {
                let ca_bool = read_tlv(seq.content, &mut p, "BasicConstraints cA")?;
                if ca_bool.tag != 0x01 || ca_bool.content.len() != 1 {
                    return Err("invalid BasicConstraints cA boolean".into());
                }
                parsed.is_ca = ca_bool.content[0] != 0;
            }
            if p < seq.content.len() {
                let path_len = read_tlv(seq.content, &mut p, "BasicConstraints pathLen")?;
                if path_len.tag != 0x02 {
                    return Err("invalid BasicConstraints pathLenConstraint".into());
                }
            }
            if p != seq.content.len() {
                return Err("trailing fields in BasicConstraints".into());
            }
        } else if oid_is(oid.content, OID_KEY_USAGE) {
            let bits = read_exact_tlv(value, 0x03, "KeyUsage")?;
            if bits.content.len() >= 2 && bits.content[1] & 0x80 != 0 {
                parsed.has_digital_signature = true;
            }
        } else if oid_is(oid.content, OID_EKU) {
            let seq = read_exact_tlv(value, 0x30, "ExtendedKeyUsage")?;
            let mut p = 0;
            let mut usages = Vec::new();
            while p < seq.content.len() {
                let usage = read_tlv(seq.content, &mut p, "ExtendedKeyUsage OID")?;
                if usage.tag != 0x06 {
                    return Err("invalid ExtendedKeyUsage OID".into());
                }
                usages.push(
                    oid_to_string(usage.content).ok_or_else(|| "invalid EKU OID".to_string())?,
                );
            }
            parsed.eku = Some(usages);
        } else if oid_is(oid.content, OID_SAN) {
            let seq = read_exact_tlv(value, 0x30, "SubjectAltName")?;
            let mut p = 0;
            while p < seq.content.len() {
                let name = read_tlv(seq.content, &mut p, "GeneralName")?;
                match name.tag {
                    0x82 => {
                        let dns = std::str::from_utf8(name.content)
                            .map_err(|_| "invalid SAN dNSName".to_string())?;
                        if dns.is_empty() || dns.len() > 253 {
                            return Err("invalid SAN dNSName length".into());
                        }
                        parsed.san_dns.push(dns.to_ascii_lowercase());
                    }
                    0x87 => match name.content.len() {
                        4 => parsed.san_ips.push(IpAddr::V4(Ipv4Addr::new(
                            name.content[0],
                            name.content[1],
                            name.content[2],
                            name.content[3],
                        ))),
                        16 => {
                            let mut octets = [0u8; 16];
                            octets.copy_from_slice(name.content);
                            parsed.san_ips.push(IpAddr::V6(Ipv6Addr::from(octets)));
                        }
                        _ => return Err("invalid SAN iPAddress length".into()),
                    },
                    _ => {}
                }
            }
        }
    }
    Ok(parsed)
}

fn parse_name_common_name(raw_name: &[u8]) -> Option<String> {
    let name = read_exact_tlv(raw_name, 0x30, "Name").ok()?;
    let mut pos = 0;
    while pos < name.content.len() {
        let rdn = read_tlv(name.content, &mut pos, "RDN").ok()?;
        if rdn.tag != 0x31 {
            return None;
        }
        let mut rpos = 0;
        while rpos < rdn.content.len() {
            let atv = read_tlv(rdn.content, &mut rpos, "AttributeTypeAndValue").ok()?;
            if atv.tag != 0x30 {
                return None;
            }
            let mut apos = 0;
            let oid = read_tlv(atv.content, &mut apos, "attribute OID").ok()?;
            let value = read_tlv(atv.content, &mut apos, "attribute value").ok()?;
            if oid.tag == 0x06
                && oid_is(oid.content, OID_COMMON_NAME)
                && matches!(value.tag, 0x0c | 0x13 | 0x16 | 0x14)
            {
                return std::str::from_utf8(value.content).ok().map(str::to_string);
            }
        }
    }
    None
}

/// Parsed X.509 certificate fields used by ML-DSA chain validation and CMS.
#[derive(Clone, Debug)]
pub struct ParsedMlDsaCertificate {
    pub der: Vec<u8>,
    pub tbs_raw: Vec<u8>,
    pub serial_raw: Vec<u8>,
    pub issuer_raw: Vec<u8>,
    pub subject_raw: Vec<u8>,
    pub not_before: i64,
    pub not_after: i64,
    pub spki_raw: Vec<u8>,
    pub spki_oid: Vec<u8>,
    pub public_key: Vec<u8>,
    pub is_ca: bool,
    pub has_digital_signature: bool,
    pub eku: Option<Vec<String>>,
    pub san_dns: Vec<String>,
    pub san_ips: Vec<IpAddr>,
    pub common_name: Option<String>,
    pub signature_algorithm_oid: Vec<u8>,
    pub tbs_signature_algorithm_oid: Vec<u8>,
    pub signature: Vec<u8>,
}

impl ParsedMlDsaCertificate {
    pub fn is_ml_dsa(&self) -> bool {
        oid_is(&self.spki_oid, ML_DSA_65_OID)
            || oid_is(&self.signature_algorithm_oid, ML_DSA_65_OID)
    }

    pub fn is_current_at(&self, now: i64) -> Result<(), String> {
        if now < self.not_before {
            return Err("certificate is not yet valid".into());
        }
        if now > self.not_after {
            return Err("certificate has expired".into());
        }
        Ok(())
    }
}

/// Parse an X.509 certificate into the fields required by QAXON's ML-DSA
/// chain verifier. Classical certificates are parsed too so mixed chains can
/// be validated.
pub fn parse_certificate(der: &[u8]) -> Result<ParsedMlDsaCertificate, String> {
    let outer = read_exact_tlv(der, 0x30, "X.509 certificate")?;
    let mut pos = 0;
    let tbs = read_tlv(outer.content, &mut pos, "TBSCertificate")?;
    if tbs.tag != 0x30 {
        return Err("invalid TBSCertificate tag".into());
    }
    let outer_alg = read_tlv(outer.content, &mut pos, "signatureAlgorithm")?;
    if outer_alg.tag != 0x30 {
        return Err("invalid certificate signatureAlgorithm tag".into());
    }
    let sig_bits = read_tlv(outer.content, &mut pos, "signatureValue")?;
    if sig_bits.tag != 0x03 || sig_bits.content.is_empty() || sig_bits.content[0] != 0 {
        return Err("invalid certificate signatureValue BIT STRING".into());
    }
    if pos != outer.content.len() {
        return Err("trailing fields in X.509 certificate".into());
    }
    let signature_algorithm_oid = parse_alg_identifier(outer_alg.content)?;
    let signature = sig_bits.content[1..].to_vec();
    if signature.is_empty() {
        return Err("empty certificate signature".into());
    }

    let mut fields = Vec::new();
    let mut tpos = 0;
    while tpos < tbs.content.len() {
        fields.push(read_tlv(tbs.content, &mut tpos, "TBSCertificate field")?);
    }
    let mut idx = 0usize;
    if fields.first().is_some_and(|field| field.tag == 0xa0) {
        idx += 1;
    }
    let serial = *fields
        .get(idx)
        .ok_or_else(|| "TBSCertificate is missing serialNumber".to_string())?;
    if serial.tag != 0x02 {
        return Err("invalid TBSCertificate serialNumber".into());
    }
    idx += 1;
    let tbs_alg = *fields
        .get(idx)
        .ok_or_else(|| "TBSCertificate is missing signature algorithm".to_string())?;
    if tbs_alg.tag != 0x30 {
        return Err("invalid TBSCertificate signature algorithm".into());
    }
    idx += 1;
    let issuer = *fields
        .get(idx)
        .ok_or_else(|| "TBSCertificate is missing issuer".to_string())?;
    if issuer.tag != 0x30 {
        return Err("invalid TBSCertificate issuer".into());
    }
    idx += 1;
    let validity = *fields
        .get(idx)
        .ok_or_else(|| "TBSCertificate is missing validity".to_string())?;
    if validity.tag != 0x30 {
        return Err("invalid TBSCertificate validity".into());
    }
    idx += 1;
    let subject = *fields
        .get(idx)
        .ok_or_else(|| "TBSCertificate is missing subject".to_string())?;
    if subject.tag != 0x30 {
        return Err("invalid TBSCertificate subject".into());
    }
    idx += 1;
    let spki = *fields
        .get(idx)
        .ok_or_else(|| "TBSCertificate is missing subjectPublicKeyInfo".to_string())?;
    if spki.tag != 0x30 {
        return Err("invalid TBSCertificate subjectPublicKeyInfo".into());
    }
    idx += 1;

    let mut vpos = 0;
    let not_before_tlv = read_tlv(validity.content, &mut vpos, "notBefore")?;
    let not_after_tlv = read_tlv(validity.content, &mut vpos, "notAfter")?;
    if vpos != validity.content.len() {
        return Err("trailing fields in certificate validity".into());
    }
    let not_before = parse_asn1_time(&not_before_tlv)?;
    let not_after = parse_asn1_time(&not_after_tlv)?;

    let mut spos = 0;
    let spki_alg = read_tlv(spki.content, &mut spos, "subjectPublicKeyInfo algorithm")?;
    if spki_alg.tag != 0x30 {
        return Err("invalid SPKI algorithm tag".into());
    }
    let spki_oid = parse_alg_identifier(spki_alg.content)?;
    let spki_bits = read_tlv(spki.content, &mut spos, "subjectPublicKey")?;
    if spki_bits.tag != 0x03 || spki_bits.content.is_empty() || spki_bits.content[0] != 0 {
        return Err("invalid subjectPublicKey BIT STRING".into());
    }
    if spos != spki.content.len() {
        return Err("trailing fields in subjectPublicKeyInfo".into());
    }
    let public_key = spki_bits.content[1..].to_vec();

    let mut extensions = ParsedExtensions::default();
    for field in &fields[idx..] {
        match field.tag {
            0x81 | 0x82 => {}
            0xa3 => extensions = parse_extensions(field.content)?,
            other => {
                return Err(format!(
                    "unsupported TBSCertificate optional tag 0x{other:02x}"
                ))
            }
        }
    }

    let tbs_signature_algorithm_oid = parse_alg_identifier(tbs_alg.content)?;
    if tbs_signature_algorithm_oid != signature_algorithm_oid {
        return Err("certificate outer and TBS signature algorithms differ".into());
    }

    Ok(ParsedMlDsaCertificate {
        der: der.to_vec(),
        tbs_raw: tbs.raw.to_vec(),
        serial_raw: serial.raw.to_vec(),
        issuer_raw: issuer.raw.to_vec(),
        subject_raw: subject.raw.to_vec(),
        not_before,
        not_after,
        spki_raw: spki.raw.to_vec(),
        spki_oid,
        public_key,
        is_ca: extensions.is_ca,
        has_digital_signature: extensions.has_digital_signature,
        eku: extensions.eku,
        san_dns: extensions.san_dns,
        san_ips: extensions.san_ips,
        common_name: parse_name_common_name(subject.raw),
        signature_algorithm_oid,
        tbs_signature_algorithm_oid,
        signature,
    })
}

/// Return true when a DER certificate carries an ML-DSA public key or
/// signature.
pub fn is_ml_dsa_certificate(der: &[u8]) -> bool {
    parse_certificate(der).is_ok_and(|cert| cert.is_ml_dsa())
}

/// Return the certificate Common Name using the DER parser (also works for
/// ML-DSA certificates that OpenSSL cannot parse).
pub fn certificate_common_name_der(der: &[u8]) -> Option<String> {
    parse_certificate(der)
        .ok()
        .and_then(|cert| cert.common_name)
}

/// Check certificate validity with the DER parser (works for ML-DSA certs).
pub fn certificate_current(der: &[u8]) -> Result<(), String> {
    let cert = parse_certificate(der)?;
    cert.is_current_at(now_unix())
}

fn verify_classical_certificate_signature(
    issuer_der: &[u8],
    signature_algorithm_oid: &[u8],
    tbs_raw: &[u8],
    signature: &[u8],
) -> Result<(), String> {
    let issuer = openssl::x509::X509::from_der(issuer_der)
        .map_err(|error| format!("parse issuer certificate for classical signature: {error}"))?;
    let public = issuer
        .public_key()
        .map_err(|error| format!("read issuer public key: {error}"))?;
    if oid_is(signature_algorithm_oid, OID_ED25519) {
        let mut verifier = Verifier::new_without_digest(&public)
            .map_err(|error| format!("create Ed25519 verifier: {error}"))?;
        let ok = verifier
            .verify_oneshot(signature, tbs_raw)
            .map_err(|error| format!("verify Ed25519 certificate signature: {error}"))?;
        return if ok {
            Ok(())
        } else {
            Err("certificate Ed25519 signature does not verify".into())
        };
    }
    let digest = if oid_is(signature_algorithm_oid, OID_ECDSA_SHA256)
        || oid_is(signature_algorithm_oid, OID_RSA_SHA256)
    {
        MessageDigest::sha256()
    } else if oid_is(signature_algorithm_oid, OID_ECDSA_SHA384)
        || oid_is(signature_algorithm_oid, OID_RSA_SHA384)
    {
        MessageDigest::sha384()
    } else if oid_is(signature_algorithm_oid, OID_ECDSA_SHA512)
        || oid_is(signature_algorithm_oid, OID_RSA_SHA512)
    {
        MessageDigest::sha512()
    } else {
        return Err("unsupported classical certificate signature algorithm".into());
    };
    let mut verifier = Verifier::new(digest, &public)
        .map_err(|error| format!("create certificate signature verifier: {error}"))?;
    verifier
        .update(tbs_raw)
        .map_err(|error| format!("update certificate signature verifier: {error}"))?;
    let ok = verifier
        .verify(signature)
        .map_err(|error| format!("verify certificate signature: {error}"))?;
    if ok {
        Ok(())
    } else {
        Err("certificate signature does not verify".into())
    }
}

fn verify_signed_by(
    child: &ParsedMlDsaCertificate,
    issuer: &ParsedMlDsaCertificate,
) -> Result<(), String> {
    if oid_is(&child.signature_algorithm_oid, ML_DSA_65_OID) {
        if !oid_is(&issuer.spki_oid, ML_DSA_65_OID) {
            return Err("ML-DSA certificate is not issued by an ML-DSA key".into());
        }
        return verify_ml_dsa_65(&issuer.public_key, &child.tbs_raw, &child.signature);
    }
    verify_classical_certificate_signature(
        &issuer.der,
        &child.signature_algorithm_oid,
        &child.tbs_raw,
        &child.signature,
    )
}

fn dns_name_matches(pattern: &str, expected: &str) -> bool {
    let pattern = pattern.to_ascii_lowercase();
    let expected = expected.to_ascii_lowercase();
    if let Some(suffix) = pattern.strip_prefix("*.") {
        if suffix.is_empty() || suffix.contains('*') {
            return false;
        }
        // Wildcard matches exactly one leading label.
        if let Some((label, rest)) = expected.split_once('.') {
            return !label.is_empty() && rest == suffix;
        }
        return false;
    }
    pattern == expected
}

fn verify_leaf_constraints(
    leaf: &ParsedMlDsaCertificate,
    issuer: &ParsedMlDsaCertificate,
    now: i64,
) -> Result<(), String> {
    leaf.is_current_at(now)?;
    issuer.is_current_at(now)?;
    if leaf.is_ca {
        return Err("leaf certificate must not be a CA".into());
    }
    if !oid_is(&leaf.spki_oid, ML_DSA_65_OID) {
        // The ML-DSA TLS path expects an ML-DSA leaf key for CertificateVerify.
        if !oid_is(&leaf.signature_algorithm_oid, ML_DSA_65_OID) {
            return Err("certificate is not an ML-DSA certificate".into());
        }
    }
    if !leaf.has_digital_signature {
        return Err("leaf certificate KeyUsage lacks digitalSignature".into());
    }
    Ok(())
}

fn verify_chain_inner(
    leaf_der: &[u8],
    intermediates: &[Vec<u8>],
    roots: &[Vec<u8>],
    now: i64,
) -> Result<(ParsedMlDsaCertificate, ParsedMlDsaCertificate), String> {
    let leaf = parse_certificate(leaf_der)?;
    let mut candidates: Vec<ParsedMlDsaCertificate> = Vec::new();
    for der in intermediates {
        candidates.push(parse_certificate(der)?);
    }
    for der in roots {
        candidates.push(parse_certificate(der)?);
    }
    let mut current = leaf.clone();
    let mut leaf_issuer: Option<ParsedMlDsaCertificate> = None;
    let mut visited: Vec<Vec<u8>> = vec![current.der.clone()];
    for depth in 0..MAX_CERT_CHAIN_DEPTH {
        current.is_current_at(now)?;
        if roots
            .iter()
            .any(|root| root.as_slice() == current.der.as_slice())
        {
            if depth == 0 {
                return Err("leaf certificate is directly a trust anchor".into());
            }
            if !current.is_ca {
                return Err("trust anchor is not a CA certificate".into());
            }
            // A self-issued trust anchor must present a valid self-signature.
            // Pinned cross-signed roots (issuer != subject) are accepted as
            // explicit trust anchors without chasing their external issuer.
            if current.issuer_raw == current.subject_raw {
                verify_signed_by(&current, &current).map_err(|error| {
                    format!("self-signed trust anchor signature is invalid: {error}")
                })?;
            }
            return Ok((leaf, leaf_issuer.unwrap_or_else(|| current.clone())));
        }
        if !current.is_ca && depth > 0 {
            return Err("non-CA certificate appears in chain".into());
        }
        let issuer_index = candidates.iter().position(|candidate| {
            candidate.subject_raw == current.issuer_raw
                && candidate.is_ca
                && verify_signed_by(&current, candidate).is_ok()
        });
        let issuer = issuer_index
            .and_then(|index| candidates.get(index).cloned())
            .ok_or_else(|| {
                format!("no trusted CA certificate issued the certificate at depth {depth}")
            })?;
        if visited.iter().any(|der| der == &issuer.der) {
            return Err("certificate chain loop detected".into());
        }
        if depth == 0 {
            leaf_issuer = Some(issuer.clone());
        }
        visited.push(issuer.der.clone());
        current = issuer;
    }
    Err("certificate chain exceeds maximum depth".into())
}

/// Verify an ML-DSA (or mixed-chain) server certificate against configured
/// trust anchors and expected DNS/IP identity.
pub fn verify_ml_dsa_server_chain(
    leaf_der: &[u8],
    intermediates: &[Vec<u8>],
    roots: &[Vec<u8>],
    expected_name: &str,
    now: i64,
    allow_cn_fallback: bool,
) -> Result<(), String> {
    let (leaf, issuer) = verify_chain_inner(leaf_der, intermediates, roots, now)?;
    verify_leaf_constraints(&leaf, &issuer, now)?;
    let usages = leaf
        .eku
        .as_ref()
        .ok_or_else(|| "server certificate is missing ExtendedKeyUsage".to_string())?;
    if !usages.iter().any(|usage| usage == OID_SERVER_AUTH) {
        return Err("server certificate EKU lacks serverAuth".into());
    }
    if let Ok(ip) = expected_name.parse::<IpAddr>() {
        if !leaf.san_ips.contains(&ip) {
            return Err(format!(
                "server certificate SAN IPs {:?} do not include '{ip}'",
                leaf.san_ips
            ));
        }
    } else {
        let matched = leaf
            .san_dns
            .iter()
            .any(|pattern| dns_name_matches(pattern, expected_name));
        if !matched {
            let cn_fallback = allow_cn_fallback
                && leaf.common_name.as_deref().is_some_and(|cn| {
                    cn.starts_with('/') && (cn == expected_name || expected_name == "/")
                });
            if !cn_fallback {
                return Err(format!(
                    "server certificate SAN DNS names {:?} do not include '{expected_name}'",
                    leaf.san_dns
                ));
            }
        }
    }
    Ok(())
}

/// Verify an ML-DSA (or mixed-chain) client certificate against trust anchors.
pub fn verify_ml_dsa_client_chain(
    leaf_der: &[u8],
    intermediates: &[Vec<u8>],
    roots: &[Vec<u8>],
    now: i64,
) -> Result<(), String> {
    let (leaf, issuer) = verify_chain_inner(leaf_der, intermediates, roots, now)?;
    verify_leaf_constraints(&leaf, &issuer, now)?;
    let usages = leaf
        .eku
        .as_ref()
        .ok_or_else(|| "client certificate is missing ExtendedKeyUsage".to_string())?;
    if !usages.iter().any(|usage| usage == OID_CLIENT_AUTH) {
        return Err("client certificate EKU lacks clientAuth".into());
    }
    Ok(())
}

fn build_name_common_name(common_name: &str) -> Result<Vec<u8>, String> {
    if common_name.is_empty()
        || common_name.len() > 255
        || common_name.chars().any(|c| c.is_control())
    {
        return Err("invalid ML-DSA certificate Common Name".into());
    }
    let oid = encode_oid(OID_COMMON_NAME)?;
    let value = tlv(0x0c, common_name.as_bytes());
    let atv = sequence(&[&oid, &value]);
    let rdn = tlv(0x31, &atv);
    Ok(sequence(&[&rdn]))
}

fn ml_dsa_spki_der(public_key: &[u8]) -> Result<Vec<u8>, String> {
    if public_key.is_empty() {
        return Err("ML-DSA public key is empty".into());
    }
    let alg = ml_dsa_alg_identifier();
    let mut bits = Vec::with_capacity(1 + public_key.len());
    bits.push(0);
    bits.extend_from_slice(public_key);
    Ok(sequence(&[&alg, &tlv(0x03, &bits)]))
}

fn build_extension(oid: &str, critical: bool, value_der: &[u8]) -> Result<Vec<u8>, String> {
    let oid = encode_oid(oid)?;
    let value = tlv(0x04, value_der);
    if critical {
        Ok(sequence(&[&oid, &tlv(0x01, &[0xff]), &value]))
    } else {
        Ok(sequence(&[&oid, &value]))
    }
}

fn build_extensions(parts: &[Vec<u8>]) -> Vec<u8> {
    let refs: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
    let seq = sequence(&refs);
    tlv(0xa3, &seq)
}

fn next_serial() -> Vec<u8> {
    let counter = NEXT_SERIAL.fetch_add(1, Ordering::Relaxed);
    let seed = (now_unix().max(0) as u64) & 0x0000_007f_ffff_ffff;
    let value = ((counter & 0xffff) << 48) | (seed << 16) | (counter & 0xffff);
    encode_integer_u64(value.max(1))
}

fn build_certificate(
    issuer_signer: &PqSigner,
    subject_public_key: &[u8],
    issuer_name: &[u8],
    subject_name: &[u8],
    not_before: i64,
    not_after: i64,
    extensions: &[Vec<u8>],
) -> Result<Vec<u8>, String> {
    if not_after <= not_before {
        return Err("ML-DSA certificate notAfter must be after notBefore".into());
    }
    let version = tlv(0xa0, &encode_integer_u64(2));
    let serial = next_serial();
    let sig_alg = ml_dsa_alg_identifier();
    let validity = sequence(&[
        &encode_asn1_time(not_before)?,
        &encode_asn1_time(not_after)?,
    ]);
    let spki = ml_dsa_spki_der(subject_public_key)?;
    let extensions = build_extensions(extensions);
    let tbs = sequence(&[
        &version,
        &serial,
        &sig_alg,
        issuer_name,
        &validity,
        subject_name,
        &spki,
        &extensions,
    ]);
    let signature = issuer_signer.sign(&tbs)?;
    let mut sig_bits = Vec::with_capacity(1 + signature.len());
    sig_bits.push(0);
    sig_bits.extend_from_slice(&signature);
    Ok(sequence(&[&tbs, &sig_alg, &tlv(0x03, &sig_bits)]))
}

/// Build an ML-DSA-65 self-signed CA certificate.
pub fn generate_ml_dsa_ca(
    signer: &PqSigner,
    common_name: &str,
    not_before: i64,
    not_after: i64,
) -> Result<Vec<u8>, String> {
    let name = build_name_common_name(common_name)?;
    let basic_constraints = sequence(&[&tlv(0x01, &[0xff])]);
    // keyCertSign (bit 5) + cRLSign (bit 6): 0b0000_0110, 1 unused bit.
    let key_usage = tlv(0x03, &[1, 0x06]);
    let extensions = vec![
        build_extension(OID_BASIC_CONSTRAINTS, true, &basic_constraints)?,
        build_extension(OID_KEY_USAGE, true, &key_usage)?,
    ];
    let cert = build_certificate(
        signer,
        signer.public_key(),
        &name,
        &name,
        not_before,
        not_after,
        &extensions,
    )?;
    let parsed = parse_certificate(&cert)?;
    verify_signed_by(&parsed, &parsed)?;
    Ok(cert)
}

/// Build an ML-DSA-65 leaf certificate signed by `ca_signer`/`ca_cert_der`.
#[allow(clippy::too_many_arguments)]
pub fn generate_ml_dsa_leaf(
    ca_signer: &PqSigner,
    ca_cert_der: &[u8],
    leaf_signer: &PqSigner,
    common_name: &str,
    san_dns: &[&str],
    san_ips: &[&str],
    not_before: i64,
    not_after: i64,
) -> Result<Vec<u8>, String> {
    generate_ml_dsa_leaf_for_public_key(
        ca_signer,
        ca_cert_der,
        leaf_signer.public_key(),
        common_name,
        san_dns,
        san_ips,
        not_before,
        not_after,
    )
}

/// Build an ML-DSA-65 leaf certificate for an externally supplied raw ML-DSA
/// public key (for example, the public key parsed from a PKCS#10 CSR).
#[allow(clippy::too_many_arguments)]
pub fn generate_ml_dsa_leaf_for_public_key(
    ca_signer: &PqSigner,
    ca_cert_der: &[u8],
    subject_public_key: &[u8],
    common_name: &str,
    san_dns: &[&str],
    san_ips: &[&str],
    not_before: i64,
    not_after: i64,
) -> Result<Vec<u8>, String> {
    let ca = parse_certificate(ca_cert_der)?;
    if !ca.is_ca {
        return Err("issuer certificate is not a CA".into());
    }
    if !oid_is(&ca.spki_oid, ML_DSA_65_OID) || ca.public_key != ca_signer.public_key() {
        return Err("ca_signer does not match the CA certificate public key".into());
    }
    let subject = build_name_common_name(common_name)?;
    let basic_constraints = sequence(&[]);
    // digitalSignature (bit 0): 0b1000_0000, 7 unused bits.
    let key_usage = tlv(0x03, &[7, 0x80]);
    let server_auth_oid = encode_oid(OID_SERVER_AUTH)?;
    let client_auth_oid = encode_oid(OID_CLIENT_AUTH)?;
    let eku = sequence(&[&server_auth_oid, &client_auth_oid]);
    let mut extensions = vec![
        build_extension(OID_BASIC_CONSTRAINTS, true, &basic_constraints)?,
        build_extension(OID_KEY_USAGE, true, &key_usage)?,
        build_extension(OID_EKU, false, &eku)?,
    ];
    if !san_dns.is_empty() || !san_ips.is_empty() {
        let mut names = Vec::new();
        for dns in san_dns {
            if dns.is_empty() || dns.len() > 253 || dns.contains('\0') {
                return Err(format!("invalid ML-DSA SAN DNS name '{dns}'"));
            }
            names.push(tlv(0x82, dns.as_bytes()));
        }
        for ip in san_ips {
            let parsed: IpAddr = ip
                .parse()
                .map_err(|_| format!("invalid ML-DSA SAN IP address '{ip}'"))?;
            let bytes = match parsed {
                IpAddr::V4(v4) => v4.octets().to_vec(),
                IpAddr::V6(v6) => v6.octets().to_vec(),
            };
            names.push(tlv(0x87, &bytes));
        }
        let refs: Vec<&[u8]> = names.iter().map(Vec::as_slice).collect();
        let san = sequence(&refs);
        extensions.push(build_extension(OID_SAN, false, &san)?);
    }
    let cert = build_certificate(
        ca_signer,
        subject_public_key,
        &ca.subject_raw,
        &subject,
        not_before,
        not_after,
        &extensions,
    )?;
    // Validate the generated leaf signature and constraints before returning.
    let parsed = parse_certificate(&cert)?;
    verify_signed_by(&parsed, &ca)?;
    Ok(cert)
}

/// PEM-encode a DER certificate (or other DER object) with standard 64-column
/// base64 lines.
pub fn der_to_pem(der: &[u8], label: &str) -> String {
    let encoded = base64::engine::general_purpose::STANDARD.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in encoded.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).expect("base64 ASCII"));
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

/// Verify a TLS 1.3 CertificateVerify ML-DSA signature over `message` using
/// the certificate's ML-DSA public key.
pub fn verify_tls13_ml_dsa_signature(
    cert_der: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), String> {
    let cert = parse_certificate(cert_der)?;
    if !oid_is(&cert.spki_oid, ML_DSA_65_OID) {
        return Err("certificate does not carry an ML-DSA-65 public key".into());
    }
    verify_ml_dsa_65(&cert.public_key, message, signature)
}

struct MlDsaSignerInstance {
    signer: Arc<PqSigner>,
}

impl fmt::Debug for MlDsaSignerInstance {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlDsaSignerInstance").finish()
    }
}

impl Signer for MlDsaSignerInstance {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        self.signer.sign(message).map_err(rustls::Error::General)
    }

    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ML_DSA_65
    }
}

/// rustls `SigningKey` backed by an ML-DSA-65 key.
pub struct MlDsaTlsSigner {
    signer: Arc<PqSigner>,
    spki: SubjectPublicKeyInfoDer<'static>,
}

impl fmt::Debug for MlDsaTlsSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlDsaTlsSigner")
            .field("scheme", &SignatureScheme::ML_DSA_65)
            .finish()
    }
}

impl SigningKey for MlDsaTlsSigner {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        offered.contains(&SignatureScheme::ML_DSA_65).then(|| {
            Box::new(MlDsaSignerInstance {
                signer: self.signer.clone(),
            }) as Box<dyn Signer>
        })
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        Some(self.spki.clone())
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::Unknown(0)
    }
}

fn read_pq_tls_key_file(path: &Path) -> Result<Vec<u8>, String> {
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|error| format!("open ML-DSA TLS key {}: {error}", path.display()))?;
    let metadata = file
        .metadata()
        .map_err(|error| format!("stat ML-DSA TLS key {}: {error}", path.display()))?;
    if !metadata.file_type().is_file() {
        return Err(format!(
            "ML-DSA TLS key {} is not a regular file",
            path.display()
        ));
    }
    let euid = unsafe { libc::geteuid() };
    if metadata.uid() != euid && euid != 0 {
        return Err(format!(
            "ML-DSA TLS key {} is not owned by the current user",
            path.display()
        ));
    }
    let mode = metadata.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(format!(
            "ML-DSA TLS key {} has permissions {mode:04o}; restrict it to 0600",
            path.display()
        ));
    }
    use std::io::Read;
    let mut bytes = Vec::new();
    file.by_ref()
        .take((1024 * 1024 + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|error| format!("read ML-DSA TLS key {}: {error}", path.display()))?;
    if bytes.is_empty() || bytes.len() > 1024 * 1024 {
        return Err("ML-DSA TLS key is empty or too large".into());
    }
    Ok(bytes)
}

/// Load an ML-DSA TLS signing key from `QAXON_TLS_PQ_KEY_FILE` (falling back
/// to `QAXON_PQ_SIGNING_KEY_FILE`) and bind it to the certificate public key.
pub fn load_ml_dsa_tls_signer(
    cert_der: &[u8],
    certificate_path: &str,
) -> Result<(Arc<dyn SigningKey>, SignatureScheme), String> {
    let cert = parse_certificate(cert_der)
        .map_err(|error| format!("parse ML-DSA certificate {certificate_path}: {error}"))?;
    if !oid_is(&cert.spki_oid, ML_DSA_65_OID) {
        return Err(format!(
            "certificate {certificate_path} does not carry an ML-DSA-65 public key"
        ));
    }
    cert.is_current_at(now_unix())
        .map_err(|error| format!("ML-DSA certificate {certificate_path} is invalid: {error}"))?;
    let key_path = env_nonempty("QAXON_TLS_PQ_KEY_FILE")
        .or_else(|| env_nonempty("QAXON_PQ_SIGNING_KEY_FILE"))
        .ok_or_else(|| {
            "ML-DSA TLS signing requires QAXON_TLS_PQ_KEY_FILE (or QAXON_PQ_SIGNING_KEY_FILE)"
                .to_string()
        })?;
    let key_path = Path::new(&key_path);
    // Enforce file checks before handing the PKCS#8 bytes to PqSigner.
    let bytes = read_pq_tls_key_file(key_path)?;
    let signer = if bytes.starts_with(b"-----BEGIN") {
        PqSigner::from_pkcs8(&decode_pem_pkcs8(&bytes)?)?
    } else {
        PqSigner::from_pkcs8(&bytes)?
    };
    if signer.public_key() != cert.public_key.as_slice() {
        return Err(format!(
            "ML-DSA TLS key {} does not match certificate {certificate_path}",
            key_path.display()
        ));
    }
    let test = b"QAXON-MLDSA-TLS-SELFTEST-v1";
    let signature = signer.sign(test)?;
    verify_ml_dsa_65(signer.public_key(), test, &signature)
        .map_err(|error| format!("ML-DSA TLS signer self-test failed: {error}"))?;
    let spki = SubjectPublicKeyInfoDer::from(cert.spki_raw.clone()).into_owned();
    Ok((
        Arc::new(MlDsaTlsSigner {
            signer: Arc::new(signer),
            spki,
        }),
        SignatureScheme::ML_DSA_65,
    ))
}

fn decode_pem_pkcs8(bytes: &[u8]) -> Result<Vec<u8>, String> {
    let text = std::str::from_utf8(bytes).map_err(|_| "ML-DSA key PEM is not UTF-8")?;
    let mut b64 = String::new();
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with("-----") {
            continue;
        }
        b64.push_str(line);
    }
    base64::engine::general_purpose::STANDARD
        .decode(b64.as_bytes())
        .map_err(|error| format!("decode ML-DSA key PEM: {error}"))
}

fn canonicalize_crlf(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + 64);
    let mut previous = 0u8;
    for &byte in data {
        if byte == b'\n' && previous != b'\r' {
            out.push(b'\r');
        }
        out.push(byte);
        previous = byte;
    }
    out
}

/// Encode a standard CMS SignedData structure (RFC 5652) with an ML-DSA-65
/// signature over signed attributes.
pub fn encode_ml_dsa_cms_signed_data(
    signer_cert_der: &[u8],
    signer: &PqSigner,
    content: &[u8],
) -> Result<Vec<u8>, String> {
    let cert = parse_certificate(signer_cert_der)?;
    if !oid_is(&cert.spki_oid, ML_DSA_65_OID) {
        return Err("CMS ML-DSA signer certificate has no ML-DSA public key".into());
    }
    if cert.public_key != signer.public_key() {
        return Err("CMS ML-DSA signer key does not match signer certificate".into());
    }
    let digest = hash(MessageDigest::sha256(), content)
        .map_err(|error| format!("hash CMS content: {error}"))?;
    let content_octet = tlv(0x04, content);
    let encap = sequence(&[&encode_oid(OID_DATA)?, &tlv(0xa0, &content_octet)]);
    let sha256_alg = sha256_alg_identifier();
    let digest_set = tlv(0x31, &sha256_alg);
    let certs = tlv(0xa0, signer_cert_der);
    let attr_content_type = sequence(&[
        &encode_oid(OID_CONTENT_TYPE)?,
        &tlv(0x31, &encode_oid(OID_DATA)?),
    ]);
    let attr_message_digest = sequence(&[
        &encode_oid(OID_MESSAGE_DIGEST)?,
        &tlv(0x31, &tlv(0x04, digest.as_ref())),
    ]);
    let mut attrs_content = Vec::new();
    attrs_content.extend_from_slice(&attr_content_type);
    attrs_content.extend_from_slice(&attr_message_digest);
    let signed_attrs_set = tlv(0x31, &attrs_content);
    let signature = signer.sign(&signed_attrs_set)?;
    let signer_info = sequence(&[
        &encode_integer_u64(1),
        &sequence(&[&cert.issuer_raw, &cert.serial_raw]),
        &sha256_alg,
        &tlv(0xa0, &attrs_content),
        &ml_dsa_alg_identifier(),
        &tlv(0x04, &signature),
    ]);
    let signer_infos = tlv(0x31, &signer_info);
    let signed_data = sequence(&[
        &encode_integer_u64(1),
        &digest_set,
        &encap,
        &certs,
        &signer_infos,
    ]);
    Ok(sequence(&[
        &encode_oid(OID_SIGNED_DATA)?,
        &tlv(0xa0, &signed_data),
    ]))
}

struct ParsedCmsSignerInfo {
    issuer_raw: Vec<u8>,
    serial_raw: Vec<u8>,
    digest_algorithm_oid: Vec<u8>,
    signed_attrs_content: Vec<u8>,
    signature_algorithm_oid: Vec<u8>,
    signature: Vec<u8>,
}

fn parse_signer_info(content: &[u8]) -> Result<ParsedCmsSignerInfo, String> {
    let mut pos = 0;
    let version = read_tlv(content, &mut pos, "SignerInfo version")?;
    if version.tag != 0x02 || version.content != [1] {
        return Err("unsupported CMS SignerInfo version".into());
    }
    let sid = read_tlv(content, &mut pos, "SignerInfo sid")?;
    if sid.tag != 0x30 {
        return Err("invalid CMS SignerInfo sid".into());
    }
    let mut spos = 0;
    let issuer = read_tlv(sid.content, &mut spos, "SignerInfo issuer")?;
    if issuer.tag != 0x30 {
        return Err("invalid CMS SignerInfo issuer".into());
    }
    let serial = read_tlv(sid.content, &mut spos, "SignerInfo serial")?;
    if serial.tag != 0x02 || spos != sid.content.len() {
        return Err("invalid CMS SignerInfo issuerAndSerialNumber".into());
    }
    let digest_alg = read_tlv(content, &mut pos, "SignerInfo digestAlgorithm")?;
    if digest_alg.tag != 0x30 {
        return Err("invalid CMS SignerInfo digestAlgorithm".into());
    }
    let digest_algorithm_oid = parse_alg_identifier(digest_alg.content)?;
    let signed_attrs = read_tlv(content, &mut pos, "SignerInfo signedAttrs")?;
    if signed_attrs.tag != 0xa0 {
        return Err("CMS SignerInfo is missing signedAttrs".into());
    }
    let sig_alg = read_tlv(content, &mut pos, "SignerInfo signatureAlgorithm")?;
    if sig_alg.tag != 0x30 {
        return Err("invalid CMS SignerInfo signatureAlgorithm".into());
    }
    let signature_algorithm_oid = parse_alg_identifier(sig_alg.content)?;
    let signature = read_tlv(content, &mut pos, "SignerInfo signature")?;
    if signature.tag != 0x04 || pos != content.len() {
        return Err("invalid CMS SignerInfo signature".into());
    }
    Ok(ParsedCmsSignerInfo {
        issuer_raw: issuer.raw.to_vec(),
        serial_raw: serial.raw.to_vec(),
        digest_algorithm_oid,
        signed_attrs_content: signed_attrs.content.to_vec(),
        signature_algorithm_oid,
        signature: signature.content.to_vec(),
    })
}

fn parse_signed_attributes(content: &[u8], content_digest: &[u8]) -> Result<(), String> {
    let mut pos = 0;
    let mut saw_content_type = false;
    let mut saw_digest = false;
    while pos < content.len() {
        let attr = read_tlv(content, &mut pos, "CMS Attribute")?;
        if attr.tag != 0x30 {
            return Err("invalid CMS Attribute tag".into());
        }
        let mut apos = 0;
        let oid = read_tlv(attr.content, &mut apos, "Attribute OID")?;
        if oid.tag != 0x06 {
            return Err("invalid CMS Attribute OID".into());
        }
        let values = read_tlv(attr.content, &mut apos, "Attribute values")?;
        if values.tag != 0x31 || apos != attr.content.len() {
            return Err("invalid CMS Attribute values SET".into());
        }
        if oid_is(oid.content, OID_CONTENT_TYPE) {
            let mut vpos = 0;
            let value = read_tlv(values.content, &mut vpos, "contentType value")?;
            if value.tag != 0x06 || vpos != values.content.len() || !oid_is(value.content, OID_DATA)
            {
                return Err("CMS signedAttribute contentType is not id-data".into());
            }
            if saw_content_type {
                return Err("duplicate CMS contentType signedAttribute".into());
            }
            saw_content_type = true;
        } else if oid_is(oid.content, OID_MESSAGE_DIGEST) {
            let mut vpos = 0;
            let value = read_tlv(values.content, &mut vpos, "messageDigest value")?;
            if value.tag != 0x04 || vpos != values.content.len() || value.content != content_digest
            {
                return Err("CMS signedAttribute messageDigest mismatch".into());
            }
            if saw_digest {
                return Err("duplicate CMS messageDigest signedAttribute".into());
            }
            saw_digest = true;
        }
    }
    if !saw_content_type || !saw_digest {
        return Err("CMS signedAttrs must include contentType and messageDigest".into());
    }
    Ok(())
}

/// Verify a standard CMS SignedData structure signed with ML-DSA-65.
/// Returns `Ok(())` when `content` matches the signed encapsulated/provided
/// content and the single signer certificate is in `allowed_signer_certs`.
pub fn verify_ml_dsa_cms_signed_data(
    cms_der: &[u8],
    content: &[u8],
    allowed_signer_certs: &[Vec<u8>],
) -> Result<(), String> {
    if cms_der.is_empty() || cms_der.len() > MAX_CMS_BYTES {
        return Err("CMS SignedData is empty or too large".into());
    }
    let outer = read_exact_tlv(cms_der, 0x30, "CMS ContentInfo")?;
    let mut pos = 0;
    let content_type = read_tlv(outer.content, &mut pos, "ContentInfo contentType")?;
    if content_type.tag != 0x06 || !oid_is(content_type.content, OID_SIGNED_DATA) {
        return Err("CMS ContentInfo is not SignedData".into());
    }
    let wrapper = read_tlv(outer.content, &mut pos, "ContentInfo content")?;
    if wrapper.tag != 0xa0 || pos != outer.content.len() {
        return Err("invalid CMS ContentInfo content wrapper".into());
    }
    let signed_data = read_exact_tlv(wrapper.content, 0x30, "SignedData")?;
    let mut sdp = 0;
    let version = read_tlv(signed_data.content, &mut sdp, "SignedData version")?;
    if version.tag != 0x02 || (version.content != [1] && version.content != [3]) {
        return Err("unsupported CMS SignedData version".into());
    }
    let digest_algs = read_tlv(signed_data.content, &mut sdp, "SignedData digestAlgorithms")?;
    if digest_algs.tag != 0x31 {
        return Err("invalid CMS digestAlgorithms SET".into());
    }
    let mut dap = 0;
    let mut has_sha256 = false;
    while dap < digest_algs.content.len() {
        let alg = read_tlv(digest_algs.content, &mut dap, "digestAlgorithm")?;
        if alg.tag != 0x30 {
            return Err("invalid CMS digestAlgorithm".into());
        }
        if oid_is(&parse_alg_identifier(alg.content)?, OID_SHA256) {
            has_sha256 = true;
        }
    }
    if !has_sha256 {
        return Err("CMS SignedData does not advertise SHA-256".into());
    }
    let encap = read_tlv(signed_data.content, &mut sdp, "encapContentInfo")?;
    if encap.tag != 0x30 {
        return Err("invalid CMS encapContentInfo".into());
    }
    let mut ep = 0;
    let etype = read_tlv(encap.content, &mut ep, "eContentType")?;
    if etype.tag != 0x06 || !oid_is(etype.content, OID_DATA) {
        return Err("CMS encapContentType is not id-data".into());
    }
    let mut embedded_content: Option<Vec<u8>> = None;
    if ep < encap.content.len() {
        let ec = read_tlv(encap.content, &mut ep, "eContent")?;
        if ec.tag != 0xa0 {
            return Err("invalid CMS eContent wrapper".into());
        }
        let inner = read_exact_tlv(ec.content, 0x04, "eContent OCTET STRING")?;
        embedded_content = Some(inner.content.to_vec());
    }
    if ep != encap.content.len() {
        return Err("trailing fields in CMS encapContentInfo".into());
    }
    if let Some(embedded) = embedded_content.as_deref() {
        if embedded != content {
            return Err("CMS encapsulated content does not match the signed document".into());
        }
    }
    let mut certs: Vec<Vec<u8>> = Vec::new();
    if sdp < signed_data.content.len() && signed_data.content[sdp] == 0xa0 {
        let cert_wrapper = read_tlv(signed_data.content, &mut sdp, "SignedData certificates")?;
        let mut cp = 0;
        while cp < cert_wrapper.content.len() {
            let cert = read_tlv(cert_wrapper.content, &mut cp, "CMS certificate")?;
            if cert.tag != 0x30 {
                return Err("unsupported CMS CertificateChoices entry".into());
            }
            certs.push(cert.raw.to_vec());
        }
    }
    if sdp < signed_data.content.len() && signed_data.content[sdp] == 0xa1 {
        let _ = read_tlv(signed_data.content, &mut sdp, "SignedData crls")?;
    }
    let signer_infos = read_tlv(signed_data.content, &mut sdp, "signerInfos")?;
    if signer_infos.tag != 0x31 || sdp != signed_data.content.len() {
        return Err("invalid CMS signerInfos SET".into());
    }
    let mut signers = Vec::new();
    let mut sip = 0;
    while sip < signer_infos.content.len() {
        let info = read_tlv(signer_infos.content, &mut sip, "SignerInfo")?;
        if info.tag != 0x30 {
            return Err("invalid CMS SignerInfo tag".into());
        }
        signers.push(parse_signer_info(info.content)?);
    }
    if signers.len() != 1 {
        return Err(format!(
            "CMS SignedData must have exactly one signer (found {})",
            signers.len()
        ));
    }
    let signer_info = signers.remove(0);
    if !oid_is(&signer_info.digest_algorithm_oid, OID_SHA256) {
        return Err("CMS SignerInfo digestAlgorithm is not SHA-256".into());
    }
    if !oid_is(&signer_info.signature_algorithm_oid, ML_DSA_65_OID) {
        return Err("CMS SignerInfo signatureAlgorithm is not ML-DSA-65".into());
    }
    let signer_cert_der = certs
        .iter()
        .find(|cert_der| {
            parse_certificate(cert_der).is_ok_and(|cert| {
                cert.issuer_raw == signer_info.issuer_raw
                    && cert.serial_raw == signer_info.serial_raw
            })
        })
        .ok_or_else(|| "CMS SignerInfo certificate is not embedded in SignedData".to_string())?;
    if !allowed_signer_certs
        .iter()
        .any(|allowed| allowed.as_slice() == signer_cert_der.as_slice())
    {
        return Err("CMS ML-DSA signer certificate is not trusted".into());
    }
    let signer_cert = parse_certificate(signer_cert_der)?;
    signer_cert.is_current_at(now_unix())?;
    if !oid_is(&signer_cert.spki_oid, ML_DSA_65_OID) {
        return Err("CMS ML-DSA signer certificate has no ML-DSA public key".into());
    }
    let digest = hash(MessageDigest::sha256(), content)
        .map_err(|error| format!("hash CMS signed content: {error}"))?;
    parse_signed_attributes(&signer_info.signed_attrs_content, digest.as_ref())?;
    let signed_attrs_set = tlv(0x31, &signer_info.signed_attrs_content);
    verify_ml_dsa_65(
        &signer_cert.public_key,
        &signed_attrs_set,
        &signer_info.signature,
    )
}

/// Build an S/MIME clear-signed multipart message containing an ML-DSA CMS
/// SignedData signature (SROS2 `permissions.p7s`/`governance.p7s` shape).
pub fn encode_ml_dsa_smime_clear_signed(
    content: &[u8],
    signer_cert_der: &[u8],
    signer: &PqSigner,
) -> Result<Vec<u8>, String> {
    let canonical = canonicalize_crlf(content);
    let cms = encode_ml_dsa_cms_signed_data(signer_cert_der, signer, &canonical)?;
    let boundary = format!(
        "qaxon-mldsa-{}-{}",
        std::process::id(),
        NEXT_SMIME_BOUNDARY.fetch_add(1, Ordering::Relaxed)
    );
    let b64 = base64::engine::general_purpose::STANDARD.encode(&cms);
    let mut out = Vec::new();
    out.extend_from_slice(b"MIME-Version: 1.0\r\n");
    out.extend_from_slice(
        format!(
            "Content-Type: multipart/signed; protocol=\"application/pkcs7-signature\"; micalg=sha-256; boundary=\"{boundary}\"\r\n\r\n"
        )
        .as_bytes(),
    );
    out.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
    out.extend_from_slice(b"Content-Type: text/xml\r\nContent-Transfer-Encoding: binary\r\n\r\n");
    out.extend_from_slice(&canonical);
    out.extend_from_slice(format!("\r\n--{boundary}\r\n").as_bytes());
    out.extend_from_slice(
        b"Content-Type: application/pkcs7-signature; name=\"smime.p7s\"\r\nContent-Transfer-Encoding: base64\r\nContent-Disposition: attachment; filename=\"smime.p7s\"\r\n\r\n",
    );
    for chunk in b64.as_bytes().chunks(64) {
        out.extend_from_slice(chunk);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
    Ok(out)
}

fn find_bytes(haystack: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if needle.is_empty() || from >= haystack.len() {
        return None;
    }
    haystack[from..]
        .windows(needle.len())
        .position(|window| window == needle)
        .map(|position| position + from)
}

fn header_boundary(header: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(header);
    let lower = text.to_ascii_lowercase();
    let pos = lower.find("boundary=")?;
    let rest = text[pos + "boundary=".len()..].trim_start();
    if let Some(stripped) = rest.strip_prefix('"') {
        let end = stripped.find('"')?;
        Some(stripped[..end].to_string())
    } else {
        let end = rest
            .find(|c: char| c == ';' || c.is_whitespace())
            .unwrap_or(rest.len());
        (!rest[..end].is_empty()).then(|| rest[..end].to_string())
    }
}

fn parse_smime_clear_signed(smime: &[u8]) -> Result<(Vec<u8>, Vec<u8>), String> {
    let header_end = find_bytes(smime, b"\r\n\r\n", 0)
        .or_else(|| find_bytes(smime, b"\n\n", 0))
        .ok_or_else(|| "S/MIME message has no header terminator".to_string())?;
    let sep_len = if smime[header_end..].starts_with(b"\r\n\r\n") {
        4
    } else {
        2
    };
    let header = &smime[..header_end];
    let boundary = header_boundary(header)
        .ok_or_else(|| "S/MIME multipart message has no boundary".to_string())?;
    let body = &smime[header_end + sep_len..];
    let delimiter = format!("--{boundary}");
    let delimiter_bytes = delimiter.as_bytes();
    if !body.starts_with(delimiter_bytes) {
        return Err("S/MIME body does not start with its boundary".into());
    }
    let after_first = &body[delimiter_bytes.len()..];
    let first_line_end = find_bytes(after_first, b"\r\n", 0)
        .or_else(|| find_bytes(after_first, b"\n", 0))
        .ok_or_else(|| "unterminated first S/MIME boundary line".to_string())?;
    let line_end_len = if after_first[first_line_end..].starts_with(b"\r\n") {
        2
    } else {
        1
    };
    let mut pos = delimiter_bytes.len() + first_line_end + line_end_len;
    // Part 1 headers end at blank line.
    let part1_header_end = find_bytes(body, b"\r\n\r\n", pos)
        .or_else(|| find_bytes(body, b"\n\n", pos))
        .ok_or_else(|| "S/MIME first part has no header terminator".to_string())?;
    let p1_sep_len = if body[part1_header_end..].starts_with(b"\r\n\r\n") {
        4
    } else {
        2
    };
    let part1_start = part1_header_end + p1_sep_len;
    let next_delimiter = format!("\r\n--{boundary}");
    let next_delimiter_lf = format!("\n--{boundary}");
    let (part1_end, delimiter_start_len) =
        if let Some(index) = find_bytes(body, next_delimiter.as_bytes(), part1_start) {
            (index, 2)
        } else if let Some(index) = find_bytes(body, next_delimiter_lf.as_bytes(), part1_start) {
            (index, 1)
        } else {
            return Err("S/MIME first part is not followed by a boundary".into());
        };
    let part1 = body[part1_start..part1_end].to_vec();
    pos = part1_end + delimiter_start_len + delimiter_bytes.len();
    // Skip rest of boundary line.
    let rest_line = find_bytes(body, b"\r\n", pos).or_else(|| find_bytes(body, b"\n", pos));
    let Some(rest_line) = rest_line else {
        return Err("unterminated second S/MIME boundary".into());
    };
    pos = rest_line
        + if body[rest_line..].starts_with(b"\r\n") {
            2
        } else {
            1
        };
    let part2_header_end = find_bytes(body, b"\r\n\r\n", pos)
        .or_else(|| find_bytes(body, b"\n\n", pos))
        .ok_or_else(|| "S/MIME signature part has no header terminator".to_string())?;
    let p2_sep_len = if body[part2_header_end..].starts_with(b"\r\n\r\n") {
        4
    } else {
        2
    };
    let part2_headers = String::from_utf8_lossy(&body[pos..part2_header_end]);
    let base64_encoded = part2_headers.to_ascii_lowercase().contains("base64");
    let part2_start = part2_header_end + p2_sep_len;
    let end_marker = format!("\r\n--{boundary}--");
    let end_marker_lf = format!("\n--{boundary}--");
    let (part2_end, _) = if let Some(index) = find_bytes(body, end_marker.as_bytes(), part2_start) {
        (index, 2)
    } else if let Some(index) = find_bytes(body, end_marker_lf.as_bytes(), part2_start) {
        (index, 1)
    } else {
        return Err("S/MIME signature part has no closing boundary".into());
    };
    let part2 = &body[part2_start..part2_end];
    let cms = if base64_encoded {
        let filtered: Vec<u8> = part2
            .iter()
            .copied()
            .filter(|byte| !byte.is_ascii_whitespace())
            .collect();
        base64::engine::general_purpose::STANDARD
            .decode(&filtered)
            .map_err(|error| format!("decode S/MIME CMS base64: {error}"))?
    } else {
        part2.to_vec()
    };
    Ok((part1, cms))
}

/// Verify an S/MIME clear-signed ML-DSA CMS artifact (SROS2 p7s format).
pub fn verify_ml_dsa_smime_clear_signed(
    smime: &[u8],
    expected_content: &[u8],
    allowed_signer_certs: &[Vec<u8>],
) -> Result<(), String> {
    let (part_content, cms) = parse_smime_clear_signed(smime)?;
    if part_content != expected_content {
        return Err("signed S/MIME body does not match the unsigned document".into());
    }
    verify_ml_dsa_cms_signed_data(&cms, expected_content, allowed_signer_certs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn asn1_time_roundtrips() {
        for unix in [0i64, 1_700_000_000, 4_102_444_800] {
            let encoded = encode_asn1_time(unix).unwrap();
            let mut pos = 0;
            let parsed = read_tlv(&encoded, &mut pos, "time").unwrap();
            assert_eq!(parse_asn1_time(&parsed).unwrap(), unix);
        }
    }

    #[test]
    fn wildcard_dns_matching_is_single_label() {
        assert!(dns_name_matches("*.example.com", "a.example.com"));
        assert!(!dns_name_matches("*.example.com", "a.b.example.com"));
        assert!(!dns_name_matches("*.example.com", "example.com"));
        assert!(dns_name_matches("qaxon", "QAXON"));
    }

    #[test]
    fn oid_helpers_roundtrip() {
        let oid = oid_content(ML_DSA_65_OID).unwrap();
        assert_eq!(oid_to_string(&oid).as_deref(), Some(ML_DSA_65_OID));
    }
}
