//! Certificate Transparency (RFC 6962) SCT parsing, CT log pinning, merkle
//! auditing primitives, and enforcement for QAXON TLS and PKI enrollment.
//!
//! QAXON verifies SCTs presented in X.509 certificate extensions, the
//! `signed_certificate_timestamp` TLS extension, or OCSP-stapled response
//! extensions against operator-pinned CT log public keys
//! (`QAXON_CT_LOG_TRUST_FILE`). SCT signatures are checked over the
//! reconstructed precertificate TBSCertificate with the embedded SCT extension
//! removed, as required by RFC 6962. (RFC 6962 section 3.2 defines the
//! `PreCert.tbs_certificate` as the precertificate TBSCertificate without the
//! poison extension, so it is reconstructed from the final certificate by
//! deleting the SCT extension; no poison extension is added.)
//! `QAXON_CT_REQUIRE=1` fails closed when a server certificate lacks the
//! configured number of valid trusted SCTs and distinct log operators, or when
//! its SCT timestamps fall outside the configured certificate validity and
//! issuance window.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use openssl::hash::{hash, MessageDigest};
use openssl::pkey::{Id as KeyId, PKey};
use openssl::sign::Verifier;
use openssl::x509::X509;

use crate::der::{read_exact_tlv, read_tlv, sequence, tlv, DerTlv};

/// OID 1.3.6.1.4.1.11129.2.4.2 (Certificate Transparency embedded SCT list).
const SCT_EXTENSION_OID: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0xd6, 0x79, 0x02, 0x04, 0x02];
/// OID 1.3.6.1.4.1.11129.2.4.5 (OCSP-stapled SCT list extension).
const OCSP_SCT_EXTENSION_OID: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0xd6, 0x79, 0x02, 0x04, 0x05];
/// OID 2.5.29.35 (Authority Key Identifier).
const AKI_EXTENSION_OID: &[u8] = &[0x55, 0x1d, 0x23];
/// OID 2.5.29.14 (Subject Key Identifier).
const SKI_EXTENSION_OID: &[u8] = &[0x55, 0x1d, 0x0e];
const MAX_CT_TRUST_FILE_BYTES: usize = 1024 * 1024;
const MAX_SCTS_PER_CERT: usize = 16;
const MAX_SCT_SIGNATURE_BYTES: usize = 16 * 1024;

fn env_nonempty(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

fn env_flag(name: &str) -> bool {
    std::env::var(name)
        .ok()
        .map(|value| {
            matches!(
                value.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        })
        .unwrap_or(false)
}

/// Parsed RFC 6962 SignedCertificateTimestamp.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedSct {
    pub version: u8,
    pub log_id: [u8; 32],
    pub timestamp_ms: u64,
    pub extensions: Vec<u8>,
    pub hash_algorithm: u8,
    pub signature_algorithm: u8,
    pub signature: Vec<u8>,
}

/// Certificate Transparency verification policy.
#[derive(Clone, Debug)]
pub struct CtPolicy {
    pub require: bool,
    pub min_scts: usize,
    pub trust_file: Option<PathBuf>,
    pub require_client: bool,
    pub max_timestamp_skew_secs: u64,
    pub min_operators: usize,
    pub max_backdate_secs: u64,
}

impl CtPolicy {
    pub fn from_env() -> Result<Self, String> {
        let require = env_flag("QAXON_CT_REQUIRE");
        let trust_file = env_nonempty("QAXON_CT_LOG_TRUST_FILE").map(PathBuf::from);
        let min_scts = std::env::var("QAXON_CT_MIN_SCTS")
            .ok()
            .and_then(|value| value.trim().parse::<usize>().ok())
            .unwrap_or(1)
            .clamp(1, 8);
        let require_client = env_flag("QAXON_CT_REQUIRE_CLIENT");
        let max_timestamp_skew_secs = std::env::var("QAXON_CT_MAX_TIMESTAMP_SKEW_SECS")
            .ok()
            .and_then(|value| value.trim().parse::<u64>().ok())
            .unwrap_or(300)
            .clamp(0, 86_400);
        let min_operators = std::env::var("QAXON_CT_MIN_OPERATORS")
            .ok()
            .and_then(|value| value.trim().parse::<usize>().ok())
            .unwrap_or(1)
            .clamp(1, 8);
        let max_backdate_secs = std::env::var("QAXON_CT_MAX_BACKDATE_SECS")
            .ok()
            .and_then(|value| value.trim().parse::<u64>().ok())
            .unwrap_or(86_400)
            .clamp(0, 365 * 86_400);
        if require && trust_file.is_none() {
            return Err("QAXON_CT_REQUIRE=1 requires QAXON_CT_LOG_TRUST_FILE".into());
        }
        Ok(Self {
            require,
            min_scts,
            trust_file,
            require_client,
            max_timestamp_skew_secs,
            min_operators,
            max_backdate_secs,
        })
    }

    pub fn enabled(&self) -> bool {
        self.require || self.trust_file.is_some()
    }
}

struct ParsedCertificate<'a> {
    fields: Vec<DerTlv<'a>>,
}

impl<'a> ParsedCertificate<'a> {
    fn parse(cert_der: &'a [u8]) -> Result<Self, String> {
        let outer = read_exact_tlv(cert_der, 0x30, "X.509 certificate")?;
        let mut pos = 0;
        let tbs = read_tlv(outer.content, &mut pos, "TBSCertificate")?;
        if tbs.tag != 0x30 {
            return Err("invalid TBSCertificate tag".into());
        }
        let alg = read_tlv(outer.content, &mut pos, "signatureAlgorithm")?;
        if alg.tag != 0x30 {
            return Err("invalid certificate signatureAlgorithm tag".into());
        }
        let sig = read_tlv(outer.content, &mut pos, "signatureValue")?;
        if sig.tag != 0x03 {
            return Err("invalid certificate signatureValue tag".into());
        }
        if pos != outer.content.len() {
            return Err("trailing fields in X.509 certificate".into());
        }
        let mut fields = Vec::new();
        let mut tpos = 0;
        while tpos < tbs.content.len() {
            fields.push(read_tlv(tbs.content, &mut tpos, "TBSCertificate field")?);
        }
        if fields.len() < 7 {
            return Err("TBSCertificate has too few fields".into());
        }
        let _ = tbs.content;
        Ok(Self { fields })
    }

    fn issuer_raw(&self) -> Result<&'a [u8], String> {
        let offset = if self.fields[0].tag == 0xa0 { 1 } else { 0 };
        let issuer = self
            .fields
            .get(offset + 2)
            .ok_or_else(|| "TBSCertificate is missing issuer".to_string())?;
        if issuer.tag != 0x30 {
            return Err("invalid TBSCertificate issuer tag".into());
        }
        Ok(issuer.raw)
    }

    fn subject_raw(&self) -> Result<&'a [u8], String> {
        let offset = if self.fields[0].tag == 0xa0 { 1 } else { 0 };
        let subject = self
            .fields
            .get(offset + 4)
            .ok_or_else(|| "TBSCertificate is missing subject".to_string())?;
        if subject.tag != 0x30 {
            return Err("invalid TBSCertificate subject tag".into());
        }
        Ok(subject.raw)
    }

    fn validity_unix(&self) -> Result<(i64, i64), String> {
        let offset = if self.fields[0].tag == 0xa0 { 1 } else { 0 };
        let validity = self
            .fields
            .get(offset + 3)
            .ok_or_else(|| "TBSCertificate is missing validity".to_string())?;
        if validity.tag != 0x30 {
            return Err("invalid TBSCertificate validity tag".into());
        }
        let mut pos = 0;
        let not_before = read_tlv(validity.content, &mut pos, "notBefore")?;
        let not_after = read_tlv(validity.content, &mut pos, "notAfter")?;
        if pos != validity.content.len() {
            return Err("trailing fields in TBSCertificate validity".into());
        }
        Ok((parse_asn1_time(&not_before)?, parse_asn1_time(&not_after)?))
    }

    fn spki_der(&self) -> Result<Vec<u8>, String> {
        let offset = if self.fields[0].tag == 0xa0 { 1 } else { 0 };
        let spki = self
            .fields
            .get(offset + 5)
            .ok_or_else(|| "TBSCertificate is missing subjectPublicKeyInfo".to_string())?;
        if spki.tag != 0x30 {
            return Err("invalid subjectPublicKeyInfo tag".into());
        }
        Ok(spki.raw.to_vec())
    }

    fn extension_value(&self, target_oid: &[u8]) -> Result<Option<Vec<u8>>, String> {
        let mut found = None;
        for field in &self.fields {
            if field.tag != 0xa3 {
                continue;
            }
            let extensions = read_exact_tlv(field.content, 0x30, "Extensions")?;
            let mut pos = 0;
            while pos < extensions.content.len() {
                let ext = read_tlv(extensions.content, &mut pos, "Extension")?;
                if ext.tag != 0x30 {
                    return Err("invalid certificate Extension tag".into());
                }
                let mut xpos = 0;
                let oid = read_tlv(ext.content, &mut xpos, "extnID")?;
                if oid.tag != 0x06 {
                    return Err("invalid certificate extension OID".into());
                }
                let mut next = read_tlv(ext.content, &mut xpos, "extension value")?;
                if next.tag == 0x01 {
                    if next.content.len() != 1 {
                        return Err("invalid extension critical boolean".into());
                    }
                    next = read_tlv(ext.content, &mut xpos, "extnValue")?;
                }
                if next.tag != 0x04 || xpos != ext.content.len() {
                    return Err("invalid certificate extension value".into());
                }
                if oid.content == target_oid {
                    if found.is_some() {
                        return Err("certificate contains duplicate extension".into());
                    }
                    found = Some(next.content.to_vec());
                }
            }
        }
        Ok(found)
    }

    fn authority_key_identifier(&self) -> Result<Option<Vec<u8>>, String> {
        let Some(value) = self.extension_value(AKI_EXTENSION_OID)? else {
            return Ok(None);
        };
        let aki = read_exact_tlv(&value, 0x30, "AuthorityKeyIdentifier")?;
        let mut pos = 0;
        let mut key_identifier = None;
        while pos < aki.content.len() {
            let field = read_tlv(aki.content, &mut pos, "AuthorityKeyIdentifier field")?;
            match field.tag {
                0x80 => {
                    if key_identifier.is_some() || field.content.is_empty() {
                        return Err("invalid AuthorityKeyIdentifier keyIdentifier".into());
                    }
                    key_identifier = Some(field.content.to_vec());
                }
                0xa1 | 0x82 => {}
                _ => return Err("invalid AuthorityKeyIdentifier field tag".into()),
            }
        }
        Ok(key_identifier)
    }

    fn subject_key_identifier(&self) -> Result<Option<Vec<u8>>, String> {
        let Some(value) = self.extension_value(SKI_EXTENSION_OID)? else {
            return Ok(None);
        };
        let ski = read_exact_tlv(&value, 0x04, "SubjectKeyIdentifier")?;
        if ski.content.is_empty() {
            return Err("empty SubjectKeyIdentifier".into());
        }
        Ok(Some(ski.content.to_vec()))
    }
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
            (year, 0usize)
        }
        0x18 if digits.len() == 14 => {
            let year: i64 = digits[0..4]
                .parse()
                .map_err(|_| "bad GeneralizedTime year")?;
            (year, 2usize)
        }
        _ => return Err("unsupported certificate time encoding".into()),
    };
    let number = |start: usize, end: usize, label: &str| -> Result<i64, String> {
        digits[start + offset..end + offset]
            .parse::<i64>()
            .map_err(|_| format!("bad {label}"))
    };
    let month = number(2, 4, "month")?;
    let day = number(4, 6, "day")?;
    let hour = number(6, 8, "hour")?;
    let minute = number(8, 10, "minute")?;
    let second = number(10, 12, "second")?;
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return Err("certificate time is out of range".into());
    }
    Ok(days_from_civil(year, month, day) * 86_400 + hour * 3600 + minute * 60 + second)
}

fn extract_spki_der(cert_der: &[u8]) -> Result<Vec<u8>, String> {
    ParsedCertificate::parse(cert_der)?.spki_der()
}

/// Extract the SCT list from the certificate's embedded SCT extension, if
/// present, and return the precertificate TBSCertificate with the extension
/// removed.
fn extract_sct_extension_and_precert_tbs(
    cert_der: &[u8],
) -> Result<(Option<Vec<u8>>, Vec<u8>), String> {
    let cert = ParsedCertificate::parse(cert_der)?;
    let mut rebuilt_fields: Vec<Vec<u8>> = Vec::new();
    let mut sct_extension_value: Option<Vec<u8>> = None;
    for field in &cert.fields {
        if field.tag != 0xa3 {
            rebuilt_fields.push(field.raw.to_vec());
            continue;
        }
        let mut wpos = 0;
        let extensions = read_tlv(field.content, &mut wpos, "Extensions")?;
        if extensions.tag != 0x30 || wpos != field.content.len() {
            return Err("invalid certificate Extensions wrapper".into());
        }
        let mut epos = 0;
        let mut kept = Vec::new();
        while epos < extensions.content.len() {
            let ext = read_tlv(extensions.content, &mut epos, "Extension")?;
            if ext.tag != 0x30 {
                return Err("invalid certificate Extension tag".into());
            }
            let mut xpos = 0;
            let oid = read_tlv(ext.content, &mut xpos, "extnID")?;
            if oid.tag != 0x06 {
                return Err("invalid certificate extension OID".into());
            }
            let mut next = read_tlv(ext.content, &mut xpos, "extension value")?;
            if next.tag == 0x01 {
                if next.content.len() != 1 {
                    return Err("invalid extension critical boolean".into());
                }
                next = read_tlv(ext.content, &mut xpos, "extnValue")?;
            }
            if next.tag != 0x04 || xpos != ext.content.len() {
                return Err("invalid certificate extension value".into());
            }
            if oid.content == SCT_EXTENSION_OID {
                if sct_extension_value.is_some() {
                    return Err("certificate contains multiple embedded SCT extensions".into());
                }
                sct_extension_value = Some(next.content.to_vec());
                continue;
            }
            kept.push(ext.raw.to_vec());
        }
        if !kept.is_empty() {
            let mut content = Vec::new();
            for raw in kept {
                content.extend_from_slice(&raw);
            }
            let ext_seq = tlv(0x30, &content);
            rebuilt_fields.push(tlv(0xa3, &ext_seq));
        }
    }
    let refs: Vec<&[u8]> = rebuilt_fields.iter().map(Vec::as_slice).collect();
    let stripped_tbs = sequence(&refs);
    Ok((sct_extension_value, stripped_tbs))
}

fn parse_tls_sct_list(bytes: &[u8]) -> Result<Vec<ParsedSct>, String> {
    if bytes.len() < 2 {
        return Err("truncated SCT list length".into());
    }
    let total = u16::from_be_bytes([bytes[0], bytes[1]]) as usize;
    if total != bytes.len() - 2 {
        return Err("SCT list length mismatch".into());
    }
    let mut pos = 2usize;
    let mut scts = Vec::new();
    while pos < bytes.len() {
        if pos + 2 > bytes.len() {
            return Err("truncated SCT entry length".into());
        }
        let len = u16::from_be_bytes([bytes[pos], bytes[pos + 1]]) as usize;
        pos += 2;
        if len == 0 || pos + len > bytes.len() {
            return Err("invalid SCT entry length".into());
        }
        if scts.len() >= MAX_SCTS_PER_CERT {
            return Err("too many embedded SCTs".into());
        }
        let entry = &bytes[pos..pos + len];
        pos += len;
        let mut epos = 0;
        let version = *entry.first().ok_or_else(|| "empty SCT entry".to_string())?;
        epos += 1;
        if version != 0 {
            return Err(format!("unsupported SCT version {version}"));
        }
        if entry.len() < 1 + 32 + 8 + 2 + 2 + 2 {
            return Err("truncated SCT entry".into());
        }
        let mut log_id = [0u8; 32];
        log_id.copy_from_slice(&entry[epos..epos + 32]);
        epos += 32;
        let timestamp_ms = u64::from_be_bytes(entry[epos..epos + 8].try_into().unwrap());
        epos += 8;
        let extensions_len = u16::from_be_bytes([entry[epos], entry[epos + 1]]) as usize;
        epos += 2;
        if epos + extensions_len + 4 > entry.len() {
            return Err("truncated SCT extensions".into());
        }
        let extensions = entry[epos..epos + extensions_len].to_vec();
        epos += extensions_len;
        let hash_algorithm = entry[epos];
        let signature_algorithm = entry[epos + 1];
        epos += 2;
        let signature_len = u16::from_be_bytes([entry[epos], entry[epos + 1]]) as usize;
        epos += 2;
        if signature_len == 0
            || signature_len > MAX_SCT_SIGNATURE_BYTES
            || epos + signature_len != entry.len()
        {
            return Err("invalid SCT signature length".into());
        }
        let signature = entry[epos..epos + signature_len].to_vec();
        scts.push(ParsedSct {
            version,
            log_id,
            timestamp_ms,
            extensions,
            hash_algorithm,
            signature_algorithm,
            signature,
        });
    }
    if scts.is_empty() {
        return Err("embedded SCT list is empty".into());
    }
    Ok(scts)
}

/// Parse the embedded SCT list from a DER-encoded X.509 certificate.
pub fn parse_embedded_scts(cert_der: &[u8]) -> Result<Vec<ParsedSct>, String> {
    let (extension, _) = extract_sct_extension_and_precert_tbs(cert_der)?;
    let extension =
        extension.ok_or_else(|| "certificate has no embedded SCT extension".to_string())?;
    // RFC 6962 encodes the extension value as a DER OCTET STRING containing the
    // TLS-encoded SignedCertificateTimestampList. Accept both the wrapped and
    // bare TLS forms for interoperability with existing CAs.
    let tls_list = if let Ok(wrapped) = read_exact_tlv(&extension, 0x04, "SCT OCTET STRING") {
        wrapped.content
    } else {
        extension.as_slice()
    };
    parse_tls_sct_list(tls_list)
}

/// Return the raw SignedCertificateTimestampList from a certificate's
/// embedded SCT extension, suitable for sending in the RFC 6962 TLS extension.
pub fn embedded_sct_list_for_tls_extension(cert_der: &[u8]) -> Result<Option<Vec<u8>>, String> {
    let (extension, _) = extract_sct_extension_and_precert_tbs(cert_der)?;
    let Some(extension) = extension else {
        return Ok(None);
    };
    let tls_list = if let Ok(wrapped) = read_exact_tlv(&extension, 0x04, "SCT OCTET STRING") {
        wrapped.content.to_vec()
    } else {
        extension
    };
    parse_tls_sct_list(&tls_list)?;
    Ok(Some(tls_list))
}

/// Parse SCTs from an RFC 6962 OCSP response extension
/// (`1.3.6.1.4.1.11129.2.4.5`) stapled to an OCSP response.
pub fn parse_ocsp_stapled_scts(ocsp_der: &[u8]) -> Result<Vec<ParsedSct>, String> {
    let outer = read_exact_tlv(ocsp_der, 0x30, "OCSPResponse")?;
    let mut pos = 0;
    let status = read_tlv(outer.content, &mut pos, "OCSP responseStatus")?;
    if status.tag != 0x0a || status.content != [0] {
        return Err("OCSP response status is not successful".into());
    }
    let response_bytes = read_tlv(outer.content, &mut pos, "OCSP responseBytes")?;
    if response_bytes.tag != 0xa0 || pos != outer.content.len() {
        return Err("OCSP response has no SCT extension (1.3.6.1.4.1.11129.2.4.5)".into());
    }
    let response_bytes = read_exact_tlv(response_bytes.content, 0x30, "ResponseBytes")?;
    let mut rp = 0;
    let response_type = read_tlv(response_bytes.content, &mut rp, "responseType")?;
    if response_type.tag != 0x06 {
        return Err("invalid OCSP responseType".into());
    }
    if response_type.content != [0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x01] {
        return Err("OCSP response is not id-pkix-ocsp-basic".into());
    }
    let response = read_tlv(response_bytes.content, &mut rp, "response OCTET STRING")?;
    if response.tag != 0x04 || rp != response_bytes.content.len() {
        return Err("invalid OCSP basic response OCTET STRING".into());
    }
    let basic = read_exact_tlv(response.content, 0x30, "BasicOCSPResponse")?;
    let mut bp = 0;
    let tbs = read_tlv(basic.content, &mut bp, "ResponseData")?;
    if tbs.tag != 0x30 {
        return Err("invalid OCSP ResponseData tag".into());
    }
    let mut dp = 0;
    let mut field = read_tlv(tbs.content, &mut dp, "ResponseData field")?;
    if field.tag == 0xa0 {
        field = read_tlv(tbs.content, &mut dp, "ResponseData responderID")?;
    }
    if field.tag != 0xa1 && field.tag != 0xa2 && field.tag != 0x82 {
        return Err("invalid OCSP responderID tag".into());
    }
    let produced_at = read_tlv(tbs.content, &mut dp, "ResponseData producedAt")?;
    if produced_at.tag != 0x18 {
        return Err("invalid OCSP producedAt tag".into());
    }
    let responses = read_tlv(tbs.content, &mut dp, "ResponseData responses")?;
    if responses.tag != 0x30 {
        return Err("invalid OCSP responses SEQUENCE".into());
    }
    let mut response_extensions = None;
    while dp < tbs.content.len() {
        let extra = read_tlv(tbs.content, &mut dp, "ResponseData extension")?;
        if extra.tag != 0xa1 || response_extensions.is_some() {
            return Err("invalid OCSP responseExtensions".into());
        }
        response_extensions = Some(extra);
    }
    if let Some(extensions) = response_extensions {
        if let Some(scts) = parse_ocsp_extensions(&extensions)? {
            return Ok(scts);
        }
    }
    let mut rsp = 0;
    while rsp < responses.content.len() {
        let single = read_tlv(responses.content, &mut rsp, "SingleResponse")?;
        if single.tag != 0x30 {
            return Err("invalid SingleResponse tag".into());
        }
        let mut sfields = Vec::new();
        let mut sp = 0;
        while sp < single.content.len() {
            sfields.push(read_tlv(single.content, &mut sp, "SingleResponse field")?);
        }
        if sfields.len() < 3 {
            return Err("OCSP SingleResponse is missing required fields".into());
        }
        for extra in sfields.iter().skip(3) {
            if extra.tag == 0xa0 {
                continue;
            }
            if extra.tag != 0xa1 {
                return Err("invalid OCSP SingleResponse extension".into());
            }
            if let Some(scts) = parse_ocsp_extensions(extra)? {
                return Ok(scts);
            }
        }
    }
    Err("OCSP response has no SCT extension (1.3.6.1.4.1.11129.2.4.5)".into())
}

fn parse_ocsp_extensions(wrapper: &DerTlv<'_>) -> Result<Option<Vec<ParsedSct>>, String> {
    let extensions = read_exact_tlv(wrapper.content, 0x30, "OCSP Extensions")?;
    let mut ep = 0;
    let mut found = None;
    while ep < extensions.content.len() {
        let ext = read_tlv(extensions.content, &mut ep, "OCSP Extension")?;
        if ext.tag != 0x30 {
            return Err("invalid OCSP extension tag".into());
        }
        let mut xp = 0;
        let oid = read_tlv(ext.content, &mut xp, "OCSP extension OID")?;
        if oid.tag != 0x06 {
            return Err("invalid OCSP extension OID".into());
        }
        let mut next = read_tlv(ext.content, &mut xp, "OCSP extension value")?;
        if next.tag == 0x01 {
            if next.content.len() != 1 {
                return Err("invalid OCSP extension critical boolean".into());
            }
            next = read_tlv(ext.content, &mut xp, "OCSP extnValue")?;
        }
        if next.tag != 0x04 || xp != ext.content.len() {
            return Err("invalid OCSP extension extnValue".into());
        }
        if oid.content == OCSP_SCT_EXTENSION_OID {
            if found.is_some() {
                return Err("OCSP response contains duplicate SCT extensions".into());
            }
            let tls_list =
                if let Ok(wrapped) = read_exact_tlv(next.content, 0x04, "SCT OCTET STRING") {
                    wrapped.content
                } else {
                    next.content
                };
            found = Some(parse_tls_sct_list(tls_list)?);
        }
    }
    Ok(found)
}

/// Parse an SCT list carried directly in the RFC 6962 TLS extension
/// (`signed_certificate_timestamp`, type 18).
pub fn parse_tls_extension_scts(extension_data: &[u8]) -> Result<Vec<ParsedSct>, String> {
    if extension_data.is_empty() {
        return Err("TLS SCT extension is empty".into());
    }
    parse_tls_sct_list(extension_data)
}

fn digest_for_ct(hash_algorithm: u8) -> Result<MessageDigest, String> {
    match hash_algorithm {
        4 => Ok(MessageDigest::sha256()),
        5 => Ok(MessageDigest::sha384()),
        6 => Ok(MessageDigest::sha512()),
        other => Err(format!("unsupported SCT hash algorithm {other}")),
    }
}

fn verify_ct_signature(
    log_spki_der: &[u8],
    expected_log_id: &[u8; 32],
    hash_algorithm: u8,
    signature_algorithm: u8,
    signature: &[u8],
    signed: &[u8],
    context: &str,
) -> Result<(), String> {
    let derived_log_id = hash(MessageDigest::sha256(), log_spki_der)
        .map_err(|error| format!("hash CT log key: {error}"))?;
    if derived_log_id.as_ref() != expected_log_id.as_slice() {
        return Err(format!("{context} log id does not match CT log public key"));
    }
    if signature.is_empty() || signature.len() > MAX_SCT_SIGNATURE_BYTES {
        return Err(format!("{context} signature has an invalid length"));
    }
    let digest = digest_for_ct(hash_algorithm)?;
    let public = PKey::public_key_from_der(log_spki_der)
        .map_err(|error| format!("parse CT log SPKI: {error}"))?;
    match signature_algorithm {
        1 => {
            if public.id() != KeyId::RSA {
                return Err(format!(
                    "{context} uses RSA signature but CT log key is not RSA"
                ));
            }
        }
        3 => {
            if public.id() != KeyId::EC {
                return Err(format!(
                    "{context} uses ECDSA signature but CT log key is not EC"
                ));
            }
        }
        other => return Err(format!("unsupported {context} signature algorithm {other}")),
    }
    let mut verifier = Verifier::new(digest, &public)
        .map_err(|error| format!("create {context} verifier: {error}"))?;
    verifier
        .update(signed)
        .map_err(|error| format!("update {context} verifier: {error}"))?;
    let ok = verifier
        .verify(signature)
        .map_err(|error| format!("verify {context} signature: {error}"))?;
    if !ok {
        return Err(format!("{context} signature does not verify"));
    }
    Ok(())
}

/// Verify one parsed SCT against a log SPKI public key and the precertificate
/// reconstructed from `leaf_der` and `issuer_der`.
pub fn verify_precert_sct(
    leaf_der: &[u8],
    issuer_der: &[u8],
    sct: &ParsedSct,
    log_spki_der: &[u8],
) -> Result<(), String> {
    if sct.version != 0 {
        return Err(format!("unsupported SCT version {}", sct.version));
    }
    let expected_log_id = hash(MessageDigest::sha256(), log_spki_der)
        .map_err(|error| format!("hash CT log key: {error}"))?;
    if expected_log_id.as_ref() != sct.log_id.as_slice() {
        return Err("SCT log id does not match CT log public key".into());
    }
    let (_, precert_tbs) = extract_sct_extension_and_precert_tbs(leaf_der)?;
    let issuer_spki = extract_spki_der(issuer_der)?;
    let issuer_key_hash = hash(MessageDigest::sha256(), &issuer_spki)
        .map_err(|error| format!("hash CT issuer key: {error}"))?;
    let mut signed =
        Vec::with_capacity(1 + 1 + 8 + 2 + 32 + precert_tbs.len() + 2 + sct.extensions.len());
    signed.push(sct.version);
    signed.push(0u8); // certificate_timestamp
    signed.extend_from_slice(&sct.timestamp_ms.to_be_bytes());
    signed.extend_from_slice(&1u16.to_be_bytes()); // precert_entry
    signed.extend_from_slice(issuer_key_hash.as_ref());
    signed.extend_from_slice(&precert_tbs);
    signed.extend_from_slice(&(sct.extensions.len() as u16).to_be_bytes());
    signed.extend_from_slice(&sct.extensions);
    verify_ct_signature(
        log_spki_der,
        &sct.log_id,
        sct.hash_algorithm,
        sct.signature_algorithm,
        &sct.signature,
        &signed,
        "SCT",
    )
}

/// Parsed RFC 6962 Signed Tree Head (`get-sth` response).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedTreeHead {
    pub version: u8,
    pub signature_type: u8,
    pub timestamp_ms: u64,
    pub tree_size: u64,
    pub root_hash: [u8; 32],
    pub hash_algorithm: u8,
    pub signature_algorithm: u8,
    pub signature: Vec<u8>,
}

/// Verify a Signed Tree Head signature against a pinned CT log key and id.
pub fn verify_signed_tree_head(
    sth: &SignedTreeHead,
    expected_log_id: &[u8; 32],
    log_spki_der: &[u8],
) -> Result<(), String> {
    if sth.version != 0 {
        return Err(format!("unsupported STH version {}", sth.version));
    }
    if sth.signature_type != 1 {
        return Err(format!(
            "unsupported STH signature type {} (expected tree_hash=1)",
            sth.signature_type
        ));
    }
    let mut signed = Vec::with_capacity(1 + 1 + 8 + 8 + 32);
    signed.push(sth.version);
    signed.push(sth.signature_type);
    signed.extend_from_slice(&sth.timestamp_ms.to_be_bytes());
    signed.extend_from_slice(&sth.tree_size.to_be_bytes());
    signed.extend_from_slice(&sth.root_hash);
    verify_ct_signature(
        log_spki_der,
        expected_log_id,
        sth.hash_algorithm,
        sth.signature_algorithm,
        &sth.signature,
        &signed,
        "STH",
    )
}

/// Verify a Signed Tree Head and reject timestamps too far in the future.
pub fn verify_signed_tree_head_fresh(
    sth: &SignedTreeHead,
    expected_log_id: &[u8; 32],
    log_spki_der: &[u8],
    now_ms: u64,
    max_timestamp_skew_ms: u64,
) -> Result<(), String> {
    verify_signed_tree_head(sth, expected_log_id, log_spki_der)?;
    if sth.timestamp_ms > now_ms.saturating_add(max_timestamp_skew_ms) {
        return Err("STH timestamp is in the future".into());
    }
    Ok(())
}

fn sha256_bytes(data: &[u8]) -> Result<[u8; 32], String> {
    let digest =
        hash(MessageDigest::sha256(), data).map_err(|error| format!("compute SHA-256: {error}"))?;
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_ref());
    Ok(out)
}

/// Compute the CT Merkle leaf hash `SHA-256(0x00 || leaf_input)`.
pub fn merkle_leaf_hash(leaf_input: &[u8]) -> Result<[u8; 32], String> {
    let mut data = Vec::with_capacity(1 + leaf_input.len());
    data.push(0x00);
    data.extend_from_slice(leaf_input);
    sha256_bytes(&data)
}

/// Compute a CT Merkle interior node hash `SHA-256(0x01 || left || right)`.
pub fn merkle_node_hash(left: &[u8; 32], right: &[u8; 32]) -> Result<[u8; 32], String> {
    let mut data = Vec::with_capacity(1 + 32 + 32);
    data.push(0x01);
    data.extend_from_slice(left);
    data.extend_from_slice(right);
    sha256_bytes(&data)
}

/// Compute the RFC 6962 Merkle Tree Hash over already-hashed leaves.
pub fn merkle_tree_hash(leaf_hashes: &[[u8; 32]]) -> Result<[u8; 32], String> {
    match leaf_hashes.len() {
        0 => sha256_bytes(&[]),
        1 => Ok(leaf_hashes[0]),
        n => {
            let k = largest_power_of_two_less_than(n);
            let left = merkle_tree_hash(&leaf_hashes[..k])?;
            let right = merkle_tree_hash(&leaf_hashes[k..])?;
            merkle_node_hash(&left, &right)
        }
    }
}

fn largest_power_of_two_less_than(n: usize) -> usize {
    debug_assert!(n > 1);
    let mut k = 1usize;
    while k.saturating_mul(2) < n {
        k *= 2;
    }
    k
}

fn merkle_inclusion_path(
    index: usize,
    leaves: &[[u8; 32]],
    out: &mut Vec<[u8; 32]>,
) -> Result<(), String> {
    let n = leaves.len();
    if n <= 1 {
        return Ok(());
    }
    if index >= n {
        return Err("Merkle inclusion index is out of range".into());
    }
    let k = largest_power_of_two_less_than(n);
    if index < k {
        merkle_inclusion_path(index, &leaves[..k], out)?;
        out.push(merkle_tree_hash(&leaves[k..])?);
    } else {
        merkle_inclusion_path(index - k, &leaves[k..], out)?;
        out.push(merkle_tree_hash(&leaves[..k])?);
    }
    Ok(())
}

/// Generate the RFC 6962 Merkle inclusion proof for `index` in `leaf_hashes`.
pub fn merkle_inclusion_proof(
    leaf_hashes: &[[u8; 32]],
    index: usize,
) -> Result<Vec<[u8; 32]>, String> {
    if leaf_hashes.is_empty() || index >= leaf_hashes.len() {
        return Err("Merkle inclusion index is out of range".into());
    }
    let mut proof = Vec::new();
    merkle_inclusion_path(index, leaf_hashes, &mut proof)?;
    Ok(proof)
}

/// Verify an RFC 6962 Merkle inclusion proof.
pub fn verify_merkle_inclusion_proof(
    leaf_hash: &[u8; 32],
    leaf_index: u64,
    tree_size: u64,
    proof: &[[u8; 32]],
    root_hash: &[u8; 32],
) -> Result<(), String> {
    if tree_size == 0 || leaf_index >= tree_size {
        return Err("Merkle inclusion index is out of range".into());
    }
    let mut fn_index = leaf_index;
    let mut sn = tree_size - 1;
    let mut hash_value = *leaf_hash;
    for node in proof {
        if sn == 0 {
            return Err("Merkle inclusion proof has trailing nodes".into());
        }
        if fn_index & 1 == 1 || fn_index == sn {
            hash_value = merkle_node_hash(node, &hash_value)?;
            while fn_index != 0 && fn_index & 1 == 0 {
                fn_index >>= 1;
                sn >>= 1;
            }
        } else {
            hash_value = merkle_node_hash(&hash_value, node)?;
        }
        fn_index >>= 1;
        sn >>= 1;
    }
    if sn != 0 {
        return Err("Merkle inclusion proof is too short".into());
    }
    if &hash_value != root_hash {
        return Err("Merkle inclusion proof does not match the root hash".into());
    }
    Ok(())
}

fn merkle_consistency_subproof(
    old_size: usize,
    leaves: &[[u8; 32]],
    complete: bool,
    out: &mut Vec<[u8; 32]>,
) -> Result<(), String> {
    if old_size == leaves.len() {
        if !complete {
            out.push(merkle_tree_hash(leaves)?);
        }
        return Ok(());
    }
    let n = leaves.len();
    let k = largest_power_of_two_less_than(n);
    if old_size <= k {
        merkle_consistency_subproof(old_size, &leaves[..k], complete, out)?;
        out.push(merkle_tree_hash(&leaves[k..])?);
    } else {
        merkle_consistency_subproof(old_size - k, &leaves[k..], false, out)?;
        out.push(merkle_tree_hash(&leaves[..k])?);
    }
    Ok(())
}

/// Generate the RFC 6962 Merkle consistency proof from `first_size` to
/// `leaf_hashes.len()`.
pub fn merkle_consistency_proof(
    leaf_hashes: &[[u8; 32]],
    first_size: usize,
) -> Result<Vec<[u8; 32]>, String> {
    if first_size == 0 || first_size > leaf_hashes.len() {
        return Err("Merkle consistency tree sizes are invalid".into());
    }
    if first_size == leaf_hashes.len() {
        return Ok(Vec::new());
    }
    let mut proof = Vec::new();
    merkle_consistency_subproof(first_size, leaf_hashes, true, &mut proof)?;
    Ok(proof)
}

/// Verify an RFC 6962 Merkle consistency proof between two tree roots.
pub fn verify_merkle_consistency_proof(
    first_size: u64,
    second_size: u64,
    first_root: &[u8; 32],
    second_root: &[u8; 32],
    proof: &[[u8; 32]],
) -> Result<(), String> {
    if first_size > second_size {
        return Err("Merkle consistency proof has decreasing tree sizes".into());
    }
    if first_size == 0 {
        return Err("Merkle consistency proof requires a non-empty first tree".into());
    }
    if first_size == second_size {
        if proof.is_empty() && first_root == second_root {
            return Ok(());
        }
        return Err("Merkle consistency proof for equal tree sizes is invalid".into());
    }
    if proof.is_empty() {
        return Err("Merkle consistency proof is empty".into());
    }
    let mut path = proof.to_vec();
    if first_size.is_power_of_two() {
        path.insert(0, *first_root);
    }
    let mut fn_index = first_size - 1;
    let mut sn = second_size - 1;
    while fn_index & 1 == 1 {
        fn_index >>= 1;
        sn >>= 1;
    }
    let mut first_hash = path[0];
    let mut second_hash = path[0];
    for node in &path[1..] {
        if sn == 0 {
            return Err("Merkle consistency proof has trailing nodes".into());
        }
        if fn_index & 1 == 1 || fn_index == sn {
            first_hash = merkle_node_hash(node, &first_hash)?;
            second_hash = merkle_node_hash(node, &second_hash)?;
            while fn_index != 0 && fn_index & 1 == 0 {
                fn_index >>= 1;
                sn >>= 1;
            }
        } else {
            second_hash = merkle_node_hash(&second_hash, node)?;
        }
        fn_index >>= 1;
        sn >>= 1;
    }
    if first_hash != *first_root {
        return Err("Merkle consistency proof does not match the first root".into());
    }
    if second_hash != *second_root {
        return Err("Merkle consistency proof does not match the second root".into());
    }
    if sn != 0 {
        return Err("Merkle consistency proof is too short".into());
    }
    Ok(())
}

fn decode_hex_exact<const N: usize>(value: &str, label: &str) -> Result<[u8; N], String> {
    let value = value.trim();
    if value.len() != N * 2 {
        return Err(format!("{label} must be {N} bytes of hex"));
    }
    let mut out = [0u8; N];
    for (index, chunk) in value.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let text = std::str::from_utf8(chunk).map_err(|_| format!("{label} is not hex"))?;
        out[index] = u8::from_str_radix(text, 16).map_err(|_| format!("{label} is not hex"))?;
    }
    Ok(out)
}

#[derive(Clone, Debug)]
struct CtLogTrust {
    spki: Vec<u8>,
    operator: String,
}

fn load_ct_logs(path: &Path) -> Result<HashMap<[u8; 32], CtLogTrust>, String> {
    let metadata = std::fs::metadata(path)
        .map_err(|error| format!("stat CT trust file {}: {error}", path.display()))?;
    if !metadata.is_file() {
        return Err(format!(
            "CT trust file {} is not a regular file",
            path.display()
        ));
    }
    if metadata.len() as usize > MAX_CT_TRUST_FILE_BYTES {
        return Err(format!("CT trust file {} is too large", path.display()));
    }
    let text = std::fs::read_to_string(path)
        .map_err(|error| format!("read CT trust file {}: {error}", path.display()))?;
    let mut logs = HashMap::new();
    for (line_number, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let log_id_text = parts
            .next()
            .ok_or_else(|| format!("CT trust file line {} is empty", line_number + 1))?;
        let key_text = parts.next().ok_or_else(|| {
            format!(
                "CT trust file line {} is missing the SPKI public key",
                line_number + 1
            )
        })?;
        // Optional trailing operator label is allowed (`operator=NAME` is
        // accepted as an explicit spelling); all remaining tokens form the
        // operator identity used by QAXON_CT_MIN_OPERATORS. Missing labels
        // default to the log id so every unnamed log is a distinct operator.
        let label = parts.collect::<Vec<_>>().join(" ");
        let log_id = decode_hex_exact::<32>(
            log_id_text.strip_prefix("0x").unwrap_or(log_id_text),
            "CT log id",
        )
        .map_err(|error| format!("CT trust file line {}: {error}", line_number + 1))?;
        let spki = base64::engine::general_purpose::STANDARD
            .decode(key_text.as_bytes())
            .map_err(|error| {
                format!(
                    "CT trust file line {}: invalid base64 SPKI: {error}",
                    line_number + 1
                )
            })?;
        if spki.is_empty() || spki.len() > 16 * 1024 {
            return Err(format!(
                "CT trust file line {} has an invalid SPKI length",
                line_number + 1
            ));
        }
        let derived = hash(MessageDigest::sha256(), &spki)
            .map_err(|error| format!("hash CT log key: {error}"))?;
        if derived.as_ref() != log_id.as_slice() {
            return Err(format!(
                "CT trust file line {} log id does not match its SPKI",
                line_number + 1
            ));
        }
        let operator = label
            .strip_prefix("operator=")
            .unwrap_or(label.as_str())
            .trim()
            .to_string();
        let operator = if operator.is_empty() {
            hex_bytes(&log_id)
        } else {
            operator
        };
        if let Some(existing) = logs.get(&log_id) {
            let existing: &CtLogTrust = existing;
            if existing.spki != spki {
                return Err(format!(
                    "CT trust file line {} has conflicting key for log id",
                    line_number + 1
                ));
            }
            if existing.operator != operator {
                return Err(format!(
                    "CT trust file line {} has conflicting operator for log id",
                    line_number + 1
                ));
            }
        } else {
            logs.insert(log_id, CtLogTrust { spki, operator });
        }
    }
    if logs.is_empty() {
        return Err(format!(
            "CT trust file {} contains no log keys",
            path.display()
        ));
    }
    Ok(logs)
}

fn find_issuer_certificate<'a>(
    leaf_der: &[u8],
    intermediates: &'a [Vec<u8>],
    roots: &'a [Vec<u8>],
) -> Result<&'a [u8], String> {
    let leaf = ParsedCertificate::parse(leaf_der)?;
    let issuer_raw = leaf.issuer_raw()?;
    let subject_raw = leaf.subject_raw()?;
    if issuer_raw == subject_raw {
        return Err("self-signed leaf certificates are not valid CT precertificate issuers".into());
    }
    let aki = leaf.authority_key_identifier()?;
    let mut matching_subject: Vec<(&'a [u8], ParsedCertificate<'a>)> = Vec::new();
    for candidate in intermediates.iter().chain(roots.iter()) {
        let parsed = ParsedCertificate::parse(candidate)?;
        if parsed.subject_raw()? == issuer_raw {
            matching_subject.push((candidate.as_slice(), parsed));
        }
    }
    if matching_subject.is_empty() {
        return Err("no issuer certificate available for embedded SCT verification".into());
    }
    if let Some(key_id) = aki {
        for (candidate, parsed) in &matching_subject {
            if parsed
                .subject_key_identifier()?
                .is_some_and(|ski| ski == key_id)
            {
                return Ok(candidate);
            }
        }
        return Err(
            "no issuer certificate matches the leaf Authority Key Identifier for embedded SCT verification"
                .into(),
        );
    }
    if matching_subject.len() == 1 {
        return Ok(matching_subject[0].0);
    }
    // Multiple certificates share the issuer name and the leaf has no AKI.
    // Disambiguate only when exactly one candidate verifies the leaf signature.
    let leaf_x509 = X509::from_der(leaf_der)
        .map_err(|error| format!("parse leaf certificate for issuer selection: {error}"))?;
    let mut verifying: Vec<&'a [u8]> = Vec::new();
    for (candidate, _) in &matching_subject {
        let Ok(x509) = X509::from_der(candidate) else {
            continue;
        };
        let Ok(public) = x509.public_key() else {
            continue;
        };
        if leaf_x509.verify(&public).unwrap_or(false) {
            verifying.push(candidate);
        }
    }
    if verifying.len() == 1 {
        return Ok(verifying[0]);
    }
    Err(
        "multiple issuer certificates match the leaf issuer name and none uniquely verifies it"
            .into(),
    )
}

fn collect_presented_scts(
    leaf_der: &[u8],
    policy: &CtPolicy,
    tls_sct_extension: &[u8],
    ocsp_response: &[u8],
) -> Result<Vec<ParsedSct>, String> {
    let mut scts = match parse_embedded_scts(leaf_der) {
        Ok(scts) => scts,
        Err(error) if error.contains("no embedded SCT extension") => Vec::new(),
        Err(error) => return Err(format!("invalid embedded SCT extension: {error}")),
    };
    if !tls_sct_extension.is_empty() {
        let presented = parse_tls_extension_scts(tls_sct_extension)
            .map_err(|error| format!("invalid TLS extension SCT list: {error}"))?;
        scts.extend(presented);
    }
    if !ocsp_response.is_empty() {
        match parse_ocsp_stapled_scts(ocsp_response) {
            Ok(presented) => scts.extend(presented),
            Err(error) if error.contains("no SCT extension") => {}
            Err(error) => return Err(format!("invalid OCSP-stapled SCT response: {error}")),
        }
    }
    if scts.is_empty() && policy.require {
        return Err(
            "certificate has no embedded, TLS-extension, or OCSP-stapled SCTs but QAXON_CT_REQUIRE=1"
                .into(),
        );
    }
    Ok(scts)
}

/// Verify a certificate's SCTs using an explicit policy and any SCTs presented
/// in the TLS extension or stapled OCSP response.
///
/// Returns the number of distinct valid trusted CT logs. Embedded, TLS
/// extension, and OCSP-stapled SCTs are all evaluated. When CT is not enabled
/// by the policy, returns `Ok(0)` without inspecting the certificate.
pub fn verify_certificate_ct_with_policy_and_transport(
    leaf_der: &[u8],
    intermediates: &[Vec<u8>],
    roots: &[Vec<u8>],
    policy: &CtPolicy,
    tls_sct_extension: &[u8],
    ocsp_response: &[u8],
) -> Result<usize, String> {
    if !policy.enabled() {
        return Ok(0);
    }
    let scts = collect_presented_scts(leaf_der, policy, tls_sct_extension, ocsp_response)?;
    if scts.is_empty() {
        return Ok(0);
    }
    let Some(trust_file) = policy.trust_file.as_deref() else {
        if policy.require {
            return Err("QAXON_CT_REQUIRE=1 requires QAXON_CT_LOG_TRUST_FILE".into());
        }
        return Ok(0);
    };
    let certificate = ParsedCertificate::parse(leaf_der)?;
    let (not_before, not_after) = certificate.validity_unix()?;
    let not_before_ms = u64::try_from(not_before)
        .ok()
        .and_then(|secs| secs.checked_mul(1000))
        .unwrap_or(0);
    let not_after_ms = u64::try_from(not_after)
        .ok()
        .and_then(|secs| secs.checked_mul(1000))
        .unwrap_or(0);
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0);
    if now_ms < not_before_ms {
        return Err("certificate is not yet valid under CT validity policy".into());
    }
    if now_ms > not_after_ms {
        return Err("certificate has expired under CT validity policy".into());
    }
    let skew_ms = policy.max_timestamp_skew_secs.saturating_mul(1000);
    let max_backdate_ms = policy.max_backdate_secs.saturating_mul(1000);
    let logs = load_ct_logs(trust_file)?;
    let issuer = find_issuer_certificate(leaf_der, intermediates, roots)?;
    let mut trusted_logs = HashSet::new();
    let mut trusted_operators = HashSet::new();
    for sct in &scts {
        if sct.timestamp_ms > now_ms.saturating_add(skew_ms) {
            return Err("SCT timestamp is in the future".into());
        }
        if sct.timestamp_ms > not_after_ms.saturating_add(skew_ms) {
            return Err("SCT timestamp is after certificate expiry".into());
        }
        if sct.timestamp_ms.saturating_add(max_backdate_ms) < not_before_ms
            || not_before_ms.saturating_add(max_backdate_ms) < sct.timestamp_ms
        {
            return Err(format!(
                "SCT timestamp is outside the configured certificate issuance window (QAXON_CT_MAX_BACKDATE_SECS={})",
                policy.max_backdate_secs
            ));
        }
        let Some(log) = logs.get(&sct.log_id) else {
            return Err(format!(
                "SCT was issued by CT log {} which is not pinned in QAXON_CT_LOG_TRUST_FILE",
                hex_bytes(&sct.log_id)
            ));
        };
        verify_precert_sct(leaf_der, issuer, sct, &log.spki)?;
        trusted_logs.insert(sct.log_id);
        trusted_operators.insert(log.operator.clone());
    }
    if policy.require && trusted_logs.len() < policy.min_scts {
        return Err(format!(
            "certificate has {} valid trusted SCTs but QAXON_CT_MIN_SCTS requires {}",
            trusted_logs.len(),
            policy.min_scts
        ));
    }
    if policy.require && trusted_operators.len() < policy.min_operators {
        return Err(format!(
            "certificate has {} distinct CT log operators but QAXON_CT_MIN_OPERATORS requires {}",
            trusted_operators.len(),
            policy.min_operators
        ));
    }
    Ok(trusted_logs.len())
}

/// Verify a certificate's embedded SCTs using an explicit policy.
pub fn verify_certificate_ct_with_policy(
    leaf_der: &[u8],
    intermediates: &[Vec<u8>],
    roots: &[Vec<u8>],
    policy: &CtPolicy,
) -> Result<usize, String> {
    verify_certificate_ct_with_policy_and_transport(
        leaf_der,
        intermediates,
        roots,
        policy,
        &[],
        &[],
    )
}

/// Verify a server certificate's SCTs (embedded, TLS extension, or stapled
/// OCSP) using the process environment.
pub fn verify_certificate_ct_with_transport(
    leaf_der: &[u8],
    intermediates: &[Vec<u8>],
    roots: &[Vec<u8>],
    tls_sct_extension: &[u8],
    ocsp_response: &[u8],
) -> Result<usize, String> {
    let policy = CtPolicy::from_env()?;
    if !policy.enabled() {
        return Ok(0);
    }
    verify_certificate_ct_with_policy_and_transport(
        leaf_der,
        intermediates,
        roots,
        &policy,
        tls_sct_extension,
        ocsp_response,
    )
}

/// Verify a server certificate's embedded SCTs using the process environment.
pub fn verify_certificate_ct(
    leaf_der: &[u8],
    intermediates: &[Vec<u8>],
    roots: &[Vec<u8>],
) -> Result<usize, String> {
    let policy = CtPolicy::from_env()?;
    verify_certificate_ct_with_policy(leaf_der, intermediates, roots, &policy)
}

/// Verify a client certificate's embedded SCTs using the process environment.
/// Client-certificate enforcement is opt-in via `QAXON_CT_REQUIRE_CLIENT`.
pub fn verify_client_certificate_ct(
    leaf_der: &[u8],
    intermediates: &[Vec<u8>],
    roots: &[Vec<u8>],
) -> Result<usize, String> {
    let mut policy = CtPolicy::from_env()?;
    policy.require = policy.require_client;
    if !policy.enabled() {
        return Ok(0);
    }
    verify_certificate_ct_with_policy(leaf_der, intermediates, roots, &policy)
}

fn hex_bytes(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn malformed_sct_lists_fail_closed() {
        assert!(parse_tls_sct_list(&[]).is_err());
        assert!(parse_tls_sct_list(&[0, 1, 0]).is_err());
        assert!(parse_tls_sct_list(&[0, 2, 0, 0]).is_err());
        let mut too_short = vec![0u8; 1 + 32 + 8 + 2 + 2 + 2];
        too_short[0] = 0;
        let mut list = Vec::new();
        list.extend_from_slice(&(too_short.len() as u16).to_be_bytes());
        list.extend_from_slice(&too_short);
        let mut framed = Vec::new();
        framed.extend_from_slice(&(list.len() as u16).to_be_bytes());
        framed.extend_from_slice(&list);
        assert!(parse_tls_sct_list(&framed).is_err());
    }

    #[test]
    fn ct_policy_requires_trust_file_when_enforcing() {
        let old_require = std::env::var_os("QAXON_CT_REQUIRE");
        let old_trust = std::env::var_os("QAXON_CT_LOG_TRUST_FILE");
        std::env::set_var("QAXON_CT_REQUIRE", "1");
        std::env::remove_var("QAXON_CT_LOG_TRUST_FILE");
        assert!(CtPolicy::from_env().is_err());
        std::env::set_var("QAXON_CT_REQUIRE", "0");
        assert!(!CtPolicy::from_env().unwrap().require);
        match old_require {
            Some(value) => std::env::set_var("QAXON_CT_REQUIRE", value),
            None => std::env::remove_var("QAXON_CT_REQUIRE"),
        }
        match old_trust {
            Some(value) => std::env::set_var("QAXON_CT_LOG_TRUST_FILE", value),
            None => std::env::remove_var("QAXON_CT_LOG_TRUST_FILE"),
        }
    }
}
