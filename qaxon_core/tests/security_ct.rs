//! Certificate Transparency SCT parsing, log trust pinning, and enforcement.

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use openssl::asn1::{Asn1Object, Asn1OctetString, Asn1Time};
use openssl::bn::BigNum;
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::{hash, MessageDigest};
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private};
use openssl::sign::Signer;
use openssl::x509::extension::{
    BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectAlternativeName,
};
use openssl::x509::{X509Builder, X509Extension, X509NameBuilder, X509};
use qaxon_core::ct::{
    parse_embedded_scts, verify_certificate_ct_with_policy, verify_precert_sct, CtPolicy,
};

static NEXT_SERIAL: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0x7000);

struct TempDir(PathBuf);
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn temp_dir(label: &str) -> TempDir {
    let path = std::env::temp_dir().join(format!("qaxon_ct_test_{}_{}", std::process::id(), label));
    let _ = std::fs::remove_dir_all(&path);
    std::fs::create_dir_all(&path).unwrap();
    TempDir(path)
}

fn new_key() -> PKey<Private> {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap()
}

fn der_len(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![len as u8]
    } else if len <= 0xff {
        vec![0x81, len as u8]
    } else if len <= 0xffff {
        vec![0x82, (len >> 8) as u8, len as u8]
    } else {
        vec![0x83, (len >> 16) as u8, (len >> 8) as u8, len as u8]
    }
}

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend_from_slice(&der_len(content.len()));
    out.extend_from_slice(content);
    out
}

fn read_tlv<'a>(data: &'a [u8], pos: &mut usize) -> (u8, &'a [u8], &'a [u8]) {
    let start = *pos;
    let tag = data[*pos];
    *pos += 1;
    let first = data[*pos];
    *pos += 1;
    let len = if first & 0x80 == 0 {
        first as usize
    } else {
        let count = (first & 0x7f) as usize;
        let mut value = 0usize;
        for _ in 0..count {
            value = (value << 8) | data[*pos] as usize;
            *pos += 1;
        }
        value
    };
    let content = &data[*pos..*pos + len];
    *pos += len;
    (tag, content, &data[start..*pos])
}

fn cert_tbs_without_sct(cert_der: &[u8]) -> Vec<u8> {
    let mut pos = 0;
    let (_, cert_content, _) = read_tlv(cert_der, &mut pos);
    let mut cpos = 0;
    let (_, tbs, _) = read_tlv(cert_content, &mut cpos);
    let mut fields: Vec<(u8, &[u8], &[u8])> = Vec::new();
    let mut tpos = 0;
    while tpos < tbs.len() {
        let field = read_tlv(tbs, &mut tpos);
        fields.push(field);
    }
    let mut rebuilt = Vec::new();
    for (tag, content, raw) in fields {
        if tag != 0xa3 {
            rebuilt.extend_from_slice(raw);
            continue;
        }
        let mut wpos = 0;
        let (_, exts_seq, _) = read_tlv(content, &mut wpos);
        let mut epos = 0;
        let mut kept = Vec::new();
        while epos < exts_seq.len() {
            let before = epos;
            let (_, ext_content, raw_ext) = read_tlv(exts_seq, &mut epos);
            let _ = ext_content;
            let mut xpos = 0;
            let (_, oid, _) = read_tlv(raw_ext, &mut xpos);
            if oid == [0x2b, 0x06, 0x01, 0x04, 0x01, 0xd6, 0x79, 0x02, 0x04, 0x02] {
                let _ = before;
                continue;
            }
            kept.extend_from_slice(raw_ext);
        }
        if !kept.is_empty() {
            let seq = der_tlv(0x30, &kept);
            rebuilt.extend_from_slice(&der_tlv(0xa3, &seq));
        }
    }
    der_tlv(0x30, &rebuilt)
}

fn make_ca() -> (PKey<Private>, X509) {
    let key = new_key();
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", "CT Test CA").unwrap();
    let name = name.build();
    let serial = BigNum::from_u32(NEXT_SERIAL.fetch_add(1, std::sync::atomic::Ordering::Relaxed))
        .unwrap()
        .to_asn1_integer()
        .unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let mut builder = X509Builder::new().unwrap();
    builder.set_version(2).unwrap();
    builder.set_serial_number(&serial).unwrap();
    builder.set_subject_name(&name).unwrap();
    builder.set_issuer_name(&name).unwrap();
    builder.set_pubkey(&key).unwrap();
    builder
        .set_not_before(&Asn1Time::from_unix(now - 86400).unwrap())
        .unwrap();
    builder
        .set_not_after(&Asn1Time::from_unix(now + 3650 * 86400).unwrap())
        .unwrap();
    builder
        .append_extension(BasicConstraints::new().critical().ca().build().unwrap())
        .unwrap();
    builder
        .append_extension(
            KeyUsage::new()
                .critical()
                .key_cert_sign()
                .crl_sign()
                .build()
                .unwrap(),
        )
        .unwrap();
    builder.sign(&key, MessageDigest::sha256()).unwrap();
    (key, builder.build())
}

struct LeafTemplate {
    serial: openssl::bn::BigNum,
    not_before: Asn1Time,
    not_after: Asn1Time,
}

impl LeafTemplate {
    fn new() -> Self {
        let serial =
            BigNum::from_u32(NEXT_SERIAL.fetch_add(1, std::sync::atomic::Ordering::Relaxed))
                .unwrap();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        Self {
            serial,
            not_before: Asn1Time::from_unix(now - 3600).unwrap(),
            not_after: Asn1Time::from_unix(now + 30 * 86400).unwrap(),
        }
    }
}

fn build_leaf_template(
    ca_key: &PKey<Private>,
    ca: &X509,
    leaf_key: &PKey<Private>,
    template: &LeafTemplate,
    sct_extension_contents: Option<&[u8]>,
) -> X509 {
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", "qaxon").unwrap();
    let name = name.build();
    let serial = template.serial.to_asn1_integer().unwrap();
    let mut builder = X509Builder::new().unwrap();
    builder.set_version(2).unwrap();
    builder.set_serial_number(&serial).unwrap();
    builder.set_subject_name(&name).unwrap();
    builder.set_issuer_name(ca.subject_name()).unwrap();
    builder.set_pubkey(leaf_key).unwrap();
    builder.set_not_before(&template.not_before).unwrap();
    builder.set_not_after(&template.not_after).unwrap();
    builder
        .append_extension(BasicConstraints::new().build().unwrap())
        .unwrap();
    builder
        .append_extension(
            KeyUsage::new()
                .critical()
                .digital_signature()
                .build()
                .unwrap(),
        )
        .unwrap();
    builder
        .append_extension(
            ExtendedKeyUsage::new()
                .server_auth()
                .client_auth()
                .build()
                .unwrap(),
        )
        .unwrap();
    let san = SubjectAlternativeName::new()
        .dns("qaxon")
        .build(&builder.x509v3_context(Some(ca), None))
        .unwrap();
    builder.append_extension(san).unwrap();
    if let Some(contents) = sct_extension_contents {
        let oid = Asn1Object::from_str("1.3.6.1.4.1.11129.2.4.2").unwrap();
        let octets = Asn1OctetString::new_from_bytes(contents).unwrap();
        let ext = X509Extension::new_from_der(&oid, false, &octets).unwrap();
        builder.append_extension(ext).unwrap();
    }
    builder.sign(ca_key, MessageDigest::sha256()).unwrap();
    builder.build()
}

fn build_leaf_without_sct(ca_key: &PKey<Private>, ca: &X509, leaf_key: &PKey<Private>) -> X509 {
    build_leaf_template(ca_key, ca, leaf_key, &LeafTemplate::new(), None)
}

/// Build a precertificate with the same fields as `build_leaf_without_sct`
/// and an embedded SCT list signed by `log_key` over the precertificate TBS.
fn make_leaf_with_sct(
    ca_key: &PKey<Private>,
    ca: &X509,
    leaf_key: &PKey<Private>,
    log_key: &PKey<Private>,
) -> (X509, Vec<u8>) {
    let template = LeafTemplate::new();
    let precert = build_leaf_template(ca_key, ca, leaf_key, &template, None);
    let precert_der = precert.to_der().unwrap();
    let tbs = cert_tbs_without_sct(&precert_der);
    let issuer_spki = ca.public_key().unwrap().public_key_to_der().unwrap();
    let issuer_key_hash = hash(MessageDigest::sha256(), &issuer_spki).unwrap();
    let log_spki = log_key.public_key_to_der().unwrap();
    let log_id = hash(MessageDigest::sha256(), &log_spki).unwrap();
    let timestamp_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let mut signed_input = Vec::new();
    signed_input.push(0u8); // v1
    signed_input.push(0u8); // certificate_timestamp
    signed_input.extend_from_slice(&timestamp_ms.to_be_bytes());
    signed_input.extend_from_slice(&1u16.to_be_bytes()); // precert_entry
    signed_input.extend_from_slice(issuer_key_hash.as_ref());
    signed_input.extend_from_slice(&tbs);
    signed_input.extend_from_slice(&0u16.to_be_bytes()); // empty extensions
    let mut signer = Signer::new(MessageDigest::sha256(), log_key).unwrap();
    signer.update(&signed_input).unwrap();
    let signature = signer.sign_to_vec().unwrap();
    let mut sct = Vec::new();
    sct.push(0u8);
    sct.extend_from_slice(log_id.as_ref());
    sct.extend_from_slice(&timestamp_ms.to_be_bytes());
    sct.extend_from_slice(&0u16.to_be_bytes());
    sct.push(4u8); // sha256
    sct.push(3u8); // ecdsa
    sct.extend_from_slice(&(signature.len() as u16).to_be_bytes());
    sct.extend_from_slice(&signature);
    let mut sct_list = Vec::new();
    sct_list.extend_from_slice(&(sct.len() as u16).to_be_bytes());
    sct_list.extend_from_slice(&sct);
    let mut tls_list = Vec::new();
    tls_list.extend_from_slice(&(sct_list.len() as u16).to_be_bytes());
    tls_list.extend_from_slice(&sct_list);
    // X.509 extension value for CT is a DER OCTET STRING wrapping the TLS list.
    let ext_contents = der_tlv(0x04, &tls_list);
    let leaf = build_leaf_template(ca_key, ca, leaf_key, &template, Some(&ext_contents));
    let leaf_der = leaf.to_der().unwrap();
    let parsed = parse_embedded_scts(&leaf_der).unwrap();
    assert_eq!(parsed.len(), 1);
    (leaf, log_spki)
}

fn write_trust(dir: &TempDir, entries: &[(&str, &[u8])]) -> PathBuf {
    let path = dir.0.join("ct_logs.txt");
    let mut text = String::new();
    for (log_id, spki) in entries {
        use base64::Engine as _;
        text.push_str(log_id);
        text.push(' ');
        text.push_str(&base64::engine::general_purpose::STANDARD.encode(spki));
        text.push_str(" test-log\n");
    }
    std::fs::write(&path, text).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    path
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[test]
fn embedded_sct_verifies_against_pinned_log_and_enforces_policy() {
    let dir = temp_dir("positive");
    let (ca_key, ca) = make_ca();
    let leaf_key = new_key();
    let log_key = new_key();
    let (leaf, log_spki) = make_leaf_with_sct(&ca_key, &ca, &leaf_key, &log_key);
    let leaf_der = leaf.to_der().unwrap();
    let ca_der = ca.to_der().unwrap();
    let log_id = hex(&hash(MessageDigest::sha256(), &log_spki).unwrap());
    let trust = write_trust(&dir, &[(&log_id, &log_spki)]);
    let policy = CtPolicy {
        require: true,
        min_scts: 1,
        trust_file: Some(trust.clone()),
        require_client: false,
        max_timestamp_skew_secs: 300,
    };
    assert_eq!(
        verify_certificate_ct_with_policy(&leaf_der, &[], std::slice::from_ref(&ca_der), &policy)
            .unwrap(),
        1
    );
    let parsed = parse_embedded_scts(&leaf_der).unwrap();
    assert_eq!(parsed[0].version, 0);
    assert_eq!(parsed[0].hash_algorithm, 4);
    assert_eq!(parsed[0].signature_algorithm, 3);
    verify_precert_sct(&leaf_der, &ca_der, &parsed[0], &log_spki).unwrap();

    // Missing SCT fails closed when CT is required.
    let no_sct = build_leaf_without_sct(&ca_key, &ca, &leaf_key);
    let no_sct_der = no_sct.to_der().unwrap();
    let error =
        verify_certificate_ct_with_policy(&no_sct_der, &[], std::slice::from_ref(&ca_der), &policy)
            .unwrap_err();
    assert!(error.contains("SCT"), "unexpected error: {error}");
    // Without the require flag but with no trust file configured, CT is off.
    let disabled = CtPolicy {
        require: false,
        min_scts: 1,
        trust_file: None,
        require_client: false,
        max_timestamp_skew_secs: 300,
    };
    assert_eq!(
        verify_certificate_ct_with_policy(
            &no_sct_der,
            &[],
            std::slice::from_ref(&ca_der),
            &disabled
        )
        .unwrap(),
        0
    );
    // Requiring two SCTs rejects a single-SCT certificate.
    let policy_two = CtPolicy {
        min_scts: 2,
        ..policy
    };
    assert!(verify_certificate_ct_with_policy(&leaf_der, &[], &[ca_der], &policy_two).is_err());

    // A trust file with a different log id does not authorize the SCT.
    let other_key = new_key();
    let other_spki = other_key.public_key_to_der().unwrap();
    let other_id = hex(&hash(MessageDigest::sha256(), &other_spki).unwrap());
    let wrong_trust = write_trust(&dir, &[(&other_id, &other_spki)]);
    let policy_wrong = CtPolicy {
        trust_file: Some(wrong_trust),
        ..policy
    };
    assert!(verify_certificate_ct_with_policy(
        &leaf_der,
        &[],
        &[ca.to_der().unwrap()],
        &policy_wrong
    )
    .is_err());
    // A tampered SCT signature fails closed.
    let mut bad = parsed[0].clone();
    let last = bad.signature.len() - 1;
    bad.signature[last] ^= 1;
    assert!(verify_precert_sct(&leaf_der, &ca.to_der().unwrap(), &bad, &log_spki).is_err());
}
