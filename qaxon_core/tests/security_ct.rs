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
    AuthorityKeyIdentifier, BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectAlternativeName,
    SubjectKeyIdentifier,
};
use openssl::x509::{X509Builder, X509Extension, X509NameBuilder, X509};
use qaxon_core::ct::{
    merkle_consistency_proof, merkle_inclusion_proof, merkle_leaf_hash, merkle_node_hash,
    merkle_tree_hash, parse_embedded_scts, parse_ocsp_stapled_scts, parse_tls_extension_scts,
    verify_certificate_ct_with_policy, verify_certificate_ct_with_policy_and_transport,
    verify_merkle_consistency_proof, verify_merkle_inclusion_proof, verify_precert_sct,
    verify_signed_tree_head, verify_signed_tree_head_fresh, CtPolicy, SignedTreeHead,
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

fn der_seq(parts: &[&[u8]]) -> Vec<u8> {
    let total: usize = parts.iter().map(|part| part.len()).sum();
    let mut content = Vec::with_capacity(total);
    for part in parts {
        content.extend_from_slice(part);
    }
    der_tlv(0x30, &content)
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

const SCT_OID_DER: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0xd6, 0x79, 0x02, 0x04, 0x02];
const POISON_OID_DER: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0xd6, 0x79, 0x02, 0x04, 0x03];

fn cert_tbs_without_extension(cert_der: &[u8], remove_oid: &[u8]) -> Vec<u8> {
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
            let (_, ext_content, raw_ext) = read_tlv(exts_seq, &mut epos);
            let mut xpos = 0;
            let (_, oid, _) = read_tlv(ext_content, &mut xpos);
            if oid == remove_oid {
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

fn cert_tbs_without_sct(cert_der: &[u8]) -> Vec<u8> {
    cert_tbs_without_extension(cert_der, SCT_OID_DER)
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
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        Self::with_validity(now - 3600, now + 30 * 86400)
    }

    fn with_validity(not_before: i64, not_after: i64) -> Self {
        let serial =
            BigNum::from_u32(NEXT_SERIAL.fetch_add(1, std::sync::atomic::Ordering::Relaxed))
                .unwrap();
        Self {
            serial,
            not_before: Asn1Time::from_unix(not_before).unwrap(),
            not_after: Asn1Time::from_unix(not_after).unwrap(),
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
    build_leaf_template_with_options(
        ca_key,
        ca,
        leaf_key,
        template,
        sct_extension_contents,
        false,
        |_| {},
    )
}

fn build_leaf_template_with_options<F>(
    ca_key: &PKey<Private>,
    ca: &X509,
    leaf_key: &PKey<Private>,
    template: &LeafTemplate,
    sct_extension_contents: Option<&[u8]>,
    include_aki: bool,
    append_extra: F,
) -> X509
where
    F: FnOnce(&mut X509Builder),
{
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
    if include_aki {
        let aki = AuthorityKeyIdentifier::new()
            .keyid(true)
            .build(&builder.x509v3_context(Some(ca), None))
            .unwrap();
        builder.append_extension(aki).unwrap();
    }
    append_extra(&mut builder);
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

fn make_ca_with_subject_ski(cn: &str) -> (PKey<Private>, X509) {
    let key = new_key();
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", cn).unwrap();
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
    let ski = SubjectKeyIdentifier::new()
        .build(&builder.x509v3_context(None, None))
        .unwrap();
    builder.append_extension(ski).unwrap();
    builder.sign(&key, MessageDigest::sha256()).unwrap();
    (key, builder.build())
}

fn build_sct_tls_list(
    ca: &X509,
    log_specs: &[(&PKey<Private>, u64)],
    tbs: &[u8],
) -> (Vec<u8>, Vec<Vec<u8>>) {
    let issuer_spki = ca.public_key().unwrap().public_key_to_der().unwrap();
    let issuer_key_hash = hash(MessageDigest::sha256(), &issuer_spki).unwrap();
    let mut entries = Vec::new();
    let mut spkis = Vec::new();
    for (log_key, timestamp_ms) in log_specs {
        let log_spki = log_key.public_key_to_der().unwrap();
        let log_id = hash(MessageDigest::sha256(), &log_spki).unwrap();
        let mut signed_input = Vec::new();
        signed_input.push(0u8); // v1
        signed_input.push(0u8); // certificate_timestamp
        signed_input.extend_from_slice(&timestamp_ms.to_be_bytes());
        signed_input.extend_from_slice(&1u16.to_be_bytes()); // precert_entry
        signed_input.extend_from_slice(issuer_key_hash.as_ref());
        signed_input.extend_from_slice(tbs);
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
        let mut entry = Vec::new();
        entry.extend_from_slice(&(sct.len() as u16).to_be_bytes());
        entry.extend_from_slice(&sct);
        entries.extend_from_slice(&entry);
        spkis.push(log_spki);
    }
    let mut tls_list = Vec::new();
    tls_list.extend_from_slice(&(entries.len() as u16).to_be_bytes());
    tls_list.extend_from_slice(&entries);
    (tls_list, spkis)
}

fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

fn sct_extension_for_tbs(ca: &X509, log_key: &PKey<Private>, tbs: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let (tls_list, spkis) = build_sct_tls_list(ca, &[(log_key, now_millis())], tbs);
    assert_eq!(spkis.len(), 1);
    // X.509 extension value for CT is a DER OCTET STRING wrapping the TLS list.
    (der_tlv(0x04, &tls_list), spkis.into_iter().next().unwrap())
}

fn make_leaf_with_sct_specs(
    ca_key: &PKey<Private>,
    ca: &X509,
    leaf_key: &PKey<Private>,
    template: &LeafTemplate,
    log_specs: &[(&PKey<Private>, u64)],
) -> (X509, Vec<Vec<u8>>, Vec<u8>) {
    let precert = build_leaf_template(ca_key, ca, leaf_key, template, None);
    let tbs = cert_tbs_without_sct(&precert.to_der().unwrap());
    let (tls_list, spkis) = build_sct_tls_list(ca, log_specs, &tbs);
    let ext_contents = der_tlv(0x04, &tls_list);
    let leaf = build_leaf_template(ca_key, ca, leaf_key, template, Some(&ext_contents));
    (leaf, spkis, tls_list)
}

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
    let (ext_contents, log_spki) = sct_extension_for_tbs(ca, log_key, &tbs);
    let leaf = build_leaf_template(ca_key, ca, leaf_key, &template, Some(&ext_contents));
    let leaf_der = leaf.to_der().unwrap();
    let parsed = parse_embedded_scts(&leaf_der).unwrap();
    assert_eq!(parsed.len(), 1);
    (leaf, log_spki)
}

fn write_trust_entries(dir: &TempDir, entries: &[(&str, &[u8], &str)]) -> PathBuf {
    let path = dir.0.join("ct_logs.txt");
    let mut text = String::new();
    for (log_id, spki, operator) in entries {
        use base64::Engine as _;
        text.push_str(log_id);
        text.push(' ');
        text.push_str(&base64::engine::general_purpose::STANDARD.encode(spki));
        text.push(' ');
        text.push_str(operator);
        text.push('\n');
    }
    std::fs::write(&path, text).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    path
}

fn write_trust(dir: &TempDir, entries: &[(&str, &[u8])]) -> PathBuf {
    let entries: Vec<(&str, &[u8], &str)> = entries
        .iter()
        .map(|(id, spki)| (*id, *spki, "test-log"))
        .collect();
    write_trust_entries(dir, &entries)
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
        min_operators: 1,
        max_backdate_secs: 86_400,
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
        min_operators: 1,
        max_backdate_secs: 86_400,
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

#[test]
fn real_shaped_poison_precertificate_tbs_reconstruction_verifies() {
    let dir = temp_dir("poison");
    let (ca_key, ca) = make_ca();
    let leaf_key = new_key();
    let log_key = new_key();
    let template = LeafTemplate::new();

    // RFC 6962 precertificate: end-entity TBS plus critical poison extension
    // whose extnValue contains DER NULL. The PreCert.tbs_certificate signed by
    // the CT log omits the poison extension, matching final TBS - SCT ext.
    let precert = build_leaf_template_with_options(
        &ca_key,
        &ca,
        &leaf_key,
        &template,
        None,
        false,
        |builder| {
            let oid = Asn1Object::from_str("1.3.6.1.4.1.11129.2.4.3").unwrap();
            let null = Asn1OctetString::new_from_bytes(&[0x05, 0x00]).unwrap();
            let poison = X509Extension::new_from_der(&oid, true, &null).unwrap();
            builder.append_extension(poison).unwrap();
        },
    );
    let precert_der = precert.to_der().unwrap();
    assert!(precert_der
        .windows(POISON_OID_DER.len())
        .any(|window| window == POISON_OID_DER));
    let precert_tbs_without_poison = cert_tbs_without_extension(&precert_der, POISON_OID_DER);
    let (ext_contents, log_spki) =
        sct_extension_for_tbs(&ca, &log_key, &precert_tbs_without_poison);
    let leaf = build_leaf_template_with_options(
        &ca_key,
        &ca,
        &leaf_key,
        &template,
        Some(&ext_contents),
        false,
        |_| {},
    );
    let leaf_der = leaf.to_der().unwrap();
    assert!(!leaf_der
        .windows(POISON_OID_DER.len())
        .any(|window| window == POISON_OID_DER));
    assert_eq!(cert_tbs_without_sct(&leaf_der), precert_tbs_without_poison);

    let log_id = hex(&hash(MessageDigest::sha256(), &log_spki).unwrap());
    let trust = write_trust(&dir, &[(&log_id, &log_spki)]);
    let policy = CtPolicy {
        require: true,
        min_scts: 1,
        trust_file: Some(trust),
        require_client: false,
        max_timestamp_skew_secs: 300,
        min_operators: 1,
        max_backdate_secs: 86_400,
    };
    let ca_der = ca.to_der().unwrap();
    assert_eq!(
        verify_certificate_ct_with_policy(&leaf_der, &[], std::slice::from_ref(&ca_der), &policy)
            .unwrap(),
        1
    );
    let parsed = parse_embedded_scts(&leaf_der).unwrap();
    verify_precert_sct(&leaf_der, &ca_der, &parsed[0], &log_spki).unwrap();
}

#[test]
fn issuer_selection_uses_authority_key_identifier_for_cross_signed_subjects() {
    let dir = temp_dir("aki");
    let (wrong_ca_key, wrong_ca) = make_ca_with_subject_ski("CT Cross CA");
    let (right_ca_key, right_ca) = make_ca_with_subject_ski("CT Cross CA");
    let _ = wrong_ca_key;
    let leaf_key = new_key();
    let log_key = new_key();
    let template = LeafTemplate::new();
    let precert = build_leaf_template_with_options(
        &right_ca_key,
        &right_ca,
        &leaf_key,
        &template,
        None,
        true,
        |_| {},
    );
    let precert_der = precert.to_der().unwrap();
    let tbs = cert_tbs_without_sct(&precert_der);
    let (ext_contents, log_spki) = sct_extension_for_tbs(&right_ca, &log_key, &tbs);
    let leaf = build_leaf_template_with_options(
        &right_ca_key,
        &right_ca,
        &leaf_key,
        &template,
        Some(&ext_contents),
        true,
        |_| {},
    );
    let leaf_der = leaf.to_der().unwrap();
    let wrong_ca_der = wrong_ca.to_der().unwrap();
    let right_ca_der = right_ca.to_der().unwrap();
    let log_id = hex(&hash(MessageDigest::sha256(), &log_spki).unwrap());
    let trust = write_trust(&dir, &[(&log_id, &log_spki)]);
    let policy = CtPolicy {
        require: true,
        min_scts: 1,
        trust_file: Some(trust),
        require_client: false,
        max_timestamp_skew_secs: 300,
        min_operators: 1,
        max_backdate_secs: 86_400,
    };
    // Both CAs share the same subject DN; the wrong one is listed first.
    // Without AKI matching the first subject match would be selected and the
    // SCT issuer_key_hash check would fail.
    assert_eq!(
        verify_certificate_ct_with_policy(
            &leaf_der,
            std::slice::from_ref(&wrong_ca_der),
            std::slice::from_ref(&right_ca_der),
            &policy
        )
        .unwrap(),
        1
    );
    // Offering only the other cross-signed CA fails closed.
    let error = verify_certificate_ct_with_policy(
        &leaf_der,
        &[],
        std::slice::from_ref(&wrong_ca_der),
        &policy,
    )
    .unwrap_err();
    assert!(error.contains("Authority Key Identifier"), "{error}");
}

fn ocsp_response_with_sct_list(tls_list: &[u8], in_response_extensions: bool) -> Vec<u8> {
    let ocsp_basic_oid = [0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x01];
    let ocsp_sct_oid = [0x2b, 0x06, 0x01, 0x04, 0x01, 0xd6, 0x79, 0x02, 0x04, 0x05];
    let ecdsa_sha256_oid = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
    let sha1_oid = [0x2b, 0x0e, 0x03, 0x02, 0x1a];
    let generalized_time = b"20260101000000Z";
    let extension = der_seq(&[
        &der_tlv(0x06, &ocsp_sct_oid),
        // extnValue OCTET STRING contains the DER OCTET STRING wrapper around
        // the TLS SignedCertificateTimestampList, as RFC 6962 specifies.
        &der_tlv(0x04, &der_tlv(0x04, tls_list)),
    ]);
    let extensions_wrapper = der_tlv(0xa1, &der_seq(&[&extension]));
    let cert_id = der_seq(&[
        &der_seq(&[&der_tlv(0x06, &sha1_oid)]),
        &der_tlv(0x04, &[0u8; 20]),
        &der_tlv(0x04, &[0u8; 20]),
        &der_tlv(0x02, &[1]),
    ]);
    let mut single_parts = vec![cert_id, der_tlv(0x80, &[]), der_tlv(0x18, generalized_time)];
    if !in_response_extensions {
        single_parts.push(extensions_wrapper.clone());
    }
    let responses = der_seq(&[&der_seq(
        &single_parts.iter().map(Vec::as_slice).collect::<Vec<_>>(),
    )]);
    let mut response_data_parts = vec![
        der_tlv(0xa2, &der_tlv(0x04, &[0x11u8; 20])),
        der_tlv(0x18, generalized_time),
        responses,
    ];
    if in_response_extensions {
        response_data_parts.push(extensions_wrapper);
    }
    let response_data = der_seq(
        &response_data_parts
            .iter()
            .map(Vec::as_slice)
            .collect::<Vec<_>>(),
    );
    let basic = der_seq(&[
        &response_data,
        &der_seq(&[&der_tlv(0x06, &ecdsa_sha256_oid)]),
        &der_tlv(0x03, &[0x00, 0x01]),
    ]);
    let response_bytes = der_seq(&[&der_tlv(0x06, &ocsp_basic_oid), &der_tlv(0x04, &basic)]);
    der_seq(&[&der_tlv(0x0a, &[0]), &der_tlv(0xa0, &response_bytes)])
}

#[test]
fn tls_extension_and_ocsp_stapled_scts_verify_with_policy() {
    let dir = temp_dir("transport_sct");
    let (ca_key, ca) = make_ca();
    let leaf_key = new_key();
    let log_key = new_key();
    let template = LeafTemplate::new();
    let precert = build_leaf_template(&ca_key, &ca, &leaf_key, &template, None);
    let tbs = cert_tbs_without_sct(&precert.to_der().unwrap());
    let (tls_list, spkis) = build_sct_tls_list(&ca, &[(&log_key, now_millis())], &tbs);
    assert_eq!(spkis.len(), 1);
    let leaf = build_leaf_template(&ca_key, &ca, &leaf_key, &template, None);
    let leaf_der = leaf.to_der().unwrap();
    let ca_der = ca.to_der().unwrap();
    let log_spki = &spkis[0];
    let log_id = hex(&hash(MessageDigest::sha256(), log_spki).unwrap());
    let trust = write_trust(&dir, &[(&log_id, log_spki)]);
    let policy = CtPolicy {
        require: true,
        min_scts: 1,
        trust_file: Some(trust),
        require_client: false,
        max_timestamp_skew_secs: 300,
        min_operators: 1,
        max_backdate_secs: 86_400,
    };
    let roots = vec![ca_der.clone()];

    // No embedded SCT and no transport SCT fails closed.
    let error =
        verify_certificate_ct_with_policy_and_transport(&leaf_der, &[], &roots, &policy, &[], &[])
            .unwrap_err();
    assert!(error.contains("no embedded"), "{error}");

    // RFC 6962 TLS extension SCT list.
    let parsed_tls = parse_tls_extension_scts(&tls_list).unwrap();
    assert_eq!(parsed_tls.len(), 1);
    assert_eq!(
        verify_certificate_ct_with_policy_and_transport(
            &leaf_der,
            &[],
            &roots,
            &policy,
            &tls_list,
            &[],
        )
        .unwrap(),
        1
    );

    // OCSP-stapled SCT extension in SingleResponse.singleExtensions.
    let ocsp_single = ocsp_response_with_sct_list(&tls_list, false);
    assert_eq!(parse_ocsp_stapled_scts(&ocsp_single).unwrap().len(), 1);
    assert_eq!(
        verify_certificate_ct_with_policy_and_transport(
            &leaf_der,
            &[],
            &roots,
            &policy,
            &[],
            &ocsp_single,
        )
        .unwrap(),
        1
    );

    // OCSP-stapled SCT extension in ResponseData.responseExtensions.
    let ocsp_response = ocsp_response_with_sct_list(&tls_list, true);
    assert_eq!(parse_ocsp_stapled_scts(&ocsp_response).unwrap().len(), 1);
    assert_eq!(
        verify_certificate_ct_with_policy_and_transport(
            &leaf_der,
            &[],
            &roots,
            &policy,
            &[],
            &ocsp_response,
        )
        .unwrap(),
        1
    );

    // Malformed transport SCT lists fail closed instead of being ignored.
    let error = verify_certificate_ct_with_policy_and_transport(
        &leaf_der,
        &[],
        &roots,
        &policy,
        &[0, 3, 0],
        &[],
    )
    .unwrap_err();
    assert!(error.contains("TLS extension SCT list"), "{error}");
    let malformed_ocsp = der_seq(&[
        &der_tlv(0x0a, &[0]),
        &der_tlv(0xa0, &der_seq(&[&der_tlv(0x04, &[1, 2, 3])])),
    ]);
    let error = verify_certificate_ct_with_policy_and_transport(
        &leaf_der,
        &[],
        &roots,
        &policy,
        &[],
        &malformed_ocsp,
    )
    .unwrap_err();
    assert!(error.contains("OCSP-stapled SCT"), "{error}");

    // Embedded-SCT export helper rejects malformed embedded extensions.
    assert!(
        qaxon_core::ct::embedded_sct_list_for_tls_extension(&leaf_der)
            .unwrap()
            .is_none()
    );
}

#[test]
fn ct_timestamp_validity_and_operator_diversity_policies() {
    let dir = temp_dir("timestamp_operator");
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let now_ms = now_millis();
    let (ca_key, ca) = make_ca();
    let leaf_key = new_key();
    let log_key_a = new_key();
    let log_key_b = new_key();
    let ca_der = ca.to_der().unwrap();
    let roots = vec![ca_der.clone()];

    let make_policy =
        |trust: PathBuf, min_scts: usize, min_operators: usize, max_backdate_secs: u64| CtPolicy {
            require: true,
            min_scts,
            trust_file: Some(trust),
            require_client: false,
            max_timestamp_skew_secs: 300,
            min_operators,
            max_backdate_secs,
        };

    // Expired certificate.
    let expired_template = LeafTemplate::with_validity(now - 7200, now - 3600);
    let (expired_leaf, spkis, _) = make_leaf_with_sct_specs(
        &ca_key,
        &ca,
        &leaf_key,
        &expired_template,
        &[(&log_key_a, ((now - 5400) * 1000) as u64)],
    );
    let log_id_a = hex(&hash(MessageDigest::sha256(), &spkis[0]).unwrap());
    let trust = write_trust(&dir, &[(&log_id_a, &spkis[0])]);
    let error = verify_certificate_ct_with_policy(
        &expired_leaf.to_der().unwrap(),
        &[],
        &roots,
        &make_policy(trust.clone(), 1, 1, 86_400),
    )
    .unwrap_err();
    assert!(error.contains("expired"), "{error}");

    // Not-yet-valid certificate.
    let future_template = LeafTemplate::with_validity(now + 3600, now + 7200);
    let (future_leaf, spkis_future, _) = make_leaf_with_sct_specs(
        &ca_key,
        &ca,
        &leaf_key,
        &future_template,
        &[(&log_key_a, now_ms)],
    );
    let future_trust = write_trust(
        &dir,
        &[(
            &hex(&hash(MessageDigest::sha256(), &spkis_future[0]).unwrap()),
            &spkis_future[0],
        )],
    );
    let error = verify_certificate_ct_with_policy(
        &future_leaf.to_der().unwrap(),
        &[],
        &roots,
        &make_policy(future_trust, 1, 1, 86_400),
    )
    .unwrap_err();
    assert!(error.contains("not yet valid"), "{error}");

    // SCT timestamp far in the future.
    let valid_template = LeafTemplate::new();
    let (future_sct_leaf, _spkis, _) = make_leaf_with_sct_specs(
        &ca_key,
        &ca,
        &leaf_key,
        &valid_template,
        &[(&log_key_a, now_ms + 3_600_000)],
    );
    let error = verify_certificate_ct_with_policy(
        &future_sct_leaf.to_der().unwrap(),
        &[],
        &roots,
        &make_policy(trust.clone(), 1, 1, 86_400),
    )
    .unwrap_err();
    assert!(error.contains("future"), "{error}");

    // Certificate notBefore far earlier than the SCT timestamp exceeds the
    // configured maximum backdating window.
    let (backdated_leaf, spkis_backdated, _) = make_leaf_with_sct_specs(
        &ca_key,
        &ca,
        &leaf_key,
        &LeafTemplate::with_validity(now - 3 * 86_400, now + 86_400),
        &[(&log_key_a, now_ms)],
    );
    let backdated_trust = write_trust(
        &dir,
        &[(
            &hex(&hash(MessageDigest::sha256(), &spkis_backdated[0]).unwrap()),
            &spkis_backdated[0],
        )],
    );
    let error = verify_certificate_ct_with_policy(
        &backdated_leaf.to_der().unwrap(),
        &[],
        &roots,
        &make_policy(backdated_trust, 1, 1, 86_400),
    )
    .unwrap_err();
    assert!(error.contains("issuance window"), "{error}");

    // Two logs controlled by the same operator do not satisfy operator
    // diversity, while two distinct operators do.
    let (two_sct_leaf, spkis_two, _) = make_leaf_with_sct_specs(
        &ca_key,
        &ca,
        &leaf_key,
        &valid_template,
        &[(&log_key_a, now_ms), (&log_key_b, now_ms)],
    );
    let log_id_a = hex(&hash(MessageDigest::sha256(), &spkis_two[0]).unwrap());
    let log_id_b = hex(&hash(MessageDigest::sha256(), &spkis_two[1]).unwrap());
    let same_operator = write_trust_entries(
        &dir,
        &[
            (&log_id_a, &spkis_two[0], "operator-a"),
            (&log_id_b, &spkis_two[1], "operator-a"),
        ],
    );
    let error = verify_certificate_ct_with_policy(
        &two_sct_leaf.to_der().unwrap(),
        &[],
        &roots,
        &make_policy(same_operator, 2, 2, 86_400),
    )
    .unwrap_err();
    assert!(error.contains("operators"), "{error}");
    let distinct_operators = write_trust_entries(
        &dir,
        &[
            (&log_id_a, &spkis_two[0], "operator-a"),
            (&log_id_b, &spkis_two[1], "operator-b"),
        ],
    );
    assert_eq!(
        verify_certificate_ct_with_policy(
            &two_sct_leaf.to_der().unwrap(),
            &[],
            &roots,
            &make_policy(distinct_operators, 2, 2, 86_400),
        )
        .unwrap(),
        2
    );
}

#[test]
fn merkle_inclusion_consistency_and_signed_tree_head_auditing() {
    let leaf_hashes: Vec<[u8; 32]> = (0..17u8)
        .map(|index| merkle_leaf_hash(&[b'L', index]).unwrap())
        .collect();
    // RFC 6962 2.1.5 example shape for a 7-leaf tree: inclusion proof for leaf
    // 0 is [leaf1, H(leaf2,leaf3), H(H(leaf4,leaf5),leaf6)].
    let seven = &leaf_hashes[..7];
    assert_eq!(
        merkle_inclusion_proof(seven, 0).unwrap(),
        vec![
            seven[1],
            merkle_node_hash(&seven[2], &seven[3]).unwrap(),
            merkle_node_hash(&merkle_node_hash(&seven[4], &seven[5]).unwrap(), &seven[6],).unwrap(),
        ]
    );
    for size in 1..=leaf_hashes.len() {
        let tree = &leaf_hashes[..size];
        let root = merkle_tree_hash(tree).unwrap();
        for index in 0..size {
            let proof = merkle_inclusion_proof(tree, index).unwrap();
            verify_merkle_inclusion_proof(&tree[index], index as u64, size as u64, &proof, &root)
                .unwrap();
            let mut tampered = proof.clone();
            if let Some(first) = tampered.first_mut() {
                first[0] ^= 1;
                assert!(verify_merkle_inclusion_proof(
                    &tree[index],
                    index as u64,
                    size as u64,
                    &tampered,
                    &root,
                )
                .is_err());
            }
            let mut bad_root = root;
            bad_root[0] ^= 1;
            assert!(verify_merkle_inclusion_proof(
                &tree[index],
                index as u64,
                size as u64,
                &proof,
                &bad_root,
            )
            .is_err());
            let mut trailing = proof.clone();
            trailing.push([0u8; 32]);
            assert!(verify_merkle_inclusion_proof(
                &tree[index],
                index as u64,
                size as u64,
                &trailing,
                &root,
            )
            .is_err());
        }
        for old_size in 1..size {
            let old_tree = &leaf_hashes[..old_size];
            let old_root = merkle_tree_hash(old_tree).unwrap();
            let proof = merkle_consistency_proof(tree, old_size).unwrap();
            verify_merkle_consistency_proof(old_size as u64, size as u64, &old_root, &root, &proof)
                .unwrap();
            let mut bad_proof = proof.clone();
            if let Some(first) = bad_proof.first_mut() {
                first[1] ^= 1;
                assert!(verify_merkle_consistency_proof(
                    old_size as u64,
                    size as u64,
                    &old_root,
                    &root,
                    &bad_proof,
                )
                .is_err());
            }
            assert!(verify_merkle_consistency_proof(
                old_size as u64,
                size as u64,
                &root,
                &root,
                &proof,
            )
            .is_err());
            assert!(verify_merkle_consistency_proof(
                size as u64,
                old_size as u64,
                &root,
                &old_root,
                &proof,
            )
            .is_err());
        }
        let same_root = root;
        verify_merkle_consistency_proof(size as u64, size as u64, &root, &same_root, &[]).unwrap();
        assert!(verify_merkle_consistency_proof(
            size as u64,
            size as u64,
            &root,
            &same_root,
            &[[1u8; 32]],
        )
        .is_err());
    }

    // Signed Tree Head verification and timestamp freshness.
    let log_key = new_key();
    let log_spki = log_key.public_key_to_der().unwrap();
    let log_id: [u8; 32] = hash(MessageDigest::sha256(), &log_spki)
        .unwrap()
        .as_ref()
        .try_into()
        .unwrap();
    let root_hash = merkle_tree_hash(&leaf_hashes[..7]).unwrap();
    let timestamp_ms = now_millis();
    let mut signed_input = Vec::new();
    signed_input.push(0u8);
    signed_input.push(1u8);
    signed_input.extend_from_slice(&timestamp_ms.to_be_bytes());
    signed_input.extend_from_slice(&7u64.to_be_bytes());
    signed_input.extend_from_slice(&root_hash);
    let mut signer = Signer::new(MessageDigest::sha256(), &log_key).unwrap();
    signer.update(&signed_input).unwrap();
    let signature = signer.sign_to_vec().unwrap();
    let sth = SignedTreeHead {
        version: 0,
        signature_type: 1,
        timestamp_ms,
        tree_size: 7,
        root_hash,
        hash_algorithm: 4,
        signature_algorithm: 3,
        signature,
    };
    verify_signed_tree_head(&sth, &log_id, &log_spki).unwrap();
    verify_signed_tree_head_fresh(&sth, &log_id, &log_spki, timestamp_ms + 1000, 300_000).unwrap();
    assert!(
        verify_signed_tree_head_fresh(&sth, &log_id, &log_spki, timestamp_ms - 1000, 300).is_err()
    );
    let mut tampered = sth.clone();
    tampered.root_hash[0] ^= 1;
    assert!(verify_signed_tree_head(&tampered, &log_id, &log_spki).is_err());
    let mut bad_id = log_id;
    bad_id[0] ^= 1;
    assert!(verify_signed_tree_head(&sth, &bad_id, &log_spki).is_err());
    let mut bad_type = sth.clone();
    bad_type.signature_type = 0;
    assert!(verify_signed_tree_head(&bad_type, &log_id, &log_spki).is_err());
}
