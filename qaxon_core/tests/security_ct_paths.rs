//! Certificate Transparency enforcement across classical signed HELLOs,
//! direct peer verification, and SROS2 keystore certificate loading.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use openssl::asn1::{Asn1Object, Asn1OctetString, Asn1Time};
use openssl::bn::BigNum;
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::{hash, MessageDigest};
use openssl::nid::Nid;
use openssl::pkcs7::{Pkcs7, Pkcs7Flags};
use openssl::pkey::{PKey, Private};
use openssl::sign::Signer;
use openssl::stack::Stack;
use openssl::x509::extension::{
    BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectAlternativeName,
};
use openssl::x509::{X509Builder, X509Extension, X509NameBuilder, X509};

use qaxon_core::security_config::{
    clear_tls_credentials_cache, daemon_id_from_certificate_fingerprint, tls_hello_auth_payload,
    verify_direct_peer_certificate_der, verify_peer_certificate_der, verify_tls_signed_payload,
    Keystore, TlsCredentials,
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};

static TEST_LOCK: Mutex<()> = Mutex::new(());

const ENV_NAMES: &[&str] = &[
    "QAXON_TLS_CA_FILE",
    "QAXON_TLS_CERT_FILE",
    "QAXON_TLS_KEY_FILE",
    "QAXON_TLS_SERVER_NAME",
    "QAXON_TLS_KEY_PROVIDER",
    "QAXON_TLS_PINNED_SHA256",
    "QAXON_CT_REQUIRE",
    "QAXON_CT_LOG_TRUST_FILE",
    "QAXON_CT_MIN_SCTS",
    "QAXON_CT_REQUIRE_CLIENT",
    "QAXON_CT_MAX_TIMESTAMP_SKEW_SECS",
    "QAXON_CT_MIN_OPERATORS",
    "QAXON_CT_MAX_BACKDATE_SECS",
    "ROS_SECURITY_KEYSTORE",
    "QAXON_TLS_ENCLAVE",
];

struct TempDir(PathBuf);
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn temp_dir(label: &str) -> TempDir {
    let path =
        std::env::temp_dir().join(format!("qaxon_ct_paths_{}_{}", std::process::id(), label));
    let _ = std::fs::remove_dir_all(&path);
    std::fs::create_dir_all(&path).unwrap();
    TempDir(path)
}

fn clear_env() {
    for name in ENV_NAMES {
        std::env::remove_var(name);
    }
    clear_tls_credentials_cache();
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

fn tbs_without_sct(cert_der: &[u8]) -> Vec<u8> {
    let mut pos = 0;
    let (_, cert_content, _) = read_tlv(cert_der, &mut pos);
    let mut cpos = 0;
    let (_, tbs, _) = read_tlv(cert_content, &mut cpos);
    let mut fields: Vec<(u8, &[u8], &[u8])> = Vec::new();
    let mut tpos = 0;
    while tpos < tbs.len() {
        fields.push(read_tlv(tbs, &mut tpos));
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
            if oid == [0x2b, 0x06, 0x01, 0x04, 0x01, 0xd6, 0x79, 0x02, 0x04, 0x02] {
                continue;
            }
            kept.extend_from_slice(raw_ext);
        }
        if !kept.is_empty() {
            rebuilt.extend_from_slice(&der_tlv(0xa3, &der_tlv(0x30, &kept)));
        }
    }
    der_tlv(0x30, &rebuilt)
}

fn make_ca() -> (PKey<Private>, X509) {
    let key = new_key();
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", "CT Paths Test CA").unwrap();
    let name = name.build();
    let serial = BigNum::from_u32(0x4100).unwrap().to_asn1_integer().unwrap();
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
    serial: BigNum,
    not_before: Asn1Time,
    not_after: Asn1Time,
}

impl LeafTemplate {
    fn new() -> Self {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        Self {
            serial: BigNum::from_u32(0x4200).unwrap(),
            not_before: Asn1Time::from_unix(now - 3600).unwrap(),
            not_after: Asn1Time::from_unix(now + 30 * 86400).unwrap(),
        }
    }
}

fn build_leaf(
    ca_key: &PKey<Private>,
    ca: &X509,
    leaf_key: &PKey<Private>,
    cn: &str,
    template: &LeafTemplate,
    sct_contents: Option<&[u8]>,
) -> X509 {
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", cn).unwrap();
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
    if let Some(contents) = sct_contents {
        let oid = Asn1Object::from_str("1.3.6.1.4.1.11129.2.4.2").unwrap();
        let octets = Asn1OctetString::new_from_bytes(contents).unwrap();
        let ext = X509Extension::new_from_der(&oid, false, &octets).unwrap();
        builder.append_extension(ext).unwrap();
    }
    builder.sign(ca_key, MessageDigest::sha256()).unwrap();
    builder.build()
}

fn issue_with_optional_sct(
    ca_key: &PKey<Private>,
    ca: &X509,
    leaf_key: &PKey<Private>,
    cn: &str,
    log_key: &PKey<Private>,
    include_sct: bool,
) -> (X509, Vec<u8>) {
    let (cert, log_spki, _) =
        issue_with_optional_sct_and_list(ca_key, ca, leaf_key, cn, log_key, include_sct);
    (cert, log_spki)
}

fn issue_with_optional_sct_and_list(
    ca_key: &PKey<Private>,
    ca: &X509,
    leaf_key: &PKey<Private>,
    cn: &str,
    log_key: &PKey<Private>,
    include_sct: bool,
) -> (X509, Vec<u8>, Vec<u8>) {
    let template = LeafTemplate::new();
    let precert = build_leaf(ca_key, ca, leaf_key, cn, &template, None);
    let precert_der = precert.to_der().unwrap();
    let tbs = tbs_without_sct(&precert_der);
    let issuer_spki = ca.public_key().unwrap().public_key_to_der().unwrap();
    let issuer_key_hash = hash(MessageDigest::sha256(), &issuer_spki).unwrap();
    let log_spki = log_key.public_key_to_der().unwrap();
    let log_id = hash(MessageDigest::sha256(), &log_spki).unwrap();
    let timestamp_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let mut signed_input = Vec::new();
    signed_input.push(0u8);
    signed_input.push(0u8);
    signed_input.extend_from_slice(&timestamp_ms.to_be_bytes());
    signed_input.extend_from_slice(&1u16.to_be_bytes());
    signed_input.extend_from_slice(issuer_key_hash.as_ref());
    signed_input.extend_from_slice(&tbs);
    signed_input.extend_from_slice(&0u16.to_be_bytes());
    let mut signer = Signer::new(MessageDigest::sha256(), log_key).unwrap();
    signer.update(&signed_input).unwrap();
    let signature = signer.sign_to_vec().unwrap();
    let mut sct = Vec::new();
    sct.push(0u8);
    sct.extend_from_slice(log_id.as_ref());
    sct.extend_from_slice(&timestamp_ms.to_be_bytes());
    sct.extend_from_slice(&0u16.to_be_bytes());
    sct.push(4u8);
    sct.push(3u8);
    sct.extend_from_slice(&(signature.len() as u16).to_be_bytes());
    sct.extend_from_slice(&signature);
    let mut sct_list = Vec::new();
    sct_list.extend_from_slice(&(sct.len() as u16).to_be_bytes());
    sct_list.extend_from_slice(&sct);
    let mut tls_list = Vec::new();
    tls_list.extend_from_slice(&(sct_list.len() as u16).to_be_bytes());
    tls_list.extend_from_slice(&sct_list);
    let ext_contents = der_tlv(0x04, &tls_list);
    let cert = if include_sct {
        build_leaf(ca_key, ca, leaf_key, cn, &template, Some(&ext_contents))
    } else {
        precert
    };
    (cert, log_spki, tls_list)
}

fn write_trust(dir: &TempDir, spki: &[u8]) -> PathBuf {
    let log_id: String = hash(MessageDigest::sha256(), spki)
        .unwrap()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let path = dir.0.join("ct_logs.txt");
    let text = format!(
        "{log_id} {} test-log\n",
        base64::engine::general_purpose::STANDARD.encode(spki)
    );
    std::fs::write(&path, text).unwrap();
    path
}

fn write_private(path: &Path, bytes: &[u8]) {
    std::fs::write(path, bytes).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

fn sign_smime(content: &[u8], cert: &X509, key: &PKey<Private>) -> Vec<u8> {
    let certs = Stack::new().unwrap();
    let flags = Pkcs7Flags::TEXT | Pkcs7Flags::DETACHED;
    Pkcs7::sign(cert, key, &certs, content, flags)
        .unwrap()
        .to_smime(content, flags)
        .unwrap()
}

fn governance_xml() -> String {
    r#"<dds><domain_access_rules><domain_rule><domains><id>0</id></domains><allow_unauthenticated_participants>false</allow_unauthenticated_participants><enable_join_access_control>true</enable_join_access_control></domain_rule></domain_access_rules></dds>"#.to_string()
}

fn permissions_xml(enclave: &str) -> String {
    format!(
        r#"<dds><permissions><grant name="{enclave}"><subject_name>CN={enclave}</subject_name><validity><not_before>2020-01-01T00:00:00</not_before><not_after>2099-01-01T00:00:00</not_after></validity><allow_rule><domains><id>0</id></domains><publish><topics><topic>rt/chatter</topic></topics></publish><subscribe><topics><topic>rt/chatter</topic></topics></subscribe></allow_rule><default>DENY</default></grant></permissions></dds>"#
    )
}

#[test]
fn ct_enforced_for_classical_hello_direct_peer_and_keystore_paths() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|error| error.into_inner());
    clear_env();
    let dir = temp_dir("all");
    let (ca_key, ca) = make_ca();
    let log_key = new_key();
    let leaf_key = new_key();
    let (leaf_with_sct, log_spki) =
        issue_with_optional_sct(&ca_key, &ca, &leaf_key, "qaxon", &log_key, true);
    let no_sct_key = new_key();
    let (leaf_without_sct, _) =
        issue_with_optional_sct(&ca_key, &ca, &no_sct_key, "qaxon", &log_key, false);
    let trust = write_trust(&dir, &log_spki);
    let ca_path = dir.0.join("ca.pem");
    std::fs::write(&ca_path, ca.to_pem().unwrap()).unwrap();
    let cert_path = dir.0.join("leaf.pem");
    let key_path = dir.0.join("leaf.key");
    std::fs::write(&cert_path, leaf_with_sct.to_pem().unwrap()).unwrap();
    write_private(&key_path, &leaf_key.private_key_to_pem_pkcs8().unwrap());

    std::env::set_var("QAXON_TLS_CA_FILE", &ca_path);
    std::env::set_var("QAXON_TLS_CERT_FILE", &cert_path);
    std::env::set_var("QAXON_TLS_KEY_FILE", &key_path);
    std::env::set_var("QAXON_CT_REQUIRE", "1");
    std::env::set_var("QAXON_CT_LOG_TRUST_FILE", &trust);
    clear_tls_credentials_cache();

    // Classical signed discovery HELLO.
    let hello_id =
        daemon_id_from_certificate_fingerprint(leaf_with_sct.to_der().unwrap().as_slice());
    let base = b"classical hello CT test";
    let payload = tls_hello_auth_payload(base).unwrap().unwrap();
    verify_tls_signed_payload(base, &payload, hello_id).unwrap();
    // Same identity without SCT fails closed.
    let no_sct_cert_path = dir.0.join("leaf-no-sct.pem");
    let no_sct_key_path = dir.0.join("leaf-no-sct.key");
    std::fs::write(&no_sct_cert_path, leaf_without_sct.to_pem().unwrap()).unwrap();
    write_private(
        &no_sct_key_path,
        &no_sct_key.private_key_to_pem_pkcs8().unwrap(),
    );
    std::env::set_var("QAXON_TLS_CERT_FILE", &no_sct_cert_path);
    std::env::set_var("QAXON_TLS_KEY_FILE", &no_sct_key_path);
    clear_tls_credentials_cache();
    let no_sct_id =
        daemon_id_from_certificate_fingerprint(leaf_without_sct.to_der().unwrap().as_slice());
    let base2 = b"classical hello without SCT";
    let payload2 = tls_hello_auth_payload(base2).unwrap().unwrap();
    let error = verify_tls_signed_payload(base2, &payload2, no_sct_id).unwrap_err();
    assert!(error.contains("SCT"), "unexpected CT error: {error}");

    // Direct peer certificate helper (identity + CT).
    let direct_sct_der = leaf_with_sct.to_der().unwrap();
    let direct_no_sct_der = leaf_without_sct.to_der().unwrap();
    let direct_id = daemon_id_from_certificate_fingerprint(direct_sct_der.as_slice());
    verify_direct_peer_certificate_der(
        Some(direct_sct_der.as_slice()),
        direct_id,
        None,
        "direct CT test",
    )
    .unwrap();
    let error = verify_direct_peer_certificate_der(
        Some(direct_no_sct_der.as_slice()),
        no_sct_id,
        None,
        "direct CT test",
    )
    .unwrap_err();
    assert!(error.contains("CT verification failed"), "{error}");
    assert!(verify_peer_certificate_der(
        Some(direct_no_sct_der.as_slice()),
        no_sct_id,
        "peer CT test"
    )
    .is_err());

    // Keystore enclave loading.
    std::env::remove_var("QAXON_TLS_CA_FILE");
    std::env::remove_var("QAXON_TLS_CERT_FILE");
    std::env::remove_var("QAXON_TLS_KEY_FILE");
    let root = dir.0.join("keystore");
    std::fs::create_dir_all(root.join("public")).unwrap();
    std::fs::create_dir_all(root.join("enclaves/talker")).unwrap();
    let ca_pem = ca.to_pem().unwrap();
    std::fs::write(root.join("public/ca.cert.pem"), &ca_pem).unwrap();
    std::fs::write(root.join("public/permissions_ca.cert.pem"), &ca_pem).unwrap();
    std::fs::write(root.join("public/identity_ca.cert.pem"), &ca_pem).unwrap();
    let governance = governance_xml();
    std::fs::write(root.join("enclaves/governance.xml"), &governance).unwrap();
    std::fs::write(
        root.join("enclaves/governance.p7s"),
        sign_smime(governance.as_bytes(), &ca, &ca_key),
    )
    .unwrap();
    let permissions = permissions_xml("/talker");
    let talker = root.join("enclaves/talker");
    std::fs::write(talker.join("permissions.xml"), &permissions).unwrap();
    std::fs::write(
        talker.join("permissions.p7s"),
        sign_smime(permissions.as_bytes(), &ca, &ca_key),
    )
    .unwrap();
    let talker_key = new_key();
    let (talker_sct, _) =
        issue_with_optional_sct(&ca_key, &ca, &talker_key, "/talker", &log_key, true);
    std::fs::write(talker.join("cert.pem"), talker_sct.to_pem().unwrap()).unwrap();
    std::fs::write(
        talker.join("key.pem"),
        talker_key.private_key_to_pem_pkcs8().unwrap(),
    )
    .unwrap();
    std::env::set_var("ROS_SECURITY_KEYSTORE", &root);
    let ks = Keystore::from_path(&root).unwrap();
    assert!(ks.load_enclave("/talker", 0).is_ok());

    let (talker_no_sct, _) =
        issue_with_optional_sct(&ca_key, &ca, &talker_key, "/talker", &log_key, false);
    std::fs::write(talker.join("cert.pem"), talker_no_sct.to_pem().unwrap()).unwrap();
    let ks = Keystore::from_path(&root).unwrap();
    assert!(!ks.has_enclave("/talker"));
    let error = ks.load_enclave("/talker", 0).unwrap_err();
    assert!(error.contains("CT verification failed"), "{error}");

    clear_env();
}

async fn tcp_accepts(
    server: Arc<rustls::ServerConfig>,
    client: Arc<rustls::ClientConfig>,
    name: &str,
) -> bool {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (server_io, client_io) = tokio::io::duplex(64 * 1024);
    let acceptor = tokio_rustls::TlsAcceptor::from(server);
    let server_task = tokio::spawn(async move {
        match acceptor.accept(server_io).await {
            Ok(mut stream) => {
                let mut byte = [0u8; 1];
                match stream.read_exact(&mut byte).await {
                    Ok(_) => stream.write_all(b"y").await.is_ok(),
                    Err(error) => {
                        eprintln!("tcp server read error: {error}");
                        false
                    }
                }
            }
            Err(error) => {
                eprintln!("tcp server accept error: {error}");
                false
            }
        }
    });
    let connector = tokio_rustls::TlsConnector::from(client);
    let server_name = ServerName::try_from(name.to_string()).unwrap();
    let client_ok = match connector.connect(server_name, client_io).await {
        Ok(mut stream) => {
            let mut response = [0u8; 1];
            match stream.write_all(b"x").await {
                Ok(()) => stream.read_exact(&mut response).await.is_ok() && response == [b'y'],
                Err(error) => {
                    eprintln!("tcp client write error: {error}");
                    false
                }
            }
        }
        Err(error) => {
            eprintln!("tcp client connect error: {error}");
            false
        }
    };
    let server_ok = server_task.await.unwrap_or(false);
    client_ok && server_ok
}

fn build_test_server_config(
    provider: Arc<rustls::crypto::CryptoProvider>,
    version: &'static rustls::SupportedProtocolVersion,
    leaf_der: Vec<u8>,
    key_pem: Vec<u8>,
    sct_list: Option<Vec<u8>>,
) -> Arc<rustls::ServerConfig> {
    let key_der = {
        let pkey = PKey::private_key_from_pem(&key_pem).unwrap();
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            pkey.private_key_to_pkcs8().unwrap(),
        ))
    };
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[version])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![CertificateDer::from(leaf_der)], key_der)
        .unwrap();
    config.sct_list = sct_list;
    Arc::new(config)
}

#[test]
fn ct_tls_extension_scts_are_wired_into_tls13_and_tls12_verifiers() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|error| error.into_inner());
    clear_env();
    let dir = temp_dir("tls_extension");
    let (ca_key, ca) = make_ca();
    let log_key = new_key();
    let server_key = new_key();
    let (server_leaf, log_spki, tls_sct_list) =
        issue_with_optional_sct_and_list(&ca_key, &ca, &server_key, "qaxon", &log_key, false);
    let client_key = new_key();
    let (client_leaf, _) =
        issue_with_optional_sct(&ca_key, &ca, &client_key, "qaxon", &log_key, true);
    let trust = write_trust(&dir, &log_spki);
    let ca_path = dir.0.join("ca.pem");
    std::fs::write(&ca_path, ca.to_pem().unwrap()).unwrap();
    let cert_path = dir.0.join("client.pem");
    let key_path = dir.0.join("client.key");
    std::fs::write(&cert_path, client_leaf.to_pem().unwrap()).unwrap();
    write_private(&key_path, &client_key.private_key_to_pem_pkcs8().unwrap());
    std::env::set_var("QAXON_TLS_CA_FILE", &ca_path);
    std::env::set_var("QAXON_TLS_CERT_FILE", &cert_path);
    std::env::set_var("QAXON_TLS_KEY_FILE", &key_path);
    std::env::set_var("QAXON_TLS_SERVER_NAME", "qaxon");
    std::env::set_var("QAXON_CT_REQUIRE", "1");
    std::env::set_var("QAXON_CT_LOG_TRUST_FILE", &trust);
    clear_tls_credentials_cache();

    let server_der = server_leaf.to_der().unwrap();
    let server_key_pem = server_key.private_key_to_pem_pkcs8().unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    // QAXON client (TLS 1.3 over the configured TCP path) requests the SCT TLS
    // extension. A matching server extension passes strict CT enforcement.
    let client_tls13 = qaxon_core::quic_transport::configure_tcp_client_for_daemon(None).unwrap();
    let server_with_sct = build_test_server_config(
        provider.clone(),
        &rustls::version::TLS13,
        server_der.clone(),
        server_key_pem.clone(),
        Some(tls_sct_list.clone()),
    );
    assert!(runtime.block_on(tcp_accepts(server_with_sct, client_tls13.clone(), "qaxon",)));
    let server_without_sct = build_test_server_config(
        provider.clone(),
        &rustls::version::TLS13,
        server_der.clone(),
        server_key_pem.clone(),
        None,
    );
    assert!(!runtime.block_on(tcp_accepts(server_without_sct, client_tls13, "qaxon",)));
    let server_with_bad_sct = build_test_server_config(
        provider.clone(),
        &rustls::version::TLS13,
        server_der.clone(),
        server_key_pem.clone(),
        Some(vec![0, 3, 0]),
    );
    let client_tls13_bad =
        qaxon_core::quic_transport::configure_tcp_client_for_daemon(None).unwrap();
    assert!(!runtime.block_on(tcp_accepts(server_with_bad_sct, client_tls13_bad, "qaxon",)));

    // TLS 1.2 carries the SCT list in ServerHello; exercise that rustls path
    // with the same QAXON verifier and policy.
    let credentials = TlsCredentials::from_env(None).unwrap().unwrap();
    let verifier = credentials.server_verifier(provider.clone()).unwrap();
    let mut client_tls12 = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS12])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(verifier.clone())
        .with_no_client_auth();
    client_tls12.enable_sct_extension = true;
    let server_tls12_with_sct = build_test_server_config(
        provider.clone(),
        &rustls::version::TLS12,
        server_der.clone(),
        server_key_pem.clone(),
        Some(tls_sct_list),
    );
    assert!(runtime.block_on(tcp_accepts(
        server_tls12_with_sct,
        Arc::new(client_tls12),
        "qaxon",
    )));
    let mut client_tls12_missing = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS12])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    client_tls12_missing.enable_sct_extension = true;
    let server_tls12_without_sct = build_test_server_config(
        provider,
        &rustls::version::TLS12,
        server_der,
        server_key_pem,
        None,
    );
    assert!(!runtime.block_on(tcp_accepts(
        server_tls12_without_sct,
        Arc::new(client_tls12_missing),
        "qaxon",
    )));

    clear_env();
}
