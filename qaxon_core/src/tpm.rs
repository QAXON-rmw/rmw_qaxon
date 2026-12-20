//! Native TPM2 provider and device-attestation verification.
//!
//! QAXON speaks the TPM2 command protocol directly over `/dev/tpmrm0` (or
//! `QAXON_TPM2_DEVICE`) for key creation/signing, PCR quotes, PCR reads, and
//! key-certification attestations. No external `tpm2_*` command bridge is used
//! on this path. The existing external command bridge remains available for
//! `QAXON_TLS_KEY_PROVIDER=tpm` only when `QAXON_TPM2_DEVICE` is unset.
//!
//! Quote/PCR and key-provenance verification helpers validate TPM-generated
//! attestation structures and signatures against pinned public keys or
//! attestation-key certificate chains.

use std::collections::HashMap;
use std::fmt;
use std::fs::File;
use std::io::{Read, Write};
use std::os::unix::fs::{FileTypeExt, OpenOptionsExt};
use std::sync::{Arc, Mutex};

use openssl::bn::{BigNum, BigNumContext};
use openssl::derive::Deriver;
use openssl::ec::{EcGroup, EcKey};
use openssl::ecdsa::EcdsaSig;
use openssl::hash::{hash, Hasher, MessageDigest};
use openssl::nid::Nid;
use openssl::pkey::PKey;
use openssl::rand::rand_bytes;
use openssl::sign::Signer;
use openssl::symm::{encrypt, Cipher};
use openssl::x509::store::X509StoreBuilder;
use openssl::x509::{X509StoreContext, X509};
use rustls::{SignatureAlgorithm, SignatureScheme};
use rustls_pki_types::SubjectPublicKeyInfoDer;

use crate::der::{oid_content, sequence, tlv};

const TPM_ST_NO_SESSIONS: u16 = 0x8001;
const TPM_ST_SESSIONS: u16 = 0x8002;
const TPM_ST_ATTEST_QUOTE: u16 = 0x8018;
const TPM_ST_ATTEST_CERTIFY: u16 = 0x8017;
const TPM_ST_HASHCHECK: u16 = 0x8024;
const TPM_GENERATED_VALUE: u32 = 0xff54_4347;

const TPM_CC_CREATE_PRIMARY: u32 = 0x0000_0131;
const TPM_CC_SIGN: u32 = 0x0000_015d;
const TPM_CC_QUOTE: u32 = 0x0000_0158;
const TPM_CC_PCR_READ: u32 = 0x0000_017e;
const TPM_CC_READ_PUBLIC: u32 = 0x0000_0173;
const TPM_CC_CERTIFY: u32 = 0x0000_0148;
const TPM_CC_ACTIVATE_CREDENTIAL: u32 = 0x0000_0147;
const TPM_CC_EVICT_CONTROL: u32 = 0x0000_0120;
const TPM_CC_FLUSH_CONTEXT: u32 = 0x0000_0165;

const TPM_RS_PW: u32 = 0x4000_0009;
const TPM_RH_OWNER: u32 = 0x4000_0001;
const TPM_RH_ENDORSEMENT: u32 = 0x4000_000b;
const TPM_RH_NULL: u32 = 0x4000_0007;

const TPM_ALG_SHA256: u16 = 0x000b;
const TPM_ALG_SHA384: u16 = 0x000c;
const TPM_ALG_SHA512: u16 = 0x000d;
const TPM_ALG_NULL: u16 = 0x0010;
const TPM_ALG_AES: u16 = 0x0006;
const TPM_ALG_ECDSA: u16 = 0x0018;
const TPM_ALG_CFB: u16 = 0x0043;
const TPM_ALG_ECC: u16 = 0x0023;
const TPM_ECC_NIST_P256: u16 = 0x0003;
const TPM_ECC_NIST_P384: u16 = 0x0004;
const TPM_ECC_NIST_P521: u16 = 0x0005;

const TPM_OA_FIXED_TPM: u32 = 0x0000_0002;
const TPM_OA_FIXED_PARENT: u32 = 0x0000_0010;
const TPM_OA_SENSITIVE_DATA_ORIGIN: u32 = 0x0000_0020;
const TPM_OA_USER_WITH_AUTH: u32 = 0x0000_0040;
const TPM_OA_RESTRICTED: u32 = 0x0001_0000;
const TPM_OA_DECRYPT: u32 = 0x0002_0000;
const TPM_OA_SIGN: u32 = 0x0004_0000;

const MAX_TPM_COMMAND_BYTES: usize = 4096;
const MAX_TPM_RESPONSE_BYTES: usize = 65536;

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

/// Transport carrying raw TPM2 command/response buffers.
pub trait Tpm2Transport: Send {
    fn transmit(&mut self, command: &[u8]) -> Result<Vec<u8>, String>;
}

/// Character-device TPM2 transport (`/dev/tpmrm0` kernel resource manager).
pub struct DeviceTpm2Transport {
    file: File,
    path: String,
}

impl DeviceTpm2Transport {
    pub fn open(path: &str) -> Result<Self, String> {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
            .open(path)
            .map_err(|error| format!("open TPM2 device {path}: {error}"))?;
        let metadata = file
            .metadata()
            .map_err(|error| format!("stat TPM2 device {path}: {error}"))?;
        if !metadata.file_type().is_char_device() {
            return Err(format!("TPM2 device {path} is not a character device"));
        }
        Ok(Self {
            file,
            path: path.to_string(),
        })
    }
}

fn transmit_on_stream<T: Read + Write>(
    io: &mut T,
    label: &str,
    command: &[u8],
) -> Result<Vec<u8>, String> {
    if command.len() < 10 || command.len() > MAX_TPM_COMMAND_BYTES {
        return Err("invalid TPM2 command buffer length".into());
    }
    for attempt in 0..5 {
        io.write_all(command)
            .map_err(|error| format!("write TPM2 command to {label}: {error}"))?;
        io.flush()
            .map_err(|error| format!("flush TPM2 command to {label}: {error}"))?;
        let mut header = [0u8; 10];
        io.read_exact(&mut header)
            .map_err(|error| format!("read TPM2 response header from {label}: {error}"))?;
        let size = u32::from_be_bytes(header[2..6].try_into().unwrap()) as usize;
        if !(10..=MAX_TPM_RESPONSE_BYTES).contains(&size) {
            return Err(format!("invalid TPM2 response size {size}"));
        }
        let mut response = Vec::with_capacity(size);
        response.extend_from_slice(&header);
        response.resize(size, 0);
        io.read_exact(&mut response[10..])
            .map_err(|error| format!("read TPM2 response body from {label}: {error}"))?;
        let code = u32::from_be_bytes(header[6..10].try_into().unwrap());
        if matches!(code, 0x0000_0922 | 0x0000_0908) && attempt < 4 {
            std::thread::sleep(std::time::Duration::from_millis(10));
            continue;
        }
        return Ok(response);
    }
    Err(format!("TPM2 transport {label} exhausted retry attempts"))
}

impl Tpm2Transport for DeviceTpm2Transport {
    fn transmit(&mut self, command: &[u8]) -> Result<Vec<u8>, String> {
        transmit_on_stream(&mut self.file, &self.path, command)
    }
}

enum TpmStream {
    Tcp(std::net::TcpStream),
    Unix(std::os::unix::net::UnixStream),
}

impl Read for TpmStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Self::Tcp(stream) => stream.read(buf),
            Self::Unix(stream) => stream.read(buf),
        }
    }
}

impl Write for TpmStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Self::Tcp(stream) => stream.write(buf),
            Self::Unix(stream) => stream.write(buf),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Self::Tcp(stream) => stream.flush(),
            Self::Unix(stream) => stream.flush(),
        }
    }
}

/// Socket transport for a local software TPM (`swtpm`), addressed as
/// `tcp://127.0.0.1:port` or `unix:///path/to/socket`.
pub struct StreamTpm2Transport {
    stream: TpmStream,
    path: String,
}

impl StreamTpm2Transport {
    pub fn open(path: &str) -> Result<Self, String> {
        let stream = if let Some(address) = path.strip_prefix("tcp://") {
            TpmStream::Tcp(
                std::net::TcpStream::connect(address)
                    .map_err(|error| format!("connect TPM2 TCP transport {address}: {error}"))?,
            )
        } else if let Some(socket) = path.strip_prefix("unix://") {
            TpmStream::Unix(
                std::os::unix::net::UnixStream::connect(socket)
                    .map_err(|error| format!("connect TPM2 Unix transport {socket}: {error}"))?,
            )
        } else {
            return Err(format!("unsupported TPM2 stream transport URI '{path}'"));
        };
        Ok(Self {
            stream,
            path: path.to_string(),
        })
    }
}

impl Tpm2Transport for StreamTpm2Transport {
    fn transmit(&mut self, command: &[u8]) -> Result<Vec<u8>, String> {
        transmit_on_stream(&mut self.stream, &self.path, command)
    }
}

fn be16(data: &mut Vec<u8>, value: u16) {
    data.extend_from_slice(&value.to_be_bytes());
}
fn be32(data: &mut Vec<u8>, value: u32) {
    data.extend_from_slice(&value.to_be_bytes());
}
#[cfg(test)]
fn be64(data: &mut Vec<u8>, value: u64) {
    data.extend_from_slice(&value.to_be_bytes());
}

fn tpm2b(data: &[u8]) -> Result<Vec<u8>, String> {
    if data.len() > u16::MAX as usize {
        return Err("TPM2B value exceeds 65535 bytes".into());
    }
    let mut out = Vec::with_capacity(2 + data.len());
    be16(&mut out, data.len() as u16);
    out.extend_from_slice(data);
    Ok(out)
}

struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }
    fn take(&mut self, len: usize, label: &str) -> Result<&'a [u8], String> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| format!("TPM2 cursor overflow while reading {label}"))?;
        if end > self.data.len() {
            return Err(format!("truncated TPM2 structure while reading {label}"));
        }
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Ok(slice)
    }
    fn u8(&mut self, label: &str) -> Result<u8, String> {
        Ok(self.take(1, label)?[0])
    }
    fn u16(&mut self, label: &str) -> Result<u16, String> {
        Ok(u16::from_be_bytes(self.take(2, label)?.try_into().unwrap()))
    }
    fn u32(&mut self, label: &str) -> Result<u32, String> {
        Ok(u32::from_be_bytes(self.take(4, label)?.try_into().unwrap()))
    }
    fn u64(&mut self, label: &str) -> Result<u64, String> {
        Ok(u64::from_be_bytes(self.take(8, label)?.try_into().unwrap()))
    }
    fn tpm2b(&mut self, label: &str) -> Result<Vec<u8>, String> {
        let len = self.u16(label)? as usize;
        Ok(self.take(len, label)?.to_vec())
    }
    fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }
}

fn command_header(tag: u16, code: u32, body: &[u8]) -> Result<Vec<u8>, String> {
    let size = 10usize
        .checked_add(body.len())
        .ok_or_else(|| "TPM2 command size overflow".to_string())?;
    if size > MAX_TPM_COMMAND_BYTES {
        return Err(format!(
            "TPM2 command exceeds {MAX_TPM_COMMAND_BYTES} bytes"
        ));
    }
    let mut out = Vec::with_capacity(size);
    be16(&mut out, tag);
    be32(&mut out, size as u32);
    be32(&mut out, code);
    out.extend_from_slice(body);
    Ok(out)
}

fn parse_response_header(response: &[u8]) -> Result<(u16, u32, &[u8]), String> {
    if response.len() < 10 {
        return Err("truncated TPM2 response header".into());
    }
    let mut cursor = Cursor::new(response);
    let tag = cursor.u16("TPM2 response tag")?;
    let size = cursor.u32("TPM2 response size")? as usize;
    let code = cursor.u32("TPM2 response code")?;
    if size != response.len() || size < 10 {
        return Err(format!(
            "TPM2 response size mismatch: header {size}, actual {}",
            response.len()
        ));
    }
    if code != 0 {
        return Err(format!("TPM2 command failed with TPM_RC 0x{code:08x}"));
    }
    Ok((tag, code, &response[10..]))
}

fn parse_response_parameters(tag: u16, raw: &[u8]) -> Result<(&[u8], &[u8]), String> {
    let mut cursor = Cursor::new(&raw[10..]);
    if tag == TPM_ST_SESSIONS {
        let parameter_size = cursor.u32("TPM2 parameterSize")? as usize;
        let parameters = cursor.take(parameter_size, "TPM2 response parameters")?;
        Ok((&[], parameters))
    } else if tag == TPM_ST_NO_SESSIONS {
        Ok((&[], &raw[10..]))
    } else {
        Err(format!("unexpected TPM2 response tag 0x{tag:04x}"))
    }
}

fn parse_response_handles_parameters(response: &[u8]) -> Result<(u16, &[u8], &[u8]), String> {
    let tag = u16::from_be_bytes(response[0..2].try_into().unwrap());
    if tag != TPM_ST_SESSIONS {
        return Err(format!(
            "expected TPM2 sessions response tag, got 0x{tag:04x}"
        ));
    }
    let mut cursor = Cursor::new(&response[10..]);
    let handle = cursor.u32("TPM2 response handle")?;
    let parameter_size = cursor.u32("TPM2 parameterSize")? as usize;
    let parameters = cursor.take(parameter_size, "TPM2 response parameters")?;
    let handle_bytes = &response[10..14];
    let _ = handle;
    Ok((tag, handle_bytes, parameters))
}

fn password_auth_area(sessions: usize) -> Result<Vec<u8>, String> {
    if sessions == 0 || sessions > 2 {
        return Err("unsupported TPM2 password session count".into());
    }
    let mut area = Vec::with_capacity(4 + sessions * 9);
    be32(&mut area, (sessions * 9) as u32);
    for _ in 0..sessions {
        be32(&mut area, TPM_RS_PW);
        be16(&mut area, 0); // nonce size
        area.push(0); // sessionAttributes
        be16(&mut area, 0); // HMAC/auth size
    }
    Ok(area)
}

fn build_signing_primary_template() -> Vec<u8> {
    let mut public = Vec::new();
    be16(&mut public, TPM_ALG_ECC);
    be16(&mut public, TPM_ALG_SHA256);
    be32(
        &mut public,
        TPM_OA_FIXED_TPM
            | TPM_OA_FIXED_PARENT
            | TPM_OA_SENSITIVE_DATA_ORIGIN
            | TPM_OA_USER_WITH_AUTH
            | TPM_OA_SIGN,
    );
    be16(&mut public, 0); // authPolicy TPM2B_DIGEST
    be16(&mut public, TPM_ALG_NULL); // symmetric
    be16(&mut public, TPM_ALG_ECDSA);
    be16(&mut public, TPM_ALG_SHA256);
    be16(&mut public, TPM_ECC_NIST_P256);
    be16(&mut public, TPM_ALG_NULL); // kdf
    be16(&mut public, 0); // unique.x
    be16(&mut public, 0); // unique.y
    public
}

/// Dedicated restricted attestation key template for signing quotes/certify
/// attestations under the endorsement hierarchy.
fn build_ak_template() -> Vec<u8> {
    let mut public = Vec::new();
    be16(&mut public, TPM_ALG_ECC);
    be16(&mut public, TPM_ALG_SHA256);
    be32(
        &mut public,
        TPM_OA_FIXED_TPM
            | TPM_OA_FIXED_PARENT
            | TPM_OA_SENSITIVE_DATA_ORIGIN
            | TPM_OA_USER_WITH_AUTH
            | TPM_OA_RESTRICTED
            | TPM_OA_SIGN,
    );
    be16(&mut public, 0);
    be16(&mut public, TPM_ALG_NULL);
    be16(&mut public, TPM_ALG_ECDSA);
    be16(&mut public, TPM_ALG_SHA256);
    be16(&mut public, TPM_ECC_NIST_P256);
    be16(&mut public, TPM_ALG_NULL);
    be16(&mut public, 0);
    be16(&mut public, 0);
    public
}

/// Restricted decrypt EK template (ECC P-256, AES-128-CFB) compatible with
/// TPM2_MakeCredential credential protection. It uses userWithAuth so QAXON's
/// password session can authorize TPM2_ActivateCredential without an extra
/// PolicySecret session; the EK certificate is pinned to the resulting SPKI.
fn build_ek_template() -> Vec<u8> {
    let mut public = Vec::new();
    be16(&mut public, TPM_ALG_ECC);
    be16(&mut public, TPM_ALG_SHA256);
    be32(
        &mut public,
        TPM_OA_FIXED_TPM
            | TPM_OA_FIXED_PARENT
            | TPM_OA_SENSITIVE_DATA_ORIGIN
            | TPM_OA_USER_WITH_AUTH
            | TPM_OA_RESTRICTED
            | TPM_OA_DECRYPT,
    );
    be16(&mut public, 0);
    be16(&mut public, TPM_ALG_AES);
    be16(&mut public, 128);
    be16(&mut public, TPM_ALG_CFB);
    be16(&mut public, TPM_ALG_NULL); // scheme
    be16(&mut public, TPM_ECC_NIST_P256);
    be16(&mut public, TPM_ALG_NULL);
    be16(&mut public, 0);
    be16(&mut public, 0);
    public
}

fn ecc_template_prefix(public_area: &[u8]) -> Result<usize, String> {
    let mut cursor = Cursor::new(public_area);
    let key_type = cursor.u16("TPMT_PUBLIC type")?;
    if key_type != TPM_ALG_ECC {
        return Err(format!("unsupported TPM2 public key type 0x{key_type:04x}"));
    }
    let _ = cursor.u16("TPMT_PUBLIC nameAlg")?;
    let _ = cursor.u32("TPMT_PUBLIC objectAttributes")?;
    let _ = cursor.tpm2b("TPMT_PUBLIC authPolicy")?;
    let symmetric = cursor.u16("TPMT_PUBLIC symmetric")?;
    if symmetric == TPM_ALG_AES {
        let _ = cursor.u16("TPMT_PUBLIC AES keyBits")?;
        let mode = cursor.u16("TPMT_PUBLIC AES mode")?;
        if mode != TPM_ALG_CFB {
            return Err("unsupported TPM2 ECC symmetric mode".into());
        }
    } else if symmetric != TPM_ALG_NULL {
        return Err(format!(
            "unsupported TPM2 ECC symmetric algorithm 0x{symmetric:04x}"
        ));
    }
    let scheme = cursor.u16("TPMT_PUBLIC scheme")?;
    if scheme == TPM_ALG_ECDSA {
        let _ = cursor.u16("TPMT_PUBLIC ECDSA hash")?;
    } else if scheme != TPM_ALG_NULL {
        return Err(format!("unsupported TPM2 ECC scheme 0x{scheme:04x}"));
    }
    let _ = cursor.u16("TPMT_PUBLIC curveID")?;
    let kdf = cursor.u16("TPMT_PUBLIC kdf")?;
    if kdf != TPM_ALG_NULL {
        return Err("TPM2 ECC public key uses an unsupported KDF".into());
    }
    Ok(cursor.pos)
}

fn public_matches_template(public_area: &[u8], template: &[u8]) -> Result<(), String> {
    let public_prefix = ecc_template_prefix(public_area)?;
    let template_prefix = ecc_template_prefix(template)?;
    if public_area[..public_prefix] != template[..template_prefix] {
        return Err("TPM2 persistent object public area does not match template".into());
    }
    Ok(())
}

fn parse_ecc_public(public_area: &[u8]) -> Result<(u16, Vec<u8>, Vec<u8>), String> {
    let mut cursor = Cursor::new(public_area);
    let key_type = cursor.u16("TPMT_PUBLIC type")?;
    if key_type != TPM_ALG_ECC {
        return Err(format!("unsupported TPM2 public key type 0x{key_type:04x}"));
    }
    let _name_alg = cursor.u16("TPMT_PUBLIC nameAlg")?;
    let _attributes = cursor.u32("TPMT_PUBLIC objectAttributes")?;
    let _auth_policy = cursor.tpm2b("TPMT_PUBLIC authPolicy")?;
    let symmetric = cursor.u16("TPMT_PUBLIC symmetric")?;
    if symmetric == TPM_ALG_AES {
        let _key_bits = cursor.u16("TPMT_PUBLIC AES keyBits")?;
        let mode = cursor.u16("TPMT_PUBLIC AES mode")?;
        if mode != TPM_ALG_CFB {
            return Err("TPM2 ECC public key uses an unsupported AES mode".into());
        }
    } else if symmetric != TPM_ALG_NULL {
        return Err("TPM2 ECC public key uses an unsupported symmetric algorithm".into());
    }
    let scheme = cursor.u16("TPMT_PUBLIC scheme")?;
    if matches!(scheme, TPM_ALG_ECDSA) {
        let _hash_alg = cursor.u16("TPMT_PUBLIC ECDSA hash")?;
    } else if scheme != TPM_ALG_NULL {
        return Err(format!("unsupported TPM2 ECC scheme 0x{scheme:04x}"));
    }
    let curve = cursor.u16("TPMT_PUBLIC curveID")?;
    let kdf = cursor.u16("TPMT_PUBLIC kdf")?;
    if kdf != TPM_ALG_NULL {
        return Err("TPM2 ECC public key uses an unsupported KDF".into());
    }
    let x = cursor.tpm2b("TPMT_PUBLIC unique.x")?;
    let y = cursor.tpm2b("TPMT_PUBLIC unique.y")?;
    if x.is_empty() || y.is_empty() {
        return Err("TPM2 ECC public point is empty".into());
    }
    if cursor.remaining() != 0 {
        return Err("trailing bytes in TPM2 ECC public area".into());
    }
    let expected_curve = match x.len() {
        32 => TPM_ECC_NIST_P256,
        48 => TPM_ECC_NIST_P384,
        66 => TPM_ECC_NIST_P521,
        other => return Err(format!("unsupported TPM2 ECC coordinate length {other}")),
    };
    if curve != expected_curve {
        return Err(format!(
            "TPM2 ECC curve 0x{curve:04x} does not match coordinate length {}",
            x.len()
        ));
    }
    Ok((curve, x, y))
}

fn spki_from_ecc_point(curve: u16, x: &[u8], y: &[u8]) -> Result<Vec<u8>, String> {
    let curve_oid = match curve {
        TPM_ECC_NIST_P256 => "1.2.840.10045.3.1.7",
        TPM_ECC_NIST_P384 => "1.3.132.0.34",
        TPM_ECC_NIST_P521 => "1.3.132.0.35",
        other => return Err(format!("unsupported TPM2 ECC curve 0x{other:04x}")),
    };
    let mut point = Vec::with_capacity(1 + x.len() + y.len());
    point.push(0x04);
    point.extend_from_slice(x);
    point.extend_from_slice(y);
    let mut bits = Vec::with_capacity(1 + point.len());
    bits.push(0);
    bits.extend_from_slice(&point);
    let alg = sequence(&[
        &tlv(
            0x06,
            &oid_content("1.2.840.10045.2.1").map_err(|e| e.to_string())?,
        ),
        &tlv(0x06, &oid_content(curve_oid).map_err(|e| e.to_string())?),
    ]);
    Ok(sequence(&[&alg, &tlv(0x03, &bits)]))
}

fn parse_tpmt_signature(data: &[u8]) -> Result<(u16, Vec<u8>), String> {
    let mut cursor = Cursor::new(data);
    let sig_alg = cursor.u16("TPMT_SIGNATURE sigAlg")?;
    match sig_alg {
        TPM_ALG_ECDSA => {
            let hash_alg = cursor.u16("TPMT_SIGNATURE hash")?;
            let r = cursor.tpm2b("TPMT_SIGNATURE r")?;
            let s = cursor.tpm2b("TPMT_SIGNATURE s")?;
            if cursor.remaining() != 0 {
                return Err("trailing bytes in TPMT_SIGNATURE".into());
            }
            if hash_alg != TPM_ALG_SHA256 {
                return Err(format!(
                    "unsupported TPM2 ECDSA hash algorithm 0x{hash_alg:04x}"
                ));
            }
            let r = BigNum::from_slice(&r).map_err(|error| format!("TPM2 ECDSA r: {error}"))?;
            let s = BigNum::from_slice(&s).map_err(|error| format!("TPM2 ECDSA s: {error}"))?;
            let der = EcdsaSig::from_private_components(r, s)
                .and_then(|signature| signature.to_der())
                .map_err(|error| format!("encode TPM2 ECDSA signature: {error}"))?;
            Ok((hash_alg, der))
        }
        other => Err(format!(
            "unsupported TPM2 signature algorithm 0x{other:04x}"
        )),
    }
}

/// One PCR selection bank from TPML_PCR_SELECTION.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PcrSelection {
    pub hash_algorithm: u16,
    pub pcr_select: Vec<u8>,
}

impl PcrSelection {
    pub fn all_sha256() -> Self {
        Self {
            hash_algorithm: TPM_ALG_SHA256,
            pcr_select: vec![0xff, 0xff, 0xff],
        }
    }

    pub fn sha256(indices: &[usize]) -> Result<Self, String> {
        let mut select = vec![0u8; 3];
        for index in indices {
            if *index >= 24 {
                return Err("TPM2 PCR index must be 0..23".into());
            }
            select[index / 8] |= 1 << (index % 8);
        }
        Ok(Self {
            hash_algorithm: TPM_ALG_SHA256,
            pcr_select: select,
        })
    }

    pub fn selected_indices(&self) -> Vec<usize> {
        let mut out = Vec::new();
        for (byte_index, byte) in self.pcr_select.iter().enumerate() {
            for bit in 0..8 {
                if byte & (1 << bit) != 0 {
                    out.push(byte_index * 8 + bit);
                }
            }
        }
        out
    }

    fn digest_len(&self) -> Result<usize, String> {
        match self.hash_algorithm {
            TPM_ALG_SHA256 => Ok(32),
            TPM_ALG_SHA384 => Ok(48),
            TPM_ALG_SHA512 => Ok(64),
            other => Err(format!("unsupported TPM2 PCR bank 0x{other:04x}")),
        }
    }

    fn encode_into(&self, out: &mut Vec<u8>) -> Result<(), String> {
        if self.pcr_select.is_empty() || self.pcr_select.len() > 4 {
            return Err("invalid TPM2 PCR select length".into());
        }
        be16(out, self.hash_algorithm);
        out.push(self.pcr_select.len() as u8);
        out.extend_from_slice(&self.pcr_select);
        Ok(())
    }

    fn decode(cursor: &mut Cursor<'_>) -> Result<Self, String> {
        let hash_algorithm = cursor.u16("TPMS_PCR_SELECTION hash")?;
        let size = cursor.u8("TPMS_PCR_SELECTION sizeofSelect")? as usize;
        if size == 0 || size > 4 {
            return Err("invalid TPM2 PCR selection size".into());
        }
        let pcr_select = cursor.take(size, "TPMS_PCR_SELECTION pcrSelect")?.to_vec();
        Ok(Self {
            hash_algorithm,
            pcr_select,
        })
    }
}

fn parse_pcr_selection_list(data: &[u8]) -> Result<(Vec<PcrSelection>, &[u8]), String> {
    let mut cursor = Cursor::new(data);
    let count = cursor.u32("TPML_PCR_SELECTION count")? as usize;
    if count == 0 || count > 16 {
        return Err("invalid TPM2 PCR selection count".into());
    }
    let mut selections = Vec::with_capacity(count);
    for _ in 0..count {
        selections.push(PcrSelection::decode(&mut cursor)?);
    }
    Ok((selections, &data[cursor.pos..]))
}

fn read_tpm2b_with_cursor<'a>(cursor: &mut Cursor<'a>, label: &str) -> Result<&'a [u8], String> {
    let len = cursor.u16(label)? as usize;
    cursor.take(len, label)
}

fn skip_tpms_clock_info(cursor: &mut Cursor<'_>) -> Result<(), String> {
    let _clock = cursor.u64("TPMS_CLOCK_INFO clock")?;
    let _reset = cursor.u32("TPMS_CLOCK_INFO resetCount")?;
    let _restart = cursor.u32("TPMS_CLOCK_INFO restartCount")?;
    let _safe = cursor.u8("TPMS_CLOCK_INFO safe")?;
    Ok(())
}

fn parse_tpms_attest_header(
    cursor: &mut Cursor<'_>,
) -> Result<(u32, u16, Vec<u8>, Vec<u8>), String> {
    let magic = cursor.u32("TPMS_ATTEST magic")?;
    let attest_type = cursor.u16("TPMS_ATTEST type")?;
    let qualified_signer = read_tpm2b_with_cursor(cursor, "TPMS_ATTEST qualifiedSigner")?.to_vec();
    let extra_data = read_tpm2b_with_cursor(cursor, "TPMS_ATTEST extraData")?.to_vec();
    skip_tpms_clock_info(cursor)?;
    let _firmware = cursor.u64("TPMS_ATTEST firmwareVersion")?;
    Ok((magic, attest_type, qualified_signer, extra_data))
}

/// Verified TPM2 quote structure returned by [`Tpm2Signer::quote`].
#[derive(Clone, Debug)]
pub struct Tpm2Quote {
    pub attest: Vec<u8>,
    pub signature_der: Vec<u8>,
    pub extra_data: Vec<u8>,
    pub qualified_signer: Vec<u8>,
    pub pcr_selections: Vec<PcrSelection>,
    pub pcr_digest: Vec<u8>,
}

/// Verified TPM2 key-certification (Certify) structure.
#[derive(Clone, Debug)]
pub struct Tpm2CertifyInfo {
    pub attest: Vec<u8>,
    pub signature_der: Vec<u8>,
    pub extra_data: Vec<u8>,
    pub qualified_signer: Vec<u8>,
    pub name: Vec<u8>,
    pub qualified_name: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct Tpm2PcrRead {
    pub update_counter: u32,
    pub selections: Vec<PcrSelection>,
    pub values: Vec<Vec<u8>>,
}

struct Tpm2Key {
    handle: u32,
    public_area: Vec<u8>,
    name: Vec<u8>,
    spki_der: Vec<u8>,
    persistent: bool,
}

fn env_handle(name: &str) -> Result<Option<u32>, String> {
    match env_nonempty(name) {
        None => Ok(None),
        Some(value) => {
            let parsed = if let Some(hex) = value.strip_prefix("0x") {
                u32::from_str_radix(hex, 16)
            } else {
                value.parse::<u32>()
            }
            .map_err(|_| {
                format!("{name} must be a TPM persistent handle (0x81000000-0x81ffffff)")
            })?;
            if !(0x8100_0000..=0x81ff_ffff).contains(&parsed) {
                return Err(format!("{name} is outside the TPM persistent handle range"));
            }
            Ok(Some(parsed))
        }
    }
}

fn tpm2_evict_control(
    transport: &mut dyn Tpm2Transport,
    auth_handle: u32,
    object_handle: u32,
    persistent_handle: u32,
) -> Result<(), String> {
    let mut body = Vec::new();
    be32(&mut body, auth_handle);
    be32(&mut body, object_handle);
    body.extend_from_slice(&password_auth_area(1)?);
    be32(&mut body, persistent_handle);
    let command = command_header(TPM_ST_SESSIONS, TPM_CC_EVICT_CONTROL, &body)?;
    let response = transport.transmit(&command)?;
    parse_response_header(&response)?;
    Ok(())
}

fn create_primary_with_template(
    transport: &mut dyn Tpm2Transport,
    hierarchy: u32,
    template: &[u8],
    persistent_handle: Option<u32>,
) -> Result<Tpm2Key, String> {
    if let Some(persistent) = persistent_handle {
        if let Ok(existing) = tpm2_read_public(transport, persistent) {
            public_matches_template(&existing.public_area, template)?;
            return Ok(Tpm2Key {
                handle: persistent,
                public_area: existing.public_area,
                name: existing.name,
                spki_der: existing.spki_der,
                persistent: true,
            });
        }
    }
    let mut body = Vec::new();
    be32(&mut body, hierarchy);
    body.extend_from_slice(&password_auth_area(1)?);
    let sensitive_inner = [0u8, 0, 0, 0];
    body.extend_from_slice(&tpm2b(&sensitive_inner)?);
    body.extend_from_slice(&tpm2b(template)?);
    body.extend_from_slice(&tpm2b(&[])?); // outsideInfo
    be32(&mut body, 0); // creationPCR count
    let command = command_header(TPM_ST_SESSIONS, TPM_CC_CREATE_PRIMARY, &body)?;
    let response = transport.transmit(&command)?;
    let (tag, _code, _raw) = parse_response_header(&response)?;
    let (_tag, handles, parameters) = parse_response_handles_parameters(&response)?;
    if tag != TPM_ST_SESSIONS {
        return Err("TPM2_CreatePrimary returned an unexpected response tag".into());
    }
    let handle = u32::from_be_bytes(handles.try_into().unwrap());
    let mut cursor = Cursor::new(parameters);
    let out_public = cursor.tpm2b("TPM2_CreatePrimary outPublic")?;
    let _creation_data = cursor.tpm2b("TPM2_CreatePrimary creationData")?;
    let _creation_hash = cursor.tpm2b("TPM2_CreatePrimary creationHash")?;
    let _ticket_tag = cursor.u16("TPM2_CreatePrimary creationTicket tag")?;
    let _ticket_hierarchy = cursor.u32("TPM2_CreatePrimary creationTicket hierarchy")?;
    let _ticket_digest = cursor.tpm2b("TPM2_CreatePrimary creationTicket digest")?;
    let name = cursor.tpm2b("TPM2_CreatePrimary name")?;
    if cursor.remaining() != 0 {
        return Err("trailing bytes in TPM2_CreatePrimary response".into());
    }
    let (curve, x, y) = parse_ecc_public(&out_public)?;
    let spki_der = spki_from_ecc_point(curve, &x, &y)?;
    let mut key = Tpm2Key {
        handle,
        public_area: out_public,
        name,
        spki_der,
        persistent: false,
    };
    if let Some(persistent) = persistent_handle {
        if persistent == handle {
            return Err("TPM2 persistent handle collides with transient handle".into());
        }
        let auth_handle = if hierarchy == TPM_RH_ENDORSEMENT {
            TPM_RH_OWNER
        } else {
            hierarchy
        };
        tpm2_evict_control(transport, auth_handle, handle, persistent).map_err(|error| {
            format!("persist TPM2 primary object at 0x{persistent:08x}: {error}")
        })?;
        // EvictControl may leave the transient object handle loaded; release it
        // (ignore errors if the TPM already flushed it).
        let _ = tpm2_flush(transport, handle);
        key.handle = persistent;
        key.persistent = true;
    }
    Ok(key)
}

fn tpm2_sign_digest(
    transport: &mut dyn Tpm2Transport,
    handle: u32,
    digest: &[u8],
) -> Result<Vec<u8>, String> {
    if digest.len() != 32 {
        return Err("TPM2 ECDSA-SHA256 signing requires a 32-byte digest".into());
    }
    let mut body = Vec::new();
    be32(&mut body, handle);
    body.extend_from_slice(&password_auth_area(1)?);
    body.extend_from_slice(&tpm2b(digest)?);
    be16(&mut body, TPM_ALG_ECDSA);
    be16(&mut body, TPM_ALG_SHA256);
    be16(&mut body, TPM_ST_HASHCHECK);
    be32(&mut body, TPM_RH_NULL);
    body.extend_from_slice(&tpm2b(&[])?);
    let command = command_header(TPM_ST_SESSIONS, TPM_CC_SIGN, &body)?;
    let response = transport.transmit(&command)?;
    let (tag, _code, _raw) = parse_response_header(&response)?;
    let (_tag, parameters) = parse_response_parameters(tag, &response)?;
    let (_hash, der) = parse_tpmt_signature(parameters)?;
    Ok(der)
}

fn tpm2_quote(
    transport: &mut dyn Tpm2Transport,
    handle: u32,
    qualifying_data: &[u8],
    selection: &PcrSelection,
) -> Result<Tpm2Quote, String> {
    let mut body = Vec::new();
    be32(&mut body, handle);
    body.extend_from_slice(&password_auth_area(1)?);
    body.extend_from_slice(&tpm2b(qualifying_data)?);
    be16(&mut body, TPM_ALG_ECDSA);
    be16(&mut body, TPM_ALG_SHA256);
    be32(&mut body, 1); // one PCR selection
    selection.encode_into(&mut body)?;
    let command = command_header(TPM_ST_SESSIONS, TPM_CC_QUOTE, &body)?;
    let response = transport.transmit(&command)?;
    let (tag, _code, _raw) = parse_response_header(&response)?;
    let (_tag, parameters) = parse_response_parameters(tag, &response)?;
    parse_quote_parameters(parameters)
}

fn parse_quote_parameters(parameters: &[u8]) -> Result<Tpm2Quote, String> {
    let mut cursor = Cursor::new(parameters);
    let attest = read_tpm2b_with_cursor(&mut cursor, "TPM2B_ATTEST quote")?.to_vec();
    let mut attest_cursor = Cursor::new(&attest);
    let (magic, attest_type, qualified_signer, extra_data) =
        parse_tpms_attest_header(&mut attest_cursor)?;
    if magic != TPM_GENERATED_VALUE {
        return Err("invalid TPMS_ATTEST magic".into());
    }
    if attest_type != TPM_ST_ATTEST_QUOTE {
        return Err("TPMS_ATTEST is not a quote".into());
    }
    let (pcr_selections, after_selection) = parse_pcr_selection_list(&attest[attest_cursor.pos..])?;
    attest_cursor.pos = attest.len() - after_selection.len();
    let pcr_digest =
        read_tpm2b_with_cursor(&mut attest_cursor, "TPMS_QUOTE_INFO pcrDigest")?.to_vec();
    if pcr_digest.is_empty() {
        return Err("TPM2 quote has an empty PCR digest".into());
    }
    if attest_cursor.remaining() != 0 {
        return Err("trailing bytes in TPMS_ATTEST quote".into());
    }
    let (_, signature_der) = parse_tpmt_signature(&parameters[cursor.pos..])?;
    Ok(Tpm2Quote {
        attest,
        signature_der,
        extra_data,
        qualified_signer,
        pcr_selections,
        pcr_digest,
    })
}

fn tpm2_pcr_read(
    transport: &mut dyn Tpm2Transport,
    selection: &PcrSelection,
) -> Result<Tpm2PcrRead, String> {
    let mut body = Vec::new();
    be32(&mut body, 1);
    selection.encode_into(&mut body)?;
    let command = command_header(TPM_ST_NO_SESSIONS, TPM_CC_PCR_READ, &body)?;
    let response = transport.transmit(&command)?;
    let (tag, _code, _raw) = parse_response_header(&response)?;
    let (_tag, parameters) = parse_response_parameters(tag, &response)?;
    parse_pcr_read_parameters(parameters)
}

fn parse_pcr_read_parameters(parameters: &[u8]) -> Result<Tpm2PcrRead, String> {
    let mut cursor = Cursor::new(parameters);
    let update_counter = cursor.u32("TPM2_PCR_Read updateCounter")?;
    let (selections, rest) = parse_pcr_selection_list(&parameters[cursor.pos..])?;
    cursor.pos = parameters.len() - rest.len();
    let count = cursor.u32("TPML_DIGEST count")? as usize;
    if count > 32 {
        return Err("TPM2 PCR read returned too many digests".into());
    }
    let mut values = Vec::with_capacity(count);
    for _ in 0..count {
        values.push(cursor.tpm2b("TPML_DIGEST digest")?);
    }
    if cursor.remaining() != 0 {
        return Err("trailing bytes in TPM2_PCR_Read response".into());
    }
    Ok(Tpm2PcrRead {
        update_counter,
        selections,
        values,
    })
}

fn tpm_kdfa_sha256(
    key: &[u8],
    label: &[u8],
    context_u: &[u8],
    context_v: &[u8],
    bits: usize,
) -> Result<Vec<u8>, String> {
    let hmac_key = PKey::hmac(key).map_err(|error| format!("create TPM KDFa key: {error}"))?;
    let bytes = bits.div_ceil(8);
    let mut out = Vec::with_capacity(bytes + 32);
    for counter in 1u32.. {
        let mut signer = Signer::new(MessageDigest::sha256(), &hmac_key)
            .map_err(|error| format!("create TPM KDFa signer: {error}"))?;
        signer
            .update(&counter.to_be_bytes())
            .map_err(|error| format!("update TPM KDFa signer: {error}"))?;
        signer
            .update(label)
            .map_err(|error| format!("update TPM KDFa label: {error}"))?;
        signer
            .update(&[0u8])
            .map_err(|error| format!("update TPM KDFa separator: {error}"))?;
        signer
            .update(context_u)
            .map_err(|error| format!("update TPM KDFa contextU: {error}"))?;
        signer
            .update(context_v)
            .map_err(|error| format!("update TPM KDFa contextV: {error}"))?;
        signer
            .update(&(bits as u32).to_be_bytes())
            .map_err(|error| format!("update TPM KDFa bits: {error}"))?;
        out.extend_from_slice(
            &signer
                .sign_to_vec()
                .map_err(|error| format!("sign TPM KDFa block: {error}"))?,
        );
        if out.len() >= bytes {
            break;
        }
    }
    out.truncate(bytes);
    Ok(out)
}

fn tpm_kdfe_sha256(
    z: &[u8],
    use_label: &[u8],
    party_u: &[u8],
    party_v: &[u8],
    bits: usize,
) -> Result<Vec<u8>, String> {
    let bytes = bits.div_ceil(8);
    let mut out = Vec::with_capacity(bytes + 32);
    for counter in 1u32.. {
        let mut hasher = Hasher::new(MessageDigest::sha256())
            .map_err(|error| format!("create TPM KDFe hasher: {error}"))?;
        hasher
            .update(&counter.to_be_bytes())
            .map_err(|error| format!("update TPM KDFe counter: {error}"))?;
        hasher
            .update(z)
            .map_err(|error| format!("update TPM KDFe secret: {error}"))?;
        hasher
            .update(use_label)
            .map_err(|error| format!("update TPM KDFe use: {error}"))?;
        hasher
            .update(&[0u8])
            .map_err(|error| format!("update TPM KDFe separator: {error}"))?;
        hasher
            .update(party_u)
            .map_err(|error| format!("update TPM KDFe partyU: {error}"))?;
        hasher
            .update(party_v)
            .map_err(|error| format!("update TPM KDFe partyV: {error}"))?;
        let digest = hasher
            .finish()
            .map_err(|error| format!("finish TPM KDFe block: {error}"))?;
        out.extend_from_slice(digest.as_ref());
        if out.len() >= bytes {
            break;
        }
    }
    out.truncate(bytes);
    if !bits.is_multiple_of(8) {
        out[0] &= (1 << (bits % 8)) - 1;
    }
    Ok(out)
}

fn ecc_public_coordinates<T: openssl::pkey::HasPublic>(
    ec: &EcKey<T>,
) -> Result<(Vec<u8>, Vec<u8>), String> {
    let mut ctx = BigNumContext::new().map_err(|error| format!("create EC context: {error}"))?;
    let mut x = BigNum::new().map_err(|error| format!("create EC x: {error}"))?;
    let mut y = BigNum::new().map_err(|error| format!("create EC y: {error}"))?;
    ec.public_key()
        .affine_coordinates(ec.group(), &mut x, &mut y, &mut ctx)
        .map_err(|error| format!("read EC public coordinates: {error}"))?;
    let x = x
        .to_vec_padded(32)
        .map_err(|error| format!("encode EC x: {error}"))?;
    let y = y
        .to_vec_padded(32)
        .map_err(|error| format!("encode EC y: {error}"))?;
    Ok((x, y))
}

fn host_hmac_sha256(key: &[u8], data: &[u8]) -> Result<Vec<u8>, String> {
    let hmac_key = PKey::hmac(key).map_err(|error| format!("create HMAC key: {error}"))?;
    let mut signer = Signer::new(MessageDigest::sha256(), &hmac_key)
        .map_err(|error| format!("create HMAC signer: {error}"))?;
    signer
        .update(data)
        .map_err(|error| format!("update HMAC signer: {error}"))?;
    signer
        .sign_to_vec()
        .map_err(|error| format!("sign HMAC: {error}"))
}

/// Host-side TPM2_MakeCredential for an ECC P-256 EK.
fn make_credential_ecc(
    ek_spki_der: &[u8],
    ak_name: &[u8],
    credential: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), String> {
    if credential.is_empty() || credential.len() > 64 {
        return Err("TPM credential must be 1..64 bytes".into());
    }
    if ak_name.len() < 2 || ak_name.len() > 128 {
        return Err("invalid TPM AK name for credential activation".into());
    }
    let ek_pkey = PKey::public_key_from_der(ek_spki_der)
        .map_err(|error| format!("parse EK public key: {error}"))?;
    let ek_ec = ek_pkey
        .ec_key()
        .map_err(|error| format!("EK public key is not EC: {error}"))?;
    if ek_ec.group().curve_name() != Some(Nid::X9_62_PRIME256V1) {
        return Err("credential activation requires an ECC P-256 EK".into());
    }
    let (ek_x, _ek_y) = ecc_public_coordinates(&ek_ec)?;
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)
        .map_err(|error| format!("create ephemeral EC group: {error}"))?;
    let ephemeral_ec =
        EcKey::generate(&group).map_err(|error| format!("generate ephemeral EC key: {error}"))?;
    let ephemeral_pkey = PKey::from_ec_key(ephemeral_ec.clone())
        .map_err(|error| format!("wrap ephemeral EC key: {error}"))?;
    let (ephemeral_x, ephemeral_y) = ecc_public_coordinates(&ephemeral_ec)?;
    let mut deriver =
        Deriver::new(&ephemeral_pkey).map_err(|error| format!("create ECDH deriver: {error}"))?;
    deriver
        .set_peer(&ek_pkey)
        .map_err(|error| format!("set EK peer key: {error}"))?;
    let z = deriver
        .derive_to_vec()
        .map_err(|error| format!("derive credential activation secret: {error}"))?;
    let seed = tpm_kdfe_sha256(&z, b"IDENTITY", &ephemeral_x, &ek_x, 256)?;
    let symmetric_key = tpm_kdfa_sha256(&seed, b"STORAGE", ak_name, &[], 128)?;
    let mut cv = Vec::with_capacity(2 + credential.len());
    be16(&mut cv, credential.len() as u16);
    cv.extend_from_slice(credential);
    let iv = [0u8; 16];
    let enc_identity = encrypt(Cipher::aes_128_cfb128(), &symmetric_key, Some(&iv), &cv)
        .map_err(|error| format!("encrypt TPM credential identity: {error}"))?;
    let mac_key = tpm_kdfa_sha256(&seed, b"INTEGRITY", &[], &[], 256)?;
    let mut mac_input = Vec::with_capacity(enc_identity.len() + ak_name.len());
    mac_input.extend_from_slice(&enc_identity);
    mac_input.extend_from_slice(ak_name);
    let integrity_hmac = host_hmac_sha256(&mac_key, &mac_input)?;
    let mut id_object = Vec::with_capacity(2 + integrity_hmac.len() + enc_identity.len());
    be16(&mut id_object, integrity_hmac.len() as u16);
    id_object.extend_from_slice(&integrity_hmac);
    id_object.extend_from_slice(&enc_identity);
    let mut secret = Vec::with_capacity(4 + 64);
    secret.extend_from_slice(&tpm2b(&ephemeral_x)?);
    secret.extend_from_slice(&tpm2b(&ephemeral_y)?);
    Ok((id_object, secret))
}

fn tpm2_activate_credential(
    transport: &mut dyn Tpm2Transport,
    activate_handle: u32,
    key_handle: u32,
    credential_blob: &[u8],
    secret: &[u8],
) -> Result<Vec<u8>, String> {
    let mut body = Vec::new();
    be32(&mut body, activate_handle);
    be32(&mut body, key_handle);
    body.extend_from_slice(&password_auth_area(2)?);
    body.extend_from_slice(&tpm2b(credential_blob)?);
    body.extend_from_slice(&tpm2b(secret)?);
    let command = command_header(TPM_ST_SESSIONS, TPM_CC_ACTIVATE_CREDENTIAL, &body)?;
    let response = transport.transmit(&command)?;
    let (tag, _code, _raw) = parse_response_header(&response)?;
    let (_tag, parameters) = parse_response_parameters(tag, &response)?;
    let mut cursor = Cursor::new(parameters);
    let credential = cursor.tpm2b("TPM2_ActivateCredential credential")?;
    if cursor.remaining() != 0 {
        return Err("trailing bytes in TPM2_ActivateCredential response".into());
    }
    Ok(credential)
}

fn tpm2_certify(
    transport: &mut dyn Tpm2Transport,
    object_handle: u32,
    sign_handle: u32,
    qualifying_data: &[u8],
) -> Result<Tpm2CertifyInfo, String> {
    let mut body = Vec::new();
    be32(&mut body, object_handle);
    be32(&mut body, sign_handle);
    body.extend_from_slice(&password_auth_area(2)?);
    body.extend_from_slice(&tpm2b(qualifying_data)?);
    be16(&mut body, TPM_ALG_ECDSA);
    be16(&mut body, TPM_ALG_SHA256);
    let command = command_header(TPM_ST_SESSIONS, TPM_CC_CERTIFY, &body)?;
    let response = transport.transmit(&command)?;
    let (tag, _code, _raw) = parse_response_header(&response)?;
    let (_tag, parameters) = parse_response_parameters(tag, &response)?;
    parse_certify_parameters(parameters)
}

fn parse_certify_parameters(parameters: &[u8]) -> Result<Tpm2CertifyInfo, String> {
    let mut cursor = Cursor::new(parameters);
    let attest = read_tpm2b_with_cursor(&mut cursor, "TPM2B_ATTEST certify")?.to_vec();
    let mut attest_cursor = Cursor::new(&attest);
    let (magic, attest_type, qualified_signer, extra_data) =
        parse_tpms_attest_header(&mut attest_cursor)?;
    if magic != TPM_GENERATED_VALUE {
        return Err("invalid TPMS_ATTEST magic".into());
    }
    if attest_type != TPM_ST_ATTEST_CERTIFY {
        return Err("TPMS_ATTEST is not a certify attestation".into());
    }
    let name = read_tpm2b_with_cursor(&mut attest_cursor, "TPMS_CERTIFY_INFO name")?.to_vec();
    let qualified_name =
        read_tpm2b_with_cursor(&mut attest_cursor, "TPMS_CERTIFY_INFO qualifiedName")?.to_vec();
    if attest_cursor.remaining() != 0 {
        return Err("trailing bytes in TPMS_ATTEST certify".into());
    }
    let (_, signature_der) = parse_tpmt_signature(&parameters[cursor.pos..])?;
    Ok(Tpm2CertifyInfo {
        attest,
        signature_der,
        extra_data,
        qualified_signer,
        name,
        qualified_name,
    })
}

fn tpm2_read_public(transport: &mut dyn Tpm2Transport, handle: u32) -> Result<Tpm2Key, String> {
    let mut body = Vec::new();
    be32(&mut body, handle);
    let command = command_header(TPM_ST_NO_SESSIONS, TPM_CC_READ_PUBLIC, &body)?;
    let response = transport.transmit(&command)?;
    let (tag, _code, _raw) = parse_response_header(&response)?;
    let (_tag, parameters) = parse_response_parameters(tag, &response)?;
    let mut cursor = Cursor::new(parameters);
    let out_public = cursor.tpm2b("TPM2_ReadPublic outPublic")?;
    let name = cursor.tpm2b("TPM2_ReadPublic name")?;
    let _qualified_name = cursor.tpm2b("TPM2_ReadPublic qualifiedName")?;
    let (curve, x, y) = parse_ecc_public(&out_public)?;
    let spki_der = spki_from_ecc_point(curve, &x, &y)?;
    Ok(Tpm2Key {
        handle,
        public_area: out_public,
        name,
        spki_der,
        persistent: false,
    })
}

fn tpm2_flush(transport: &mut dyn Tpm2Transport, handle: u32) -> Result<(), String> {
    let mut body = Vec::new();
    be32(&mut body, handle);
    let command = command_header(TPM_ST_NO_SESSIONS, TPM_CC_FLUSH_CONTEXT, &body)?;
    let response = transport.transmit(&command)?;
    let (_tag, _code, _raw) = parse_response_header(&response)?;
    Ok(())
}

/// Native TPM2 signer and attestation handle.
pub struct Tpm2Signer {
    transport: Mutex<Box<dyn Tpm2Transport>>,
    key: Tpm2Key,
    ak: Option<Tpm2Key>,
    ek: Option<Tpm2Key>,
}

impl fmt::Debug for Tpm2Signer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Tpm2Signer")
            .field("handle", &self.key.handle)
            .field("persistent", &self.key.persistent)
            .finish()
    }
}

fn ensure_primary_slot(
    transport: &mut dyn Tpm2Transport,
    slot: &mut Option<Tpm2Key>,
    hierarchy: u32,
    template: &[u8],
    persistent_env: &str,
) -> Result<(), String> {
    if slot.is_some() {
        return Ok(());
    }
    let persistent = env_handle(persistent_env)?;
    let key = create_primary_with_template(transport, hierarchy, template, persistent)?;
    let public = tpm2_read_public(transport, key.handle)?;
    if public.spki_der != key.spki_der || public.name != key.name {
        return Err("TPM2 ReadPublic does not match created primary key".into());
    }
    *slot = Some(key);
    Ok(())
}

impl Tpm2Signer {
    pub fn from_transport(mut transport: Box<dyn Tpm2Transport>) -> Result<Self, String> {
        let persistent = env_handle("QAXON_TPM2_PERSISTENT_HANDLE")?;
        let template = build_signing_primary_template();
        let key =
            create_primary_with_template(transport.as_mut(), TPM_RH_OWNER, &template, persistent)?;
        // Validate ReadPublic agrees with the CreatePrimary public area/name.
        let public = tpm2_read_public(transport.as_mut(), key.handle)?;
        if public.spki_der != key.spki_der || public.name != key.name {
            return Err("TPM2 ReadPublic does not match CreatePrimary key".into());
        }
        Ok(Self {
            transport: Mutex::new(transport),
            key,
            ak: None,
            ek: None,
        })
    }

    pub fn open_device(path: &str) -> Result<Self, String> {
        let transport: Box<dyn Tpm2Transport> =
            if path.starts_with("tcp://") || path.starts_with("unix://") {
                Box::new(StreamTpm2Transport::open(path)?)
            } else {
                Box::new(DeviceTpm2Transport::open(path)?)
            };
        Self::from_transport(transport)
    }

    pub fn spki_der(&self) -> &[u8] {
        &self.key.spki_der
    }

    pub fn name(&self) -> &[u8] {
        &self.key.name
    }

    pub fn public_area(&self) -> &[u8] {
        &self.key.public_area
    }

    pub fn ek_spki_der(&mut self) -> Result<Vec<u8>, String> {
        let mut transport = self.transport.lock().unwrap();
        ensure_primary_slot(
            transport.as_mut(),
            &mut self.ek,
            TPM_RH_ENDORSEMENT,
            &build_ek_template(),
            "QAXON_TPM2_EK_PERSISTENT_HANDLE",
        )?;
        Ok(self.ek.as_ref().unwrap().spki_der.clone())
    }

    pub fn ak_spki_der(&mut self) -> Result<Vec<u8>, String> {
        let mut transport = self.transport.lock().unwrap();
        ensure_primary_slot(
            transport.as_mut(),
            &mut self.ak,
            TPM_RH_ENDORSEMENT,
            &build_ak_template(),
            "QAXON_TPM2_AK_PERSISTENT_HANDLE",
        )?;
        Ok(self.ak.as_ref().unwrap().spki_der.clone())
    }

    pub fn ak_name(&mut self) -> Result<Vec<u8>, String> {
        let mut transport = self.transport.lock().unwrap();
        ensure_primary_slot(
            transport.as_mut(),
            &mut self.ak,
            TPM_RH_ENDORSEMENT,
            &build_ak_template(),
            "QAXON_TPM2_AK_PERSISTENT_HANDLE",
        )?;
        Ok(self.ak.as_ref().unwrap().name.clone())
    }

    pub fn sign_digest(&self, digest: &[u8]) -> Result<Vec<u8>, String> {
        let mut transport = self.transport.lock().unwrap();
        tpm2_sign_digest(transport.as_mut(), self.key.handle, digest)
    }

    pub fn sign_message(&self, message: &[u8]) -> Result<Vec<u8>, String> {
        let digest = hash(MessageDigest::sha256(), message)
            .map_err(|error| format!("hash TPM2 signing input: {error}"))?;
        self.sign_digest(digest.as_ref())
    }

    pub fn quote(
        &self,
        qualifying_data: &[u8],
        selection: &PcrSelection,
    ) -> Result<Tpm2Quote, String> {
        let mut transport = self.transport.lock().unwrap();
        tpm2_quote(
            transport.as_mut(),
            self.key.handle,
            qualifying_data,
            selection,
        )
    }

    pub fn pcr_read(&self, selection: &PcrSelection) -> Result<Tpm2PcrRead, String> {
        let mut transport = self.transport.lock().unwrap();
        tpm2_pcr_read(transport.as_mut(), selection)
    }

    /// Create (once per process) an endorsement-hierarchy restricted
    /// attestation key and certify this signer's public key with it.
    pub fn certify_key_with_ak(
        &mut self,
        qualifying_data: &[u8],
    ) -> Result<(Tpm2CertifyInfo, Vec<u8>), String> {
        if qualifying_data.is_empty() {
            return Err("TPM2 certify qualifyingData must not be empty".into());
        }
        let mut transport = self.transport.lock().unwrap();
        ensure_primary_slot(
            transport.as_mut(),
            &mut self.ak,
            TPM_RH_ENDORSEMENT,
            &build_ak_template(),
            "QAXON_TPM2_AK_PERSISTENT_HANDLE",
        )?;
        let ak = self.ak.as_ref().unwrap();
        let info = tpm2_certify(
            transport.as_mut(),
            self.key.handle,
            ak.handle,
            qualifying_data,
        )?;
        Ok((info, ak.spki_der.clone()))
    }

    /// Execute TPM2_ActivateCredential against the EK/AK pair using the
    /// credential blob and encrypted secret produced by MakeCredential.
    pub fn activate_credential(
        &mut self,
        credential_blob: &[u8],
        secret: &[u8],
    ) -> Result<Vec<u8>, String> {
        let mut transport = self.transport.lock().unwrap();
        ensure_primary_slot(
            transport.as_mut(),
            &mut self.ak,
            TPM_RH_ENDORSEMENT,
            &build_ak_template(),
            "QAXON_TPM2_AK_PERSISTENT_HANDLE",
        )?;
        ensure_primary_slot(
            transport.as_mut(),
            &mut self.ek,
            TPM_RH_ENDORSEMENT,
            &build_ek_template(),
            "QAXON_TPM2_EK_PERSISTENT_HANDLE",
        )?;
        let ak_handle = self.ak.as_ref().unwrap().handle;
        let ek_handle = self.ek.as_ref().unwrap().handle;
        tpm2_activate_credential(
            transport.as_mut(),
            ak_handle,
            ek_handle,
            credential_blob,
            secret,
        )
    }
}

impl Drop for Tpm2Signer {
    fn drop(&mut self) {
        let mut transport = self.transport.lock().unwrap();
        if !self.key.persistent {
            let _ = tpm2_flush(transport.as_mut(), self.key.handle);
        }
        if let Some(ak) = self.ak.as_ref() {
            if !ak.persistent {
                let _ = tpm2_flush(transport.as_mut(), ak.handle);
            }
        }
        if let Some(ek) = self.ek.as_ref() {
            if !ek.persistent {
                let _ = tpm2_flush(transport.as_mut(), ek.handle);
            }
        }
    }
}

fn verify_ecdsa_sha256_signature(
    spki_der: &[u8],
    message: &[u8],
    signature_der: &[u8],
) -> Result<(), String> {
    let digest = hash(MessageDigest::sha256(), message)
        .map_err(|error| format!("hash TPM2 attestation: {error}"))?;
    let public = PKey::public_key_from_der(spki_der)
        .map_err(|error| format!("parse TPM2 attestation public key: {error}"))?;
    let ec = public
        .ec_key()
        .map_err(|error| format!("TPM2 attestation key is not EC: {error}"))?;
    let signature = EcdsaSig::from_der(signature_der)
        .map_err(|error| format!("parse TPM2 ECDSA signature: {error}"))?;
    let valid = signature
        .verify(digest.as_ref(), &ec)
        .map_err(|error| format!("verify TPM2 ECDSA signature: {error}"))?;
    if !valid {
        return Err("TPM2 ECDSA attestation signature does not verify".into());
    }
    Ok(())
}

fn pcr_digest_for_values(
    selections: &[PcrSelection],
    values: &HashMap<(u16, usize), Vec<u8>>,
) -> Result<Vec<u8>, String> {
    if selections.is_empty() || selections.len() > 16 {
        return Err("invalid TPM2 PCR selection count".into());
    }
    let first = &selections[0];
    let digest_alg = first.hash_algorithm;
    let mut composite = Vec::new();
    for selection in selections {
        if selection.hash_algorithm != digest_alg {
            return Err("TPM2 quote mixes PCR hash algorithms".into());
        }
        let digest_len = selection.digest_len()?;
        for index in selection.selected_indices() {
            let value = values
                .get(&(selection.hash_algorithm, index))
                .ok_or_else(|| format!("missing value for PCR {index}"))?;
            if value.len() != digest_len {
                return Err(format!(
                    "PCR {index} value length {} does not match expected {digest_len}",
                    value.len()
                ));
            }
            composite.extend_from_slice(value);
        }
    }
    let md = match digest_alg {
        TPM_ALG_SHA256 => MessageDigest::sha256(),
        TPM_ALG_SHA384 => MessageDigest::sha384(),
        TPM_ALG_SHA512 => MessageDigest::sha512(),
        other => return Err(format!("unsupported TPM2 PCR hash algorithm 0x{other:04x}")),
    };
    Ok(hash(md, &composite)
        .map_err(|error| format!("hash TPM2 PCR composite: {error}"))?
        .to_vec())
}

/// Verify a TPM2 quote signature and nonce against a pinned attestation public
/// key (SPKI DER), and verify its PCR digest against supplied PCR values.
pub fn verify_quote(
    quote: &Tpm2Quote,
    ak_spki_der: &[u8],
    expected_nonce: &[u8],
    pcr_values: Option<&HashMap<(u16, usize), Vec<u8>>>,
) -> Result<(), String> {
    let mut cursor = Cursor::new(&quote.attest);
    let (magic, attest_type, _qualified, extra_data) = parse_tpms_attest_header(&mut cursor)?;
    if magic != TPM_GENERATED_VALUE || attest_type != TPM_ST_ATTEST_QUOTE {
        return Err("invalid TPM2 quote attestation header".into());
    }
    if expected_nonce.is_empty() {
        return Err("TPM2 quote expected nonce must not be empty".into());
    }
    if extra_data != quote.extra_data || extra_data != expected_nonce {
        return Err("TPM2 quote qualifyingData does not match expected nonce".into());
    }
    let (selections, rest) = parse_pcr_selection_list(&quote.attest[cursor.pos..])?;
    cursor.pos = quote.attest.len() - rest.len();
    let digest = read_tpm2b_with_cursor(&mut cursor, "TPMS_QUOTE_INFO pcrDigest")?;
    if digest != quote.pcr_digest.as_slice() || cursor.remaining() != 0 {
        return Err("TPM2 quote PCR digest does not match attestation".into());
    }
    if selections != quote.pcr_selections {
        return Err("TPM2 quote PCR selections do not match attestation".into());
    }
    verify_ecdsa_sha256_signature(ak_spki_der, &quote.attest, &quote.signature_der)?;
    if let Some(values) = pcr_values {
        let computed = pcr_digest_for_values(&selections, values)?;
        if computed.as_slice() != digest {
            return Err("TPM2 quote PCR values do not match quoted PCR digest".into());
        }
    }
    Ok(())
}

/// Verify a TPM2 key-certification attestation signature and object name.
pub fn verify_certify_attestation(
    certify: &Tpm2CertifyInfo,
    ak_spki_der: &[u8],
    expected_object_name: &[u8],
    expected_nonce: Option<&[u8]>,
) -> Result<(), String> {
    let mut cursor = Cursor::new(&certify.attest);
    let (magic, attest_type, _qualified, extra_data) = parse_tpms_attest_header(&mut cursor)?;
    if magic != TPM_GENERATED_VALUE || attest_type != TPM_ST_ATTEST_CERTIFY {
        return Err("invalid TPM2 certify attestation header".into());
    }
    if let Some(nonce) = expected_nonce {
        if nonce.is_empty() {
            return Err("TPM2 certify expected nonce must not be empty".into());
        }
        if extra_data != nonce || extra_data != certify.extra_data {
            return Err("TPM2 certify qualifyingData does not match expected nonce".into());
        }
    }
    let name = read_tpm2b_with_cursor(&mut cursor, "TPMS_CERTIFY_INFO name")?;
    let qualified_name = read_tpm2b_with_cursor(&mut cursor, "TPMS_CERTIFY_INFO qualifiedName")?;
    if name != expected_object_name || name != certify.name.as_slice() {
        return Err("TPM2 certify object name does not match certified key".into());
    }
    if qualified_name != certify.qualified_name.as_slice() || cursor.remaining() != 0 {
        return Err("TPM2 certify attestation is malformed".into());
    }
    verify_ecdsa_sha256_signature(ak_spki_der, &certify.attest, &certify.signature_der)
}

/// Verify an attestation-key certificate chain and return the AK SPKI DER.
pub fn verify_ak_certificate_chain(
    ak_chain_pem: &[u8],
    trust_root_pem: &[u8],
) -> Result<Vec<u8>, String> {
    verify_tpm_certificate_chain(ak_chain_pem, trust_root_pem, "AK")
}

/// Verify an endorsement-key certificate chain and return the EK SPKI DER.
pub fn verify_ek_certificate_chain(
    ek_chain_pem: &[u8],
    trust_root_pem: &[u8],
) -> Result<Vec<u8>, String> {
    verify_tpm_certificate_chain(ek_chain_pem, trust_root_pem, "EK")
}

fn verify_tpm_certificate_chain(
    chain_pem: &[u8],
    trust_root_pem: &[u8],
    label: &str,
) -> Result<Vec<u8>, String> {
    let chain = X509::stack_from_pem(chain_pem)
        .map_err(|error| format!("parse TPM2 {label} certificate chain: {error}"))?;
    let leaf = chain
        .first()
        .ok_or_else(|| format!("TPM2 {label} certificate chain is empty"))?;
    let roots = X509::stack_from_pem(trust_root_pem)
        .map_err(|error| format!("parse TPM2 trust root certificates: {error}"))?;
    if roots.is_empty() {
        return Err("TPM2 trust root bundle contains no certificates".into());
    }
    let now = openssl::asn1::Asn1Time::days_from_now(0)
        .map_err(|error| format!("read current time: {error}"))?;
    if leaf
        .not_before()
        .compare(&now)
        .map_err(|error| format!("compare {label} cert notBefore: {error}"))?
        == std::cmp::Ordering::Greater
        || leaf
            .not_after()
            .compare(&now)
            .map_err(|error| format!("compare {label} cert notAfter: {error}"))?
            == std::cmp::Ordering::Less
    {
        return Err(format!(
            "TPM2 {label} certificate is expired or not yet valid"
        ));
    }
    let mut store_builder = X509StoreBuilder::new()
        .map_err(|error| format!("create TPM2 {label} trust store: {error}"))?;
    for root in &roots {
        store_builder
            .add_cert(root.clone())
            .map_err(|error| format!("add TPM2 trust root: {error}"))?;
    }
    let store = store_builder.build();
    let mut extra = openssl::stack::Stack::new()
        .map_err(|error| format!("create TPM2 {label} chain stack: {error}"))?;
    for cert in chain.iter().skip(1) {
        extra
            .push(cert.to_owned())
            .map_err(|error| format!("push TPM2 {label} intermediate: {error}"))?;
    }
    let mut ctx = X509StoreContext::new()
        .map_err(|error| format!("create TPM2 {label} verify context: {error}"))?;
    let valid = ctx
        .init(&store, leaf, &extra, |ctx| ctx.verify_cert())
        .map_err(|error| format!("verify TPM2 {label} certificate chain: {error}"))?;
    if !valid {
        return Err(format!(
            "TPM2 {label} certificate does not chain to pinned trust roots"
        ));
    }
    leaf.public_key()
        .and_then(|key| key.public_key_to_der())
        .map_err(|error| format!("encode TPM2 {label} public key: {error}"))
}

/// Verify a TPM2 quote against a pinned AK certificate chain.
pub fn verify_quote_with_ak_chain(
    quote: &Tpm2Quote,
    ak_chain_pem: &[u8],
    trust_root_pem: &[u8],
    expected_nonce: &[u8],
    pcr_values: Option<&HashMap<(u16, usize), Vec<u8>>>,
) -> Result<(), String> {
    let ak_spki = verify_ak_certificate_chain(ak_chain_pem, trust_root_pem)?;
    verify_quote(quote, &ak_spki, expected_nonce, pcr_values)
}

/// Verify a TPM2 key-certification attestation against a pinned AK chain.
pub fn verify_certify_with_ak_chain(
    certify: &Tpm2CertifyInfo,
    ak_chain_pem: &[u8],
    trust_root_pem: &[u8],
    expected_object_name: &[u8],
    expected_nonce: Option<&[u8]>,
) -> Result<(), String> {
    let ak_spki = verify_ak_certificate_chain(ak_chain_pem, trust_root_pem)?;
    verify_certify_attestation(certify, &ak_spki, expected_object_name, expected_nonce)
}

#[derive(Debug)]
struct Tpm2SignerInstance {
    signer: Arc<Tpm2Signer>,
}

impl rustls::sign::Signer for Tpm2SignerInstance {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        self.signer
            .sign_message(message)
            .map_err(rustls::Error::General)
    }
    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ECDSA_NISTP256_SHA256
    }
}

struct Tpm2TlsSigningKey {
    signer: Arc<Tpm2Signer>,
    spki: SubjectPublicKeyInfoDer<'static>,
}

impl fmt::Debug for Tpm2TlsSigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Tpm2TlsSigningKey")
            .field("scheme", &SignatureScheme::ECDSA_NISTP256_SHA256)
            .finish()
    }
}

impl rustls::sign::SigningKey for Tpm2TlsSigningKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn rustls::sign::Signer>> {
        offered
            .contains(&SignatureScheme::ECDSA_NISTP256_SHA256)
            .then(|| {
                Box::new(Tpm2SignerInstance {
                    signer: self.signer.clone(),
                }) as Box<dyn rustls::sign::Signer>
            })
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        Some(self.spki.clone())
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ECDSA
    }
}

/// Load the native TPM2 TLS signing key and verify it matches the certificate.
/// Optional AK-chain attestation is enforced when
/// `QAXON_TPM2_REQUIRE_ATTESTATION=1`.
pub fn load_tpm2_tls_signer(
    leaf_der: &[u8],
    certificate_path: &str,
) -> Result<(Arc<dyn rustls::sign::SigningKey>, SignatureScheme), String> {
    let device = env_nonempty("QAXON_TPM2_DEVICE").unwrap_or_else(|| "/dev/tpmrm0".to_string());
    let mut signer = Tpm2Signer::open_device(&device)?;
    let cert = X509::from_der(leaf_der)
        .map_err(|error| format!("parse TPM2 certificate {certificate_path}: {error}"))?;
    let public = cert
        .public_key()
        .map_err(|error| format!("read TPM2 certificate key {certificate_path}: {error}"))?;
    let spki = public
        .public_key_to_der()
        .map_err(|error| format!("encode TPM2 certificate SPKI: {error}"))?;
    let scheme = crate::security_config::scheme_for_control_key(&public)?;
    if scheme != SignatureScheme::ECDSA_NISTP256_SHA256 {
        return Err("native TPM2 signer requires an ECDSA P-256 TLS certificate".into());
    }
    if spki != signer.spki_der() {
        return Err(format!(
            "TPM2 primary signing key does not match certificate {certificate_path}"
        ));
    }
    let test = b"QAXON-TPM2-SIGNER-SELFTEST-v1";
    let signature = signer.sign_message(test)?;
    crate::security_config::verify_control_signature_for_key(&public, test, &signature)
        .map_err(|error| format!("TPM2 signer self-test failed: {error}"))?;
    let require_attestation = env_flag("QAXON_TPM2_REQUIRE_ATTESTATION");
    let require_ek_cert = env_flag("QAXON_TPM2_REQUIRE_EK_CERT");
    let ak_cert_path = env_nonempty("QAXON_TPM2_AK_CERT_FILE");
    let trust_path = env_nonempty("QAXON_TPM2_TRUST_FILE");
    let ek_cert_path = env_nonempty("QAXON_TPM2_EK_CERT_FILE");
    let ek_trust_path = env_nonempty("QAXON_TPM2_EK_TRUST_FILE");
    let ak_requested = require_attestation || ak_cert_path.is_some() || trust_path.is_some();
    let ek_requested = require_ek_cert || ek_cert_path.is_some() || ek_trust_path.is_some();
    let ak_pair = if ak_requested {
        match (ak_cert_path.clone(), trust_path.clone()) {
            (Some(ak), Some(trust)) => Some((ak, trust)),
            _ if require_attestation => {
                return Err(
                    "QAXON_TPM2_REQUIRE_ATTESTATION=1 requires QAXON_TPM2_AK_CERT_FILE and QAXON_TPM2_TRUST_FILE"
                        .into(),
                )
            }
            _ => {
                return Err(
                    "QAXON_TPM2_AK_CERT_FILE and QAXON_TPM2_TRUST_FILE must be set together"
                        .into(),
                )
            }
        }
    } else {
        None
    };
    let ek_pair = if ek_requested {
        match (ek_cert_path, ek_trust_path) {
            (Some(ek), Some(trust)) => Some((ek, trust)),
            _ if require_ek_cert => {
                return Err(
                    "QAXON_TPM2_REQUIRE_EK_CERT=1 requires QAXON_TPM2_EK_CERT_FILE and QAXON_TPM2_EK_TRUST_FILE"
                        .into(),
                )
            }
            _ => {
                return Err(
                    "QAXON_TPM2_EK_CERT_FILE and QAXON_TPM2_EK_TRUST_FILE must be set together"
                        .into(),
                )
            }
        }
    } else {
        None
    };
    if let Some((ak_cert_path, trust_path)) = ak_pair {
        let mut nonce = [0u8; 32];
        rand_bytes(&mut nonce)
            .map_err(|error| format!("generate TPM2 attestation nonce: {error}"))?;
        let ak_chain = std::fs::read(&ak_cert_path)
            .map_err(|error| format!("read TPM2 AK certificate {ak_cert_path}: {error}"))?;
        let trust = std::fs::read(&trust_path)
            .map_err(|error| format!("read TPM2 trust roots {trust_path}: {error}"))?;
        let (certify, _ak_spki) = signer
            .certify_key_with_ak(&nonce)
            .map_err(|error| format!("TPM2 AK certify failed: {error}"))?;
        verify_certify_with_ak_chain(&certify, &ak_chain, &trust, signer.name(), Some(&nonce))?;
        crate::security_config::audit_event(
            "tpm2_key_provenance_verified",
            &format!("cert={certificate_path} ak_cert={ak_cert_path}"),
        );
    }
    if let Some((ek_cert_path, ek_trust_path)) = ek_pair {
        let ek_chain = std::fs::read(&ek_cert_path)
            .map_err(|error| format!("read TPM2 EK certificate {ek_cert_path}: {error}"))?;
        let trust = std::fs::read(&ek_trust_path)
            .map_err(|error| format!("read TPM2 EK trust roots {ek_trust_path}: {error}"))?;
        let ek_spki = signer
            .ek_spki_der()
            .map_err(|error| format!("TPM2 EK creation failed: {error}"))?;
        let certified_spki = verify_ek_certificate_chain(&ek_chain, &trust)?;
        if certified_spki != ek_spki {
            return Err(format!(
                "TPM2 EK certificate {ek_cert_path} public key does not match the TPM endorsement key"
            ));
        }
        let ak_name = signer
            .ak_name()
            .map_err(|error| format!("TPM2 AK creation failed: {error}"))?;
        let mut credential = [0u8; 32];
        rand_bytes(&mut credential)
            .map_err(|error| format!("generate TPM2 activation credential: {error}"))?;
        let (credential_blob, secret) = make_credential_ecc(&ek_spki, &ak_name, &credential)?;
        let activated = signer
            .activate_credential(&credential_blob, &secret)
            .map_err(|error| format!("TPM2 credential activation failed: {error}"))?;
        let matches =
            activated.len() == credential.len() && openssl::memcmp::eq(&activated, &credential);
        if !matches {
            return Err("TPM2 ActivateCredential returned a mismatched credential".into());
        }
        crate::security_config::audit_event(
            "tpm2_ek_credential_activation_verified",
            &format!("cert={certificate_path} ek_cert={ek_cert_path}"),
        );
    }
    let spki = SubjectPublicKeyInfoDer::from(spki).into_owned();
    let signer = Arc::new(signer);
    Ok((
        Arc::new(Tpm2TlsSigningKey { signer, spki }),
        SignatureScheme::ECDSA_NISTP256_SHA256,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use openssl::ec::{EcGroup, EcKey};
    use openssl::nid::Nid;
    use openssl::x509::extension::BasicConstraints;
    use openssl::x509::{X509Builder, X509NameBuilder};
    use std::time::{SystemTime, UNIX_EPOCH};

    type MockTpmKey = (PKey<openssl::pkey::Private>, Vec<u8>, Vec<u8>, Vec<u8>);

    struct SoftwareTpm {
        keys: HashMap<u32, MockTpmKey>,
        primary_by_template: HashMap<(u32, Vec<u8>), u32>,
        next_handle: u32,
        pcrs: HashMap<(u16, usize), Vec<u8>>,
        last_template: Option<Vec<u8>>,
    }

    impl SoftwareTpm {
        fn new() -> Self {
            let mut pcrs = HashMap::new();
            for index in 0..24 {
                pcrs.insert((TPM_ALG_SHA256, index), vec![0u8; 32]);
            }
            Self {
                keys: HashMap::new(),
                primary_by_template: HashMap::new(),
                next_handle: 0x8000_0000,
                pcrs,
                last_template: None,
            }
        }

        fn new_p256_key() -> (PKey<openssl::pkey::Private>, Vec<u8>, Vec<u8>) {
            let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
            let ec = EcKey::generate(&group).unwrap();
            let pkey = PKey::from_ec_key(ec.clone()).unwrap();
            let mut ctx = openssl::bn::BigNumContext::new().unwrap();
            let mut x = BigNum::new().unwrap();
            let mut y = BigNum::new().unwrap();
            ec.public_key()
                .affine_coordinates(ec.group(), &mut x, &mut y, &mut ctx)
                .unwrap();
            let x = x.to_vec_padded(32).unwrap();
            let y = y.to_vec_padded(32).unwrap();
            (pkey, x, y)
        }

        fn public_area_from_template(template: &[u8], x: &[u8], y: &[u8]) -> Vec<u8> {
            let prefix = ecc_template_prefix(template).unwrap();
            let mut area = template[..prefix].to_vec();
            area.extend_from_slice(&tpm2b(x).unwrap());
            area.extend_from_slice(&tpm2b(y).unwrap());
            area
        }

        fn name_for(public_area: &[u8]) -> Vec<u8> {
            let mut name = Vec::new();
            be16(&mut name, TPM_ALG_SHA256);
            name.extend_from_slice(hash(MessageDigest::sha256(), public_area).unwrap().as_ref());
            name
        }

        fn sign_with_key(&self, handle: u32, digest: &[u8]) -> Result<Vec<u8>, String> {
            let (key, _, _, _) = self
                .keys
                .get(&handle)
                .ok_or_else(|| "unknown mock TPM key handle".to_string())?;
            let ec = key.ec_key().unwrap();
            let sig = EcdsaSig::sign(digest, &ec).unwrap();
            Ok(sig.to_der().unwrap())
        }

        fn session_response(_code: u32, body: &[u8]) -> Vec<u8> {
            command_header(TPM_ST_SESSIONS, 0, body).unwrap()
        }

        fn no_session_response(_code: u32, body: &[u8]) -> Vec<u8> {
            command_header(TPM_ST_NO_SESSIONS, 0, body).unwrap()
        }

        fn params_body(params: &[u8]) -> Vec<u8> {
            let mut out = Vec::new();
            be32(&mut out, params.len() as u32);
            out.extend_from_slice(params);
            out
        }
    }

    impl Tpm2Transport for SoftwareTpm {
        fn transmit(&mut self, command: &[u8]) -> Result<Vec<u8>, String> {
            if command.len() < 10 {
                return Err("short TPM command".into());
            }
            let code = u32::from_be_bytes(command[6..10].try_into().unwrap());
            let body = &command[10..];
            match code {
                TPM_CC_CREATE_PRIMARY => {
                    let hierarchy = u32::from_be_bytes(body[0..4].try_into().unwrap());
                    let mut cursor = Cursor::new(&body[4..]);
                    let auth_size = cursor.u32("auth area size")? as usize;
                    let _auth = cursor.take(auth_size, "auth area")?;
                    let _sensitive = cursor.tpm2b("sensitive")?;
                    let template = cursor.tpm2b("public template")?;
                    let prefix = ecc_template_prefix(&template)?;
                    self.last_template = Some(template.clone());
                    let cache_key = (hierarchy, template[..prefix].to_vec());
                    let handle = if let Some(handle) = self.primary_by_template.get(&cache_key) {
                        *handle
                    } else {
                        let handle = self.next_handle;
                        self.next_handle += 1;
                        let (key, x, y) = Self::new_p256_key();
                        let public_area = Self::public_area_from_template(&template, &x, &y);
                        let name = Self::name_for(&public_area);
                        self.keys.insert(handle, (key, public_area, name, x));
                        self.primary_by_template.insert(cache_key, handle);
                        handle
                    };
                    let (_, public_area, name, _) = self.keys.get(&handle).unwrap().clone();
                    let mut params = Vec::new();
                    params.extend_from_slice(&tpm2b(&public_area)?);
                    params.extend_from_slice(&tpm2b(&[])?);
                    params.extend_from_slice(&tpm2b(
                        hash(MessageDigest::sha256(), b"").unwrap().as_ref(),
                    )?);
                    be16(&mut params, TPM_ST_HASHCHECK);
                    be32(&mut params, TPM_RH_NULL);
                    params.extend_from_slice(&tpm2b(&[])?);
                    params.extend_from_slice(&tpm2b(&name)?);
                    let mut body = Vec::new();
                    be32(&mut body, handle);
                    body.extend_from_slice(&Self::params_body(&params));
                    Ok(Self::session_response(code, &body))
                }
                TPM_CC_READ_PUBLIC => {
                    let handle = u32::from_be_bytes(body[0..4].try_into().unwrap());
                    let (_, public_area, name, _) = self
                        .keys
                        .get(&handle)
                        .ok_or_else(|| "unknown mock TPM key".to_string())?
                        .clone();
                    let mut params = Vec::new();
                    params.extend_from_slice(&tpm2b(&public_area)?);
                    params.extend_from_slice(&tpm2b(&name)?);
                    params.extend_from_slice(&tpm2b(&[])?);
                    Ok(Self::no_session_response(code, &params))
                }
                TPM_CC_SIGN => {
                    let handle = u32::from_be_bytes(body[0..4].try_into().unwrap());
                    let auth_size = u32::from_be_bytes(body[4..8].try_into().unwrap()) as usize;
                    let mut cursor = Cursor::new(&body[8 + auth_size..]);
                    let digest = cursor.tpm2b("digest")?;
                    let der = self.sign_with_key(handle, &digest)?;
                    let sig = EcdsaSig::from_der(&der).unwrap();
                    let mut params = Vec::new();
                    be16(&mut params, TPM_ALG_ECDSA);
                    be16(&mut params, TPM_ALG_SHA256);
                    params.extend_from_slice(&tpm2b(&sig.r().to_vec_padded(32).unwrap())?);
                    params.extend_from_slice(&tpm2b(&sig.s().to_vec_padded(32).unwrap())?);
                    Ok(Self::session_response(code, &Self::params_body(&params)))
                }
                TPM_CC_QUOTE => {
                    let handle = u32::from_be_bytes(body[0..4].try_into().unwrap());
                    let auth_size = u32::from_be_bytes(body[4..8].try_into().unwrap()) as usize;
                    let mut cursor = Cursor::new(&body[8 + auth_size..]);
                    let qualifying = cursor.tpm2b("qualifyingData")?;
                    let _scheme = cursor.u16("scheme")?;
                    let _hash = cursor.u16("hash")?;
                    let (selections, _) =
                        parse_pcr_selection_list(&body[8 + auth_size + cursor.pos..])?;
                    let mut composite = Vec::new();
                    for selection in &selections {
                        let len = selection.digest_len()?;
                        for index in selection.selected_indices() {
                            let value = self
                                .pcrs
                                .get(&(selection.hash_algorithm, index))
                                .ok_or_else(|| format!("missing PCR {index}"))?;
                            if value.len() != len {
                                return Err("PCR length mismatch".into());
                            }
                            composite.extend_from_slice(value);
                        }
                    }
                    let digest = hash(MessageDigest::sha256(), &composite).unwrap().to_vec();
                    let (_, _, name, _) = self.keys.get(&handle).unwrap().clone();
                    let mut attest = Vec::new();
                    be32(&mut attest, TPM_GENERATED_VALUE);
                    be16(&mut attest, TPM_ST_ATTEST_QUOTE);
                    attest.extend_from_slice(&tpm2b(&name)?);
                    attest.extend_from_slice(&tpm2b(&qualifying)?);
                    be64(&mut attest, 0);
                    be32(&mut attest, 0);
                    be32(&mut attest, 0);
                    attest.push(0);
                    be64(&mut attest, 1);
                    be32(&mut attest, selections.len() as u32);
                    for selection in &selections {
                        selection.encode_into(&mut attest)?;
                    }
                    attest.extend_from_slice(&tpm2b(&digest)?);
                    let attest_digest = hash(MessageDigest::sha256(), &attest).unwrap();
                    let der = self.sign_with_key(handle, attest_digest.as_ref())?;
                    let sig = EcdsaSig::from_der(&der).unwrap();
                    let mut params = tpm2b(&attest)?;
                    be16(&mut params, TPM_ALG_ECDSA);
                    be16(&mut params, TPM_ALG_SHA256);
                    params.extend_from_slice(&tpm2b(&sig.r().to_vec_padded(32).unwrap())?);
                    params.extend_from_slice(&tpm2b(&sig.s().to_vec_padded(32).unwrap())?);
                    Ok(Self::session_response(code, &Self::params_body(&params)))
                }
                TPM_CC_PCR_READ => {
                    let (selections, _) = parse_pcr_selection_list(body)?;
                    let mut values = Vec::new();
                    for selection in &selections {
                        for index in selection.selected_indices() {
                            values.push(
                                self.pcrs
                                    .get(&(selection.hash_algorithm, index))
                                    .cloned()
                                    .unwrap_or_default(),
                            );
                        }
                    }
                    let mut params = Vec::new();
                    be32(&mut params, 0);
                    be32(&mut params, selections.len() as u32);
                    for selection in &selections {
                        selection.encode_into(&mut params)?;
                    }
                    be32(&mut params, values.len() as u32);
                    for value in values {
                        params.extend_from_slice(&tpm2b(&value)?);
                    }
                    Ok(Self::no_session_response(code, &params))
                }
                TPM_CC_CERTIFY => {
                    let object_handle = u32::from_be_bytes(body[0..4].try_into().unwrap());
                    let sign_handle = u32::from_be_bytes(body[4..8].try_into().unwrap());
                    let auth_size = u32::from_be_bytes(body[8..12].try_into().unwrap()) as usize;
                    let mut cursor = Cursor::new(&body[12 + auth_size..]);
                    let qualifying = cursor.tpm2b("qualifyingData")?;
                    let (_, _, object_name, _) = self.keys.get(&object_handle).unwrap().clone();
                    let (_, _, sign_name, _) = self.keys.get(&sign_handle).unwrap().clone();
                    let mut attest = Vec::new();
                    be32(&mut attest, TPM_GENERATED_VALUE);
                    be16(&mut attest, TPM_ST_ATTEST_CERTIFY);
                    attest.extend_from_slice(&tpm2b(&sign_name)?);
                    attest.extend_from_slice(&tpm2b(&qualifying)?);
                    be64(&mut attest, 0);
                    be32(&mut attest, 0);
                    be32(&mut attest, 0);
                    attest.push(0);
                    be64(&mut attest, 1);
                    attest.extend_from_slice(&tpm2b(&object_name)?);
                    attest.extend_from_slice(&tpm2b(&[])?);
                    let digest = hash(MessageDigest::sha256(), &attest).unwrap();
                    let der = self.sign_with_key(sign_handle, digest.as_ref())?;
                    let sig = EcdsaSig::from_der(&der).unwrap();
                    let mut params = tpm2b(&attest)?;
                    be16(&mut params, TPM_ALG_ECDSA);
                    be16(&mut params, TPM_ALG_SHA256);
                    params.extend_from_slice(&tpm2b(&sig.r().to_vec_padded(32).unwrap())?);
                    params.extend_from_slice(&tpm2b(&sig.s().to_vec_padded(32).unwrap())?);
                    Ok(Self::session_response(code, &Self::params_body(&params)))
                }
                TPM_CC_EVICT_CONTROL => {
                    let object_handle = u32::from_be_bytes(body[4..8].try_into().unwrap());
                    let auth_size = u32::from_be_bytes(body[8..12].try_into().unwrap()) as usize;
                    let persistent = u32::from_be_bytes(
                        body[12 + auth_size..16 + auth_size].try_into().unwrap(),
                    );
                    let key = self
                        .keys
                        .remove(&object_handle)
                        .ok_or_else(|| "EvictControl unknown object handle".to_string())?;
                    self.keys.insert(persistent, key);
                    Ok(Self::no_session_response(code, &[]))
                }
                TPM_CC_ACTIVATE_CREDENTIAL => {
                    let activate_handle = u32::from_be_bytes(body[0..4].try_into().unwrap());
                    let key_handle = u32::from_be_bytes(body[4..8].try_into().unwrap());
                    let auth_size = u32::from_be_bytes(body[8..12].try_into().unwrap()) as usize;
                    let mut cursor = Cursor::new(&body[12 + auth_size..]);
                    let credential_blob = cursor.tpm2b("credentialBlob")?;
                    let secret = cursor.tpm2b("secret")?;
                    let ek_key = self
                        .keys
                        .get(&key_handle)
                        .ok_or_else(|| "unknown mock EK handle".to_string())?
                        .0
                        .clone();
                    let ak_name = self
                        .keys
                        .get(&activate_handle)
                        .ok_or_else(|| "unknown mock AK handle".to_string())?
                        .2
                        .clone();
                    let credential =
                        decrypt_activation(&ek_key, &ak_name, &credential_blob, &secret)?;
                    Ok(Self::session_response(
                        code,
                        &Self::params_body(&tpm2b(&credential)?),
                    ))
                }
                TPM_CC_FLUSH_CONTEXT => {
                    let handle = u32::from_be_bytes(body[0..4].try_into().unwrap());
                    self.keys.remove(&handle);
                    Ok(Self::no_session_response(code, &[]))
                }
                other => Err(format!("unsupported mock TPM command 0x{other:08x}")),
            }
        }
    }

    fn decrypt_activation(
        ek_key: &PKey<openssl::pkey::Private>,
        ak_name: &[u8],
        credential_blob: &[u8],
        secret: &[u8],
    ) -> Result<Vec<u8>, String> {
        let mut id_cursor = Cursor::new(credential_blob);
        let integrity_hmac = id_cursor.tpm2b("integrityHMAC")?;
        let enc_identity = &credential_blob[id_cursor.pos..];
        let mut ec_cursor = Cursor::new(secret);
        let ephemeral_x = ec_cursor.tpm2b("ephemeral x")?;
        let ephemeral_y = ec_cursor.tpm2b("ephemeral y")?;
        let ephemeral_spki = spki_from_ecc_point(TPM_ECC_NIST_P256, &ephemeral_x, &ephemeral_y)?;
        let ephemeral = PKey::public_key_from_der(&ephemeral_spki)
            .map_err(|error| format!("parse ephemeral TPM key: {error}"))?;
        let mut deriver =
            Deriver::new(ek_key).map_err(|error| format!("create mock ECDH deriver: {error}"))?;
        deriver
            .set_peer(&ephemeral)
            .map_err(|error| format!("set ephemeral peer: {error}"))?;
        let z = deriver
            .derive_to_vec()
            .map_err(|error| format!("derive mock activation secret: {error}"))?;
        let ek_ec = ek_key
            .ec_key()
            .map_err(|error| format!("read mock EK EC key: {error}"))?;
        let (ek_x, _) = ecc_public_coordinates(&ek_ec)?;
        let seed = tpm_kdfe_sha256(&z, b"IDENTITY", &ephemeral_x, &ek_x, 256)?;
        let symmetric_key = tpm_kdfa_sha256(&seed, b"STORAGE", ak_name, &[], 128)?;
        let mac_key = tpm_kdfa_sha256(&seed, b"INTEGRITY", &[], &[], 256)?;
        let mut mac_input = Vec::with_capacity(enc_identity.len() + ak_name.len());
        mac_input.extend_from_slice(enc_identity);
        mac_input.extend_from_slice(ak_name);
        let expected_mac = host_hmac_sha256(&mac_key, &mac_input)?;
        if !openssl::memcmp::eq(&integrity_hmac, &expected_mac) {
            return Err("mock TPM activation integrity HMAC mismatch".into());
        }
        let iv = [0u8; 16];
        let cv = openssl::symm::decrypt(
            Cipher::aes_128_cfb128(),
            &symmetric_key,
            Some(&iv),
            enc_identity,
        )
        .map_err(|error| format!("decrypt mock credential identity: {error}"))?;
        let mut cv_cursor = Cursor::new(&cv);
        let credential = cv_cursor.tpm2b("credential")?;
        if cv_cursor.remaining() != 0 {
            return Err("trailing bytes in mock decrypted credential".into());
        }
        Ok(credential)
    }

    fn make_ak_cert_chain(ak_spki_der: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let root_key = PKey::from_ec_key(
            EcKey::generate(&EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap()).unwrap(),
        )
        .unwrap();
        let mut root_name = X509NameBuilder::new().unwrap();
        root_name
            .append_entry_by_text("CN", "TPM Trust Root")
            .unwrap();
        let root_name = root_name.build();
        let mut root_builder = X509Builder::new().unwrap();
        root_builder.set_version(2).unwrap();
        root_builder
            .set_serial_number(&BigNum::from_u32(1).unwrap().to_asn1_integer().unwrap())
            .unwrap();
        root_builder.set_subject_name(&root_name).unwrap();
        root_builder.set_issuer_name(&root_name).unwrap();
        root_builder.set_pubkey(&root_key).unwrap();
        root_builder
            .set_not_before(&openssl::asn1::Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        root_builder
            .set_not_after(&openssl::asn1::Asn1Time::days_from_now(30).unwrap())
            .unwrap();
        root_builder
            .append_extension(BasicConstraints::new().critical().ca().build().unwrap())
            .unwrap();
        root_builder
            .sign(&root_key, MessageDigest::sha256())
            .unwrap();
        let root = root_builder.build();
        let ak_key = PKey::public_key_from_der(ak_spki_der).unwrap();
        let mut ak_name = X509NameBuilder::new().unwrap();
        ak_name.append_entry_by_text("CN", "TPM AK").unwrap();
        let ak_name = ak_name.build();
        let mut ak_builder = X509Builder::new().unwrap();
        ak_builder.set_version(2).unwrap();
        ak_builder
            .set_serial_number(&BigNum::from_u32(2).unwrap().to_asn1_integer().unwrap())
            .unwrap();
        ak_builder.set_subject_name(&ak_name).unwrap();
        ak_builder.set_issuer_name(&root_name).unwrap();
        ak_builder.set_pubkey(&ak_key).unwrap();
        ak_builder
            .set_not_before(&openssl::asn1::Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        ak_builder
            .set_not_after(&openssl::asn1::Asn1Time::days_from_now(10).unwrap())
            .unwrap();
        ak_builder
            .append_extension(BasicConstraints::new().build().unwrap())
            .unwrap();
        ak_builder.sign(&root_key, MessageDigest::sha256()).unwrap();
        let ak = ak_builder.build();
        (ak.to_pem().unwrap(), root.to_pem().unwrap())
    }

    #[test]
    fn native_tpm2_signs_quotes_reads_pcrs_and_certifies_provenance() {
        let mut signer = Tpm2Signer::from_transport(Box::new(SoftwareTpm::new())).unwrap();
        let spki = signer.spki_der().to_vec();
        let public = PKey::public_key_from_der(&spki).unwrap();
        let message = b"native tpm2 signing message";
        let signature = signer.sign_message(message).unwrap();
        crate::security_config::verify_control_signature_for_key(&public, message, &signature)
            .unwrap();
        let nonce = b"quote-nonce";
        let selection = PcrSelection::sha256(&[0, 7]).unwrap();
        let quote = signer.quote(nonce, &selection).unwrap();
        let pcr_read = signer.pcr_read(&selection).unwrap();
        assert_eq!(pcr_read.values.len(), 2);
        let mut values = HashMap::new();
        for index in selection.selected_indices() {
            let slot = pcr_read
                .selections
                .iter()
                .flat_map(PcrSelection::selected_indices)
                .position(|candidate| candidate == index)
                .unwrap();
            values.insert((TPM_ALG_SHA256, index), pcr_read.values[slot].clone());
        }
        verify_quote(&quote, &spki, nonce, Some(&values)).unwrap();
        assert!(verify_quote(&quote, &spki, b"wrong-nonce", Some(&values)).is_err());
        let mut tampered = quote.clone();
        let last = tampered.signature_der.len() - 1;
        tampered.signature_der[last] ^= 1;
        assert!(verify_quote(&tampered, &spki, nonce, Some(&values)).is_err());
        let mut bad_pcrs = values.clone();
        bad_pcrs.insert((TPM_ALG_SHA256, 0), vec![0xffu8; 32]);
        assert!(verify_quote(&quote, &spki, nonce, Some(&bad_pcrs)).is_err());

        // Dedicated restricted AK/EK templates, EK certificate pinning, and
        // credential activation through TPM2_ActivateCredential.
        let mut template_tpm = SoftwareTpm::new();
        let ak_key = create_primary_with_template(
            &mut template_tpm,
            TPM_RH_ENDORSEMENT,
            &build_ak_template(),
            None,
        )
        .unwrap();
        let ak_template = template_tpm.last_template.clone().unwrap();
        let attrs = u32::from_be_bytes(ak_template[4..8].try_into().unwrap());
        assert_ne!(attrs & TPM_OA_RESTRICTED, 0);
        assert_ne!(attrs & TPM_OA_SIGN, 0);
        assert_eq!(attrs & TPM_OA_DECRYPT, 0);
        public_matches_template(&ak_key.public_area, &ak_template).unwrap();
        let ek_key = create_primary_with_template(
            &mut template_tpm,
            TPM_RH_ENDORSEMENT,
            &build_ek_template(),
            None,
        )
        .unwrap();
        let ek_template = template_tpm.last_template.clone().unwrap();
        let ek_attrs = u32::from_be_bytes(ek_template[4..8].try_into().unwrap());
        assert_ne!(ek_attrs & TPM_OA_RESTRICTED, 0);
        assert_ne!(ek_attrs & TPM_OA_DECRYPT, 0);
        assert_eq!(ek_attrs & TPM_OA_SIGN, 0);
        parse_ecc_public(&ek_key.public_area).unwrap();
        public_matches_template(&ek_key.public_area, &ek_template).unwrap();

        let persistent = 0x8101_0001;
        let mut persistent_tpm = SoftwareTpm::new();
        let persisted = create_primary_with_template(
            &mut persistent_tpm,
            TPM_RH_OWNER,
            &build_signing_primary_template(),
            Some(persistent),
        )
        .unwrap();
        assert_eq!(persisted.handle, persistent);
        assert!(persisted.persistent);
        let reopened = create_primary_with_template(
            &mut persistent_tpm,
            TPM_RH_OWNER,
            &build_signing_primary_template(),
            Some(persistent),
        )
        .unwrap();
        assert_eq!(reopened.spki_der, persisted.spki_der);

        let ek_spki = signer.ek_spki_der().unwrap();
        let ak_name = signer.ak_name().unwrap();
        let credential = b"tpm-credential-32-bytes-long!!!";
        let (credential_blob, secret) =
            make_credential_ecc(&ek_spki, &ak_name, credential).unwrap();
        let activated = signer
            .activate_credential(&credential_blob, &secret)
            .unwrap();
        assert_eq!(activated, credential);
        let mut bad_secret = secret.clone();
        let last = bad_secret.len() - 1;
        bad_secret[last] ^= 1;
        assert!(signer
            .activate_credential(&credential_blob, &bad_secret)
            .is_err());
        let (ek_chain, ek_root) = make_ak_cert_chain(&ek_spki);
        assert_eq!(
            verify_ek_certificate_chain(&ek_chain, &ek_root).unwrap(),
            ek_spki
        );

        let provenance_nonce = b"key-provenance-nonce";
        let (certify, ak_spki) = signer.certify_key_with_ak(provenance_nonce).unwrap();
        verify_certify_attestation(&certify, &ak_spki, signer.name(), Some(provenance_nonce))
            .unwrap();
        let (ak_chain, trust_root) = make_ak_cert_chain(&ak_spki);
        verify_certify_with_ak_chain(
            &certify,
            &ak_chain,
            &trust_root,
            signer.name(),
            Some(provenance_nonce),
        )
        .unwrap();
        assert!(verify_certify_with_ak_chain(
            &certify,
            &ak_chain,
            &trust_root,
            b"wrong-name",
            Some(provenance_nonce)
        )
        .is_err());
        // Quote signed by the signing key still verifies against its pinned SPKI.
        assert!(
            verify_quote_with_ak_chain(&quote, &ak_chain, &trust_root, nonce, Some(&values))
                .is_err()
        );
    }

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    struct ChildGuard(std::process::Child);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    #[test]
    fn native_tpm2_swtpm_software_tpm_load_signer_and_attestation() {
        let Ok(swtpm_bin) = std::env::var("QAXON_TEST_SWTPM_BIN") else {
            return;
        };
        let _guard = ENV_LOCK.lock().unwrap_or_else(|error| error.into_inner());
        let dir = std::env::temp_dir().join(format!(
            "qaxon_swtpm_test_{}_{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("state")).unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let child = std::process::Command::new(&swtpm_bin)
            .args([
                "socket",
                "--tpm2",
                "--tpmstate",
                &format!("dir={}", dir.join("state").display()),
                "--server",
                &format!("type=tcp,port={port},bindaddr=127.0.0.1"),
                "--flags",
                "not-need-init,startup-clear",
            ])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let _child = ChildGuard(child);
        let endpoint = format!("tcp://127.0.0.1:{port}");
        let mut connected = false;
        for _ in 0..50 {
            if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
                connected = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        assert!(connected, "swtpm did not start listening on {port}");

        let mut probe = Tpm2Signer::open_device(&endpoint).unwrap();
        let spki = probe.spki_der().to_vec();
        let nonce = b"swtpm-quote-nonce";
        let selection = PcrSelection::sha256(&[0, 7]).unwrap();
        let quote = probe.quote(nonce, &selection).unwrap();
        let pcr_read = probe.pcr_read(&selection).unwrap();
        let mut values = HashMap::new();
        for index in selection.selected_indices() {
            let slot = pcr_read
                .selections
                .iter()
                .flat_map(PcrSelection::selected_indices)
                .position(|candidate| candidate == index)
                .unwrap();
            values.insert((TPM_ALG_SHA256, index), pcr_read.values[slot].clone());
        }
        verify_quote(&quote, &spki, nonce, Some(&values)).unwrap();
        let ak_spki = probe.ak_spki_der().unwrap();
        let ek_spki = probe.ek_spki_der().unwrap();
        let (leaf_chain, trust_root) = make_ak_cert_chain(&spki);
        let (ak_chain, ak_root) = make_ak_cert_chain(&ak_spki);
        let (ek_chain, ek_root) = make_ak_cert_chain(&ek_spki);
        let leaf = X509::stack_from_pem(&leaf_chain).unwrap()[0]
            .to_der()
            .unwrap();
        drop(probe);

        let leaf_path = dir.join("leaf.pem");
        let trust_path = dir.join("trust.pem");
        let ak_path = dir.join("ak.pem");
        let ak_root_path = dir.join("ak-root.pem");
        let ek_path = dir.join("ek.pem");
        let ek_root_path = dir.join("ek-root.pem");
        std::fs::write(&leaf_path, &leaf_chain).unwrap();
        std::fs::write(&trust_path, &trust_root).unwrap();
        std::fs::write(&ak_path, &ak_chain).unwrap();
        std::fs::write(&ak_root_path, &ak_root).unwrap();
        std::fs::write(&ek_path, &ek_chain).unwrap();
        std::fs::write(&ek_root_path, &ek_root).unwrap();
        let env_names = [
            "QAXON_TPM2_DEVICE",
            "QAXON_TPM2_AK_CERT_FILE",
            "QAXON_TPM2_TRUST_FILE",
            "QAXON_TPM2_EK_CERT_FILE",
            "QAXON_TPM2_EK_TRUST_FILE",
            "QAXON_TPM2_REQUIRE_ATTESTATION",
            "QAXON_TPM2_REQUIRE_EK_CERT",
            "QAXON_TPM2_PERSISTENT_HANDLE",
            "QAXON_TPM2_AK_PERSISTENT_HANDLE",
            "QAXON_TPM2_EK_PERSISTENT_HANDLE",
        ];
        for name in env_names {
            std::env::remove_var(name);
        }
        std::env::set_var("QAXON_TPM2_DEVICE", &endpoint);
        std::env::set_var("QAXON_TPM2_AK_CERT_FILE", &ak_path);
        std::env::set_var("QAXON_TPM2_TRUST_FILE", &ak_root_path);
        std::env::set_var("QAXON_TPM2_EK_CERT_FILE", &ek_path);
        std::env::set_var("QAXON_TPM2_EK_TRUST_FILE", &ek_root_path);
        std::env::set_var("QAXON_TPM2_REQUIRE_ATTESTATION", "1");
        std::env::set_var("QAXON_TPM2_REQUIRE_EK_CERT", "1");

        // Fail closed when AK/EK trust material is wrong or missing.
        let wrong_signer = PKey::from_ec_key(
            EcKey::generate(&EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap()).unwrap(),
        )
        .unwrap();
        let (wrong_ak_chain, _) = make_ak_cert_chain(&wrong_signer.public_key_to_der().unwrap());
        let wrong_ak_path = dir.join("wrong-ak.pem");
        std::fs::write(&wrong_ak_path, wrong_ak_chain).unwrap();
        std::env::set_var("QAXON_TPM2_AK_CERT_FILE", &wrong_ak_path);
        assert!(load_tpm2_tls_signer(&leaf, "tpm-leaf").is_err());
        std::env::set_var("QAXON_TPM2_AK_CERT_FILE", &ak_path);
        std::env::set_var("QAXON_TPM2_EK_CERT_FILE", &wrong_ak_path);
        assert!(load_tpm2_tls_signer(&leaf, "tpm-leaf").is_err());
        std::env::set_var("QAXON_TPM2_EK_CERT_FILE", &ek_path);
        std::env::remove_var("QAXON_TPM2_AK_CERT_FILE");
        assert!(load_tpm2_tls_signer(&leaf, "tpm-leaf").is_err());
        std::env::set_var("QAXON_TPM2_AK_CERT_FILE", &ak_path);
        std::env::set_var("QAXON_TPM2_PERSISTENT_HANDLE", "0x81010001");
        std::env::set_var("QAXON_TPM2_AK_PERSISTENT_HANDLE", "0x81010002");
        std::env::set_var("QAXON_TPM2_EK_PERSISTENT_HANDLE", "0x81010003");

        let (signer, scheme) = load_tpm2_tls_signer(&leaf, "tpm-leaf").unwrap();
        assert_eq!(scheme, SignatureScheme::ECDSA_NISTP256_SHA256);
        let message = b"swtpm end to end signer";
        let signature = signer
            .choose_scheme(&[scheme])
            .unwrap()
            .sign(message)
            .unwrap();
        let cert = X509::from_der(&leaf).unwrap();
        crate::security_config::verify_control_signature_for_key(
            &cert.public_key().unwrap(),
            message,
            &signature,
        )
        .unwrap();
        // A second load reuses the persistent signing/AK/EK handles.
        drop(signer);
        std::thread::sleep(std::time::Duration::from_millis(50));
        let (signer2, scheme2) = load_tpm2_tls_signer(&leaf, "tpm-leaf").unwrap();
        assert_eq!(scheme2, scheme);
        assert!(signer2
            .choose_scheme(&[scheme2])
            .unwrap()
            .sign(message)
            .is_ok());
        for name in env_names {
            std::env::remove_var(name);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
