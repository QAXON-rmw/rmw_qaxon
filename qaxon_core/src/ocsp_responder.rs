//! Minimal OCSP responder hosting for QAXON private PKI deployments.
//!
//! QAXON's TLS verifier already consumes DER OCSP staples and AIA OCSP URLs.
//! This module lets `qaxon_daemon` or `qaxon_broker` host an OCSP HTTP
//! responder next to the deployment CA when `QAXON_OCSP_RESPONDER_LISTEN` is
//! configured. Responses are generated from an OpenSSL CA index file with the
//! configured responder certificate/key; requests are bounded, concurrency is
//! capped, and every generated response is structurally validated before it is
//! returned.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use openssl::ocsp::{OcspResponse, OcspResponseStatus};

const MAX_OCSP_REQUEST_BYTES: usize = 64 * 1024;
const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
const MAX_CONCURRENT_REQUESTS: usize = 16;
const IO_TIMEOUT: Duration = Duration::from_secs(3);

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Debug)]
pub struct OcspResponderConfig {
    /// Address to bind (use port 0 in tests to pick an ephemeral port).
    pub listen: SocketAddr,
    /// CA certificate trusted by OCSP clients (`-CA` for openssl ocsp).
    pub ca_cert: PathBuf,
    /// Responder certificate (`-rsigner`). May equal the CA certificate.
    pub responder_cert: PathBuf,
    /// Responder private key (`-rkey`). May equal the CA key.
    pub responder_key: PathBuf,
    /// OpenSSL CA index file containing serial/status rows.
    pub index_file: PathBuf,
    /// Optional extra chain certificate passed with `-chain`.
    pub chain_cert: Option<PathBuf>,
    /// OpenSSL CLI binary (defaults to `openssl` or `QAXON_OPENSSL_BIN`).
    pub openssl_bin: PathBuf,
    /// Generated-response cache lifetime; 0 disables caching.
    pub cache_secs: u64,
}

impl OcspResponderConfig {
    pub fn from_env() -> Result<Option<Self>, String> {
        let Some(listen_raw) = std::env::var("QAXON_OCSP_RESPONDER_LISTEN")
            .ok()
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty())
        else {
            return Ok(None);
        };
        let listen: SocketAddr = listen_raw.parse().map_err(|error| {
            format!("invalid QAXON_OCSP_RESPONDER_LISTEN '{listen_raw}': {error}")
        })?;
        let required = |name: &str| -> Result<PathBuf, String> {
            std::env::var(name)
                .ok()
                .map(|value| value.trim().to_string())
                .filter(|value| !value.is_empty())
                .map(PathBuf::from)
                .ok_or_else(|| {
                    format!("{name} is required when QAXON_OCSP_RESPONDER_LISTEN is set")
                })
        };
        let config = Self {
            listen,
            ca_cert: required("QAXON_OCSP_RESPONDER_CA_CERT")?,
            responder_cert: required("QAXON_OCSP_RESPONDER_CERT")?,
            responder_key: required("QAXON_OCSP_RESPONDER_KEY")?,
            index_file: required("QAXON_OCSP_RESPONDER_INDEX")?,
            chain_cert: std::env::var("QAXON_OCSP_RESPONDER_CHAIN")
                .ok()
                .map(|value| value.trim().to_string())
                .filter(|value| !value.is_empty())
                .map(PathBuf::from),
            openssl_bin: std::env::var("QAXON_OPENSSL_BIN")
                .ok()
                .map(|value| value.trim().to_string())
                .filter(|value| !value.is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("openssl")),
            cache_secs: std::env::var("QAXON_OCSP_RESPONDER_CACHE_SECS")
                .ok()
                .and_then(|value| value.trim().parse::<u64>().ok())
                .unwrap_or(30)
                .clamp(0, 3600),
        };
        config.validate()?;
        Ok(Some(config))
    }

    fn validate(&self) -> Result<(), String> {
        for (label, path) in [
            ("CA certificate", &self.ca_cert),
            ("responder certificate", &self.responder_cert),
            ("responder key", &self.responder_key),
            ("CA index", &self.index_file),
        ] {
            if !path.is_file() {
                return Err(format!(
                    "OCSP responder {label} is missing: {}",
                    path.display()
                ));
            }
        }
        if let Some(chain) = &self.chain_cert {
            if !chain.is_file() {
                return Err(format!(
                    "OCSP responder chain certificate is missing: {}",
                    chain.display()
                ));
            }
        }
        Ok(())
    }
}

/// Generate one DER OCSP response for a DER request using the OpenSSL CLI.
///
/// The generated response is parsed before being returned, so malformed or
/// unsuccessful responder output fails closed.
pub fn generate_ocsp_response(
    config: &OcspResponderConfig,
    request_der: &[u8],
) -> Result<Vec<u8>, String> {
    if request_der.is_empty() || request_der.len() > MAX_OCSP_REQUEST_BYTES {
        return Err("OCSP request is empty or too large".into());
    }
    // Parse the request first so garbage cannot spawn a CLI process.
    openssl::ocsp::OcspRequest::from_der(request_der)
        .map_err(|error| format!("parse OCSP request: {error}"))?;
    let id = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let work =
        std::env::temp_dir().join(format!("qaxon-ocsp-responder-{}-{id}", std::process::id()));
    let _ = std::fs::remove_dir_all(&work);
    std::fs::create_dir_all(&work).map_err(|error| format!("create OCSP work dir: {error}"))?;
    let _cleanup = DirGuard(work.clone());
    let request_path = work.join("request.der");
    let response_path = work.join("response.der");
    std::fs::write(&request_path, request_der)
        .map_err(|error| format!("write OCSP request: {error}"))?;
    let mut command = std::process::Command::new(&config.openssl_bin);
    command
        .arg("ocsp")
        .arg("-index")
        .arg(&config.index_file)
        .arg("-rsigner")
        .arg(&config.responder_cert)
        .arg("-rkey")
        .arg(&config.responder_key)
        .arg("-CA")
        .arg(&config.ca_cert)
        .arg("-reqin")
        .arg(&request_path)
        .arg("-respout")
        .arg(&response_path)
        .arg("-ndays")
        .arg("1");
    if let Some(chain) = &config.chain_cert {
        command.arg("-chain").arg(chain);
    }
    let output = command
        .output()
        .map_err(|error| format!("run openssl ocsp responder: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "openssl ocsp responder failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    let response = std::fs::read(&response_path)
        .map_err(|error| format!("read generated OCSP response: {error}"))?;
    let parsed = OcspResponse::from_der(&response)
        .map_err(|error| format!("parse generated OCSP response: {error}"))?;
    if parsed.status() != OcspResponseStatus::SUCCESSFUL {
        return Err("generated OCSP response status is not successful".into());
    }
    parsed
        .basic()
        .map_err(|error| format!("read generated OCSP basic response: {error}"))?;
    Ok(response)
}

struct DirGuard(PathBuf);
impl Drop for DirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct ResponseCache {
    responses: HashMap<Vec<u8>, (Instant, Vec<u8>)>,
    index_mtime: Option<std::time::SystemTime>,
}

impl ResponseCache {
    fn new() -> Self {
        Self {
            responses: HashMap::new(),
            index_mtime: None,
        }
    }
}

fn index_mtime(path: &Path) -> Option<std::time::SystemTime> {
    std::fs::metadata(path)
        .ok()
        .and_then(|meta| meta.modified().ok())
}

fn decode_get_request(path: &str) -> Result<Vec<u8>, String> {
    let encoded = path.split('?').next().unwrap_or("").trim_start_matches('/');
    if encoded.is_empty() {
        return Err("empty OCSP GET request".into());
    }
    let mut normalized = String::with_capacity(encoded.len());
    let bytes = encoded.as_bytes();
    let mut index = 0usize;
    while index < bytes.len() {
        match bytes[index] {
            b'%' if index + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[index + 1..index + 3])
                    .map_err(|_| "invalid OCSP URL encoding".to_string())?;
                let value = u8::from_str_radix(hex, 16)
                    .map_err(|_| "invalid OCSP URL encoding".to_string())?;
                normalized.push(value as char);
                index += 3;
            }
            b'+' => {
                normalized.push(' ');
                index += 1;
            }
            byte => {
                normalized.push(byte as char);
                index += 1;
            }
        }
    }
    let cleaned: String = normalized.chars().filter(|c| !c.is_whitespace()).collect();
    let decoded = STANDARD
        .decode(cleaned.as_bytes())
        .or_else(|_| URL_SAFE_NO_PAD.decode(cleaned.as_bytes()))
        .map_err(|_| "invalid base64 OCSP GET request".to_string())?;
    Ok(decoded)
}

fn read_http_request(stream: &mut TcpStream) -> Result<(String, Vec<u8>), String> {
    let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
    let mut buffer = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
            break pos;
        }
        if buffer.len() > MAX_HTTP_HEADER_BYTES {
            return Err("HTTP header too large".into());
        }
        let read = stream
            .read(&mut chunk)
            .map_err(|error| format!("read OCSP HTTP request: {error}"))?;
        if read == 0 {
            return Err("OCSP HTTP request ended before headers".into());
        }
        buffer.extend_from_slice(&chunk[..read]);
    };
    let header_text = String::from_utf8_lossy(&buffer[..header_end]).to_string();
    let request_line = header_text
        .lines()
        .next()
        .ok_or_else(|| "missing HTTP request line".to_string())?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let target = parts.next().unwrap_or("/").to_string();
    let mut content_length = 0usize;
    for line in header_text.lines().skip(1) {
        if let Some((name, value)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("content-length") {
                content_length = value
                    .trim()
                    .parse::<usize>()
                    .map_err(|_| "invalid Content-Length".to_string())?;
            }
        }
    }
    if content_length > MAX_OCSP_REQUEST_BYTES {
        return Err("OCSP request body too large".into());
    }
    let mut body = buffer[header_end + 4..].to_vec();
    if body.len() > content_length {
        body.truncate(content_length);
    }
    while body.len() < content_length {
        let remaining = content_length - body.len();
        let want = remaining.min(chunk.len());
        let read = stream
            .read(&mut chunk[..want])
            .map_err(|error| format!("read OCSP request body: {error}"))?;
        if read == 0 {
            return Err("OCSP request body truncated".into());
        }
        body.extend_from_slice(&chunk[..read]);
    }
    if method == "GET" {
        return Ok((method, decode_get_request(&target)?));
    }
    Ok((method, body))
}

fn write_http_response(stream: &mut TcpStream, status: &str, content_type: &str, body: &[u8]) {
    let header = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(header.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
}

/// Bind and spawn an OCSP responder. Returns the bound socket address and the
/// server thread handle.
pub fn spawn_ocsp_responder(
    config: OcspResponderConfig,
) -> Result<(SocketAddr, std::thread::JoinHandle<()>), String> {
    config.validate()?;
    let listener = TcpListener::bind(config.listen)
        .map_err(|error| format!("bind OCSP responder {}: {error}", config.listen))?;
    let addr = listener
        .local_addr()
        .map_err(|error| format!("read OCSP responder address: {error}"))?;
    let active = Arc::new(AtomicUsize::new(0));
    let cache = Arc::new(std::sync::Mutex::new(ResponseCache::new()));
    let handle = std::thread::Builder::new()
        .name("qaxon-ocsp-responder".into())
        .spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else {
                    continue;
                };
                let active = active.clone();
                let cache = cache.clone();
                let config = config.clone();
                std::thread::spawn(move || {
                    if active.fetch_add(1, Ordering::AcqRel) >= MAX_CONCURRENT_REQUESTS {
                        active.fetch_sub(1, Ordering::AcqRel);
                        write_http_response(
                            &mut stream,
                            "503 Service Unavailable",
                            "text/plain",
                            b"too many concurrent OCSP requests",
                        );
                        return;
                    }
                    let _guard = ActiveGuard(&active);
                    let (method, request) = match read_http_request(&mut stream) {
                        Ok(values) => values,
                        Err(error) => {
                            write_http_response(
                                &mut stream,
                                "400 Bad Request",
                                "text/plain",
                                error.as_bytes(),
                            );
                            return;
                        }
                    };
                    if method != "POST" && method != "GET" {
                        write_http_response(
                            &mut stream,
                            "405 Method Not Allowed",
                            "text/plain",
                            b"method not allowed",
                        );
                        return;
                    }
                    let response = {
                        let cache_key = request.clone();
                        let mut cache = cache.lock().unwrap();
                        let mtime = index_mtime(&config.index_file);
                        if cache.index_mtime != mtime {
                            cache.responses.clear();
                            cache.index_mtime = mtime;
                        }
                        if config.cache_secs > 0 {
                            if let Some((fetched, response)) = cache.responses.get(&cache_key) {
                                if fetched.elapsed() < Duration::from_secs(config.cache_secs) {
                                    Some(response.clone())
                                } else {
                                    None
                                }
                            } else {
                                None
                            }
                        } else {
                            None
                        }
                    };
                    let response = match response {
                        Some(response) => Ok(response),
                        None => {
                            let generated = generate_ocsp_response(&config, &request);
                            if let Ok(bytes) = &generated {
                                if config.cache_secs > 0 {
                                    let mut cache = cache.lock().unwrap();
                                    if cache.responses.len() > 1024 {
                                        cache.responses.clear();
                                    }
                                    cache
                                        .responses
                                        .insert(request.clone(), (Instant::now(), bytes.clone()));
                                }
                            }
                            generated
                        }
                    };
                    match response {
                        Ok(bytes) => write_http_response(
                            &mut stream,
                            "200 OK",
                            "application/ocsp-response",
                            &bytes,
                        ),
                        Err(error) => write_http_response(
                            &mut stream,
                            "500 Internal Server Error",
                            "text/plain",
                            error.as_bytes(),
                        ),
                    }
                });
            }
        })
        .map_err(|error| format!("spawn OCSP responder thread: {error}"))?;
    Ok((addr, handle))
}

struct ActiveGuard<'a>(&'a AtomicUsize);
impl<'a> Drop for ActiveGuard<'a> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Validate and spawn the responder when `QAXON_OCSP_RESPONDER_LISTEN` is set.
/// Returns `Ok(None)` when hosting is not configured.
pub fn spawn_from_env() -> Result<Option<(SocketAddr, std::thread::JoinHandle<()>)>, String> {
    let Some(config) = OcspResponderConfig::from_env()? else {
        return Ok(None);
    };
    spawn_ocsp_responder(config).map(Some)
}
