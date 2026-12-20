//! Remote audit retry/spool and local audit-log hardening checks.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[test]
fn remote_audit_retries_and_spools_and_local_log_rejects_symlinks() {
    let root = std::env::temp_dir().join(format!("qaxon_audit_test_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let attempts = Arc::new(AtomicUsize::new(0));
    let headers = Arc::new(Mutex::new(Vec::<String>::new()));
    let stop = Arc::new(AtomicBool::new(false));
    let attempts_server = attempts.clone();
    let headers_server = headers.clone();
    let stop_server = stop.clone();
    let server = std::thread::spawn(move || {
        while !stop_server.load(Ordering::Acquire) {
            let (mut stream, _) = match listener.accept() {
                Ok(pair) => pair,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5));
                    continue;
                }
                Err(_) => break,
            };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            let mut request = Vec::new();
            let mut chunk = [0u8; 4096];
            while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                match stream.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => request.extend_from_slice(&chunk[..n]),
                }
                if request.len() > 256 * 1024 {
                    break;
                }
            }
            let header_end = request
                .windows(4)
                .position(|window| window == b"\r\n\r\n")
                .map(|pos| pos + 4)
                .unwrap_or(request.len());
            let header_text = String::from_utf8_lossy(&request[..header_end]).to_string();
            let content_length = header_text
                .lines()
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    name.trim()
                        .eq_ignore_ascii_case("content-length")
                        .then(|| value.trim().parse::<usize>().ok())?
                })
                .unwrap_or(0);
            while request.len() < header_end + content_length {
                match stream.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => request.extend_from_slice(&chunk[..n]),
                }
            }
            let attempt = attempts_server.fetch_add(1, Ordering::SeqCst) + 1;
            headers_server.lock().unwrap().push(header_text);
            let status = if attempt <= 2 {
                "500 Internal Server Error"
            } else {
                "200 OK"
            };
            let response =
                format!("HTTP/1.1 {status}\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
            let _ = stream.write_all(response.as_bytes());
            let _ = stream.flush();
        }
    });

    let spool = root.join("remote.spool");
    let remote_log = root.join("local.audit");
    std::env::set_var("QAXON_AUDIT_REMOTE_URL", format!("http://{addr}/audit"));
    std::env::set_var("QAXON_AUDIT_REMOTE_ALLOW_INSECURE_HTTP", "1");
    std::env::set_var("QAXON_AUDIT_REMOTE_SPOOL_FILE", &spool);
    std::env::set_var("QAXON_AUDIT_REMOTE_SPOOL_MAX_EVENTS", "16");
    std::env::set_var("QAXON_AUDIT_REMOTE_RETRY_MAX_MS", "100");
    std::env::set_var("QAXON_AUDIT_REMOTE_TIMEOUT_MS", "1000");
    std::env::set_var("QAXON_AUDIT_LOG", &remote_log);
    qaxon_core::security_config::audit_event("audit_test_event", "durable-remote-delivery");

    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        let delivered = attempts.load(Ordering::SeqCst) >= 3;
        let spool_empty = std::fs::read(&spool)
            .map(|bytes| bytes.is_empty())
            .unwrap_or(false);
        if delivered && spool_empty {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "remote audit retry/spool did not converge: attempts={} spool={:?}",
            attempts.load(Ordering::SeqCst),
            std::fs::read_to_string(&spool).ok()
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(
        std::fs::metadata(&spool).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        std::fs::metadata(&remote_log).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(
        headers
            .lock()
            .unwrap()
            .iter()
            .any(|header| header.to_ascii_lowercase().contains("x-qaxon-audit-id:")),
        "remote audit requests must carry an idempotency/audit id header"
    );
    assert!(qaxon_core::security_config::verify_audit_log(&remote_log).unwrap() >= 1);

    // A symlinked audit log must be rejected rather than written through.
    let target = root.join("symlink-target.audit");
    let link = root.join("symlink.audit");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    std::env::set_var("QAXON_AUDIT_LOG", &link);
    qaxon_core::security_config::audit_event("audit_symlink_test", "must-not-follow");
    assert!(
        !target.exists(),
        "audit_event must not follow a symlinked audit log path"
    );
    std::env::remove_var("QAXON_AUDIT_LOG");
    stop.store(true, Ordering::Release);
    let _ = server.join();
    let _ = std::fs::remove_dir_all(&root);
}
