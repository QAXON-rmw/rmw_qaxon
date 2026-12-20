//! Remote audit batching, application ACK, bounded spool, and reload checks.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[test]
fn remote_audit_batches_requires_application_ack_and_keeps_bounded_spool() {
    let root = std::env::temp_dir().join(format!("qaxon_audit_durability_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let attempts = Arc::new(AtomicUsize::new(0));
    let requests = Arc::new(Mutex::new(Vec::<(usize, String)>::new()));
    let stop = Arc::new(AtomicBool::new(false));
    let attempts_server = attempts.clone();
    let requests_server = requests.clone();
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
            requests_server
                .lock()
                .unwrap()
                .push((attempt, String::from_utf8_lossy(&request).to_string()));
            if attempt == 1 {
                // Keep the first delivery in flight while the caller queues
                // enough events to trigger bounded-spool compaction.
                std::thread::sleep(Duration::from_millis(200));
            }
            let header = header_text.to_ascii_lowercase();
            let batch_id = header.lines().find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.trim()
                    .eq_ignore_ascii_case("x-qaxon-audit-batch-id")
                    .then(|| value.trim().to_string())
            });
            let response = match attempt {
                1 => "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 2\r\nConnection: close\r\n\r\nno".to_string(),
                2 => "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_string(),
                3 => "HTTP/1.1 200 OK\r\nX-QAXON-Audit-Ack: wrong\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_string(),
                _ => format!(
                    "HTTP/1.1 200 OK\r\nX-QAXON-Audit-Ack: {}\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    batch_id.unwrap_or_default()
                ),
            };
            let _ = stream.write_all(response.as_bytes());
            let _ = stream.flush();
        }
    });

    let spool = root.join("remote.spool");
    std::env::set_var("QAXON_AUDIT_REMOTE_URL", format!("http://{addr}/audit"));
    std::env::set_var("QAXON_AUDIT_REMOTE_ALLOW_INSECURE_HTTP", "1");
    std::env::set_var("QAXON_AUDIT_REMOTE_SPOOL_FILE", &spool);
    std::env::set_var("QAXON_AUDIT_REMOTE_SPOOL_MAX_EVENTS", "4");
    std::env::set_var("QAXON_AUDIT_REMOTE_RETRY_MAX_MS", "100");
    std::env::set_var("QAXON_AUDIT_REMOTE_TIMEOUT_MS", "1000");
    std::env::set_var("QAXON_AUDIT_REMOTE_BATCH_SIZE", "3");
    std::env::set_var("QAXON_AUDIT_REMOTE_REQUIRE_ACK", "1");
    for index in 0..5 {
        qaxon_core::security_config::audit_event("audit_batch_event", &format!("event-{index}"));
    }

    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let spool_empty = std::fs::read(&spool)
            .map(|bytes| bytes.is_empty())
            .unwrap_or(false);
        if attempts.load(Ordering::SeqCst) >= 4 && spool_empty {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "batch/ACK delivery did not converge: attempts={} spool={:?}",
            attempts.load(Ordering::SeqCst),
            std::fs::read_to_string(&spool).ok()
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    let captured = requests.lock().unwrap().clone();
    assert!(
        captured
            .iter()
            .any(|(_, request)| request.contains("\"events\":[")),
        "batch request should serialize an events array: {captured:?}"
    );
    assert!(
        captured.iter().any(|(_, request)| request
            .to_ascii_lowercase()
            .contains("x-qaxon-audit-batch-count: 3")),
        "batch size 3 request was not observed: {captured:?}"
    );
    assert!(
        captured
            .iter()
            .any(|(_, request)| request.contains("event-4")),
        "newest event was lost during bounded spool rewrite"
    );
    assert!(
        captured
            .iter()
            .all(|(attempt, request)| { *attempt == 1 || !request.contains("event-0") }),
        "evicted oldest event must not be retried after the first in-flight attempt: {captured:?}"
    );
    assert_eq!(
        std::fs::metadata(&spool).unwrap().permissions().mode() & 0o777,
        0o600
    );
    stop.store(true, Ordering::Release);
    let _ = server.join();
    let _ = std::fs::remove_dir_all(&root);
}

use std::os::unix::fs::PermissionsExt;
