//! Milestone 6 abuse and observability integration tests against the running
//! binary: slowloris (dribbled request line dropped at the whole-transaction
//! read deadline), request-flood backpressure with recovery, the bare-CR
//! read-deadline live test deferred from milestone 3, oversized-header/injection
//! attempts, repeated traversal probes logged and answered 59, rate-limit
//! sustained-trigger then recovery, and 41-during-drain on SIGTERM.

mod support;

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::time::{Duration, Instant};

use support::{dns_name, free_port, handshake, spawn_toml, temp_dir};

const HOST: &str = "example.com";

fn docroot(label: &str) -> std::path::PathBuf {
    temp_dir(&format!("mebsuta_abuse_doc_{label}"))
}

/// Spawn a single-site server with `server_extra` (e.g. timeouts/workers/rate)
/// appended to the `[server]` block and `site_extra` to the `[[sites]]` block.
fn spawn(docroot: &Path, server_extra: &str, site_extra: &str) -> support::ServerHandle {
    let state_dir = temp_dir("mebsuta_abuse_state");
    let port = free_port();
    let config = format!(
        "[server]\nlisten = [\"127.0.0.1:{port}\"]\ndefault_site = \"{HOST}\"\nstate_dir = \"{state}\"\n{server_extra}\n\n\
         [[sites]]\nhostname = \"{HOST}\"\ndocroot = \"{root}\"\n{site_extra}\n",
        state = state_dir.display(),
        root = docroot.display(),
    );
    spawn_toml(&config, state_dir, port)
}

// --- Slowloris / whole-transaction read deadline ----------------------------

#[test]
fn slowloris_request_line_is_dropped_at_read_deadline() {
    let dir = docroot("slowloris");
    std::fs::write(dir.join("index.gmi"), "root\n").unwrap();
    let srv = spawn(&dir, "request_timeout_secs = 2\n", "");

    let (_, mut tls) = handshake(dns_name(HOST), srv.addr);
    let start = Instant::now();
    // Dribble the request line byte-by-byte, one byte every 300 ms, for longer
    // than the 2 s request deadline. The server must drop the connection at the
    // whole-transaction deadline (PLAN.md §5), not hang and not drop instantly.
    for &b in b"gemini" {
        if tls.write_all(&[b]).is_err() {
            break;
        }
        let _ = tls.flush();
        std::thread::sleep(Duration::from_millis(300));
    }

    // The server sends no response and no close_notify on a read timeout — it
    // closes the socket. A hang would surface here as our own read timeout.
    let _ = tls.sock.set_read_timeout(Some(Duration::from_secs(5)));
    let mut tmp = [0u8; 8];
    match tls.read(&mut tmp) {
        Ok(0) => {}                                                   // clean close_notify
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {} // dropped, no close_notify
        other => panic!("slowloris connection must be dropped, got {other:?}"),
    }

    let elapsed = start.elapsed();
    assert!(
        elapsed >= Duration::from_millis(1500),
        "must not drop before the deadline: {elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_secs(6),
        "must not hang: {elapsed:?}"
    );

    // The server remains healthy after the abuse.
    assert!(support::get(srv.addr, HOST, "/").starts_with(b"20"));
}

#[test]
fn bare_cr_framing_is_dropped_at_read_deadline() {
    // Milestone-3 deferred live test: a client that sends a bare-CR-terminated
    // request and then waits would deadlock the server without a read deadline.
    // The milestone-6 whole-transaction deadline drops it instead.
    let dir = docroot("bare_cr");
    std::fs::write(dir.join("index.gmi"), "root\n").unwrap();
    let srv = spawn(&dir, "request_timeout_secs = 2\n", "");

    let (_, mut tls) = handshake(dns_name(HOST), srv.addr);
    let raw = format!("gemini://{HOST}:{}/x\r", srv.addr.port());
    tls.write_all(raw.as_bytes()).unwrap();
    tls.flush().unwrap();

    let _ = tls.sock.set_read_timeout(Some(Duration::from_secs(5)));
    let mut tmp = [0u8; 8];
    match tls.read(&mut tmp) {
        Ok(0) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {}
        other => panic!("bare-CR connection must be dropped at the deadline, got {other:?}"),
    }
}

// --- Request flood / bounded backpressure -----------------------------------

fn count_open(conns: &mut [TcpStream]) -> usize {
    let mut open = 0;
    for c in conns.iter_mut() {
        c.set_nonblocking(true).unwrap();
        let mut buf = [0u8; 1];
        match c.read(&mut buf) {
            Ok(0) => {} // closed by server (FIN)
            Ok(_) => open += 1,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => open += 1, // still open
            Err(_) => {}                                                       // closed (RST)
        }
    }
    open
}

#[test]
fn request_flood_bounds_connections_and_recovers() {
    let dir = docroot("flood");
    std::fs::write(dir.join("index.gmi"), "ok\n").unwrap();
    // Two workers, a waiting queue of 2: at most 4 connections can be held in
    // flight; overflow is dropped by backpressure (PLAN.md §5).
    let srv = spawn(
        &dir,
        "workers = 2\nmax_waiting = 2\nhandshake_timeout_secs = 3\nrequest_timeout_secs = 3\n",
        "",
    );

    // Open 20 raw TCP connections that never send a ClientHello: the workers
    // block in the handshake, the queue fills, and the rest are dropped.
    let mut conns = Vec::new();
    for _ in 0..20 {
        conns.push(TcpStream::connect(srv.addr).unwrap());
    }

    // Wait for the accept loop to drain the backlog and drop the overflow, then
    // assert the server holds at most workers + max_waiting connections.
    let deadline = Instant::now() + Duration::from_secs(4);
    let mut open = 20;
    while open > 4 && Instant::now() < deadline {
        open = count_open(&mut conns);
        if open > 4 {
            std::thread::sleep(Duration::from_millis(50));
        }
    }
    assert!(
        open <= 4,
        "server must bound open connections to workers+max_waiting; got {open} open"
    );

    // Free the workers by closing the flood connections (their blocked handshake
    // reads then see EOF), and verify the server recovers.
    drop(conns);
    std::thread::sleep(Duration::from_millis(200));
    assert!(
        support::get(srv.addr, HOST, "/").starts_with(b"20"),
        "server must serve a valid request after the flood"
    );
}

// --- Oversized header / meta injection --------------------------------------

#[test]
fn oversized_uri_and_injected_controls_are_rejected() {
    let dir = docroot("oversize_inject");
    std::fs::write(dir.join("index.gmi"), "root\n").unwrap();
    let srv = spawn(&dir, "", "");

    // A 1025-byte URI is 59 (P §Requests: the URI MUST NOT exceed 1024 bytes).
    let mut uri = format!("gemini://{HOST}:{}/", srv.addr.port());
    while uri.len() < 1025 {
        uri.push('a');
    }
    let (_, mut tls) = handshake(dns_name(HOST), srv.addr);
    let mut line = uri.into_bytes();
    line.extend_from_slice(b"\r\n");
    assert_eq!(
        support::send_raw(&mut tls, &line),
        b"59 Bad request\r\n",
        "oversized URI must be 59"
    );

    // Control-character injection in the URI (CR/LF, NUL) is 59 — no request
    // data may inject a response header (PLAN.md §Review Focus 4).
    for injected in [
        "%0d%0a20 text/gemini\r\n",
        "%0d",
        "%0a",
        "%00",
        "%7f",
        "%1f",
    ] {
        let (_, mut tls) = handshake(dns_name(HOST), srv.addr);
        let raw = format!("gemini://{HOST}:{}/x{injected}", srv.addr.port());
        let mut line = raw.into_bytes();
        line.extend_from_slice(b"\r\n");
        assert_eq!(
            support::send_raw(&mut tls, &line),
            b"59 Bad request\r\n",
            "injected control {injected:?} must be 59"
        );
    }
}

// --- Traversal probes logged + 59 -------------------------------------------

/// Poll the server's stdout log until `pred` matches, for log-assertion tests
/// (the request record is written by the worker thread just after the response
/// is sent, so the log trails the client's receipt by a hair).
fn wait_for_log<F: Fn(&str) -> bool>(srv: &support::ServerHandle, pred: F) -> bool {
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if pred(&srv.read_stdout()) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    pred(&srv.read_stdout())
}

fn request_records_with_status(log: &str, status: u64) -> usize {
    log.lines()
        .filter(|l| {
            serde_json::from_str::<serde_json::Value>(l)
                .map(|v| v["event"] == "request" && v["status"].as_u64() == Some(status))
                .unwrap_or(false)
        })
        .count()
}

#[test]
fn traversal_probes_are_answered_59_and_logged() {
    let dir = docroot("traversal_log");
    std::fs::write(dir.join("index.gmi"), "root\n").unwrap();
    let srv = spawn(&dir, "", "");

    let probes = ["/../secret", "/%2e%2e/secret", "/..%2fsecret"];
    for p in probes {
        assert_eq!(support::get(srv.addr, HOST, p), b"59 Bad request\r\n");
    }

    // Each probe yields one single-line JSON request record with status 59.
    assert!(
        wait_for_log(&srv, |log| request_records_with_status(log, 59)
            >= probes.len()),
        "expected >= {} status-59 request records",
        probes.len()
    );
}

#[test]
fn request_log_redacts_query_and_records_statuses() {
    let dir = docroot("log_redact");
    std::fs::write(dir.join("index.gmi"), "root\n").unwrap();
    let srv = spawn(&dir, "", "");

    // A request whose query must never appear in the log (PLAN.md §10: queries
    // may contain 11 sensitive input).
    assert!(support::get(srv.addr, HOST, "/?secret=password123").starts_with(b"20"));
    assert!(support::get(srv.addr, HOST, "/missing.gmi").starts_with(b"51"));

    // The 51 request is recorded with its status; wait for the log to catch up.
    assert!(
        wait_for_log(&srv, |log| request_records_with_status(log, 51) >= 1),
        "expected a status-51 request record in the log"
    );

    // The query must never appear (checked after the log is known to be flushed).
    let log = srv.read_stdout();
    assert!(
        !log.contains("secret=password123"),
        "query string must never be logged"
    );
    assert!(
        !log.contains("password123"),
        "query value must never be logged"
    );
}

// --- Rate limiting: sustained trigger then recovery -------------------------

#[test]
fn rate_limit_throttles_then_recovers_after_window() {
    let dir = docroot("rate_recover");
    std::fs::write(dir.join("index.gmi"), "ok\n").unwrap();
    // Burst of 2, refill 600/min (10/s): the 3rd request is 44, then the bucket
    // refills within a second and a later request is served again.
    let srv = spawn(
        &dir,
        "rate_limit_per_ip_per_minute = 600\nrate_limit_burst = 2\n",
        "",
    );

    assert!(support::get(srv.addr, HOST, "/").starts_with(b"20"));
    assert!(support::get(srv.addr, HOST, "/").starts_with(b"20"));
    assert_eq!(
        support::get(srv.addr, HOST, "/"),
        b"44 Slow down\r\n",
        "3rd request must be rate-limited"
    );

    // Wait for the bucket to refill (2 tokens after ~200 ms at 10/s; 600 ms is
    // a generous margin), then the next request succeeds.
    std::thread::sleep(Duration::from_millis(600));
    assert!(
        support::get(srv.addr, HOST, "/").starts_with(b"20"),
        "request must succeed after the rate-limit window"
    );
}

// --- Graceful drain: 41 during shutdown -------------------------------------

#[test]
fn sigterm_drains_and_serves_41_to_new_connections() {
    let dir = docroot("drain");
    std::fs::write(dir.join("index.gmi"), "root\n").unwrap();
    let srv = spawn(&dir, "", "");

    // Begin graceful shutdown; a connection accepted during the drain window
    // must be answered 41 (server unavailable, P §Status 41; PLAN.md §5), not
    // served and not silently dropped.
    srv.signal(libc::SIGTERM);

    // The main loop polls signals every 100 ms; give it time to enter draining.
    std::thread::sleep(Duration::from_millis(300));

    let (_, mut tls) = handshake(dns_name(HOST), srv.addr);
    let uri = format!("gemini://{HOST}:{}/", srv.addr.port());
    assert_eq!(
        support::request(&mut tls, &uri),
        b"41 Server unavailable\r\n"
    );
}
