//! One TLS transaction: handshake, bounded request read, vhost routing, header
//! + streamed body write, and close_notify sequencing.
//!
//! Milestone 6 adds the whole-transaction deadlines (PLAN.md §5): a trickling
//! peer cannot reset the timer by sending one byte just before the timeout
//! fires, because the socket's read/write timeout is refreshed to the remaining
//! budget before every I/O step. It also emits the single per-request log
//! record (PLAN.md §10) and serves 41 to connections accepted during a graceful
//! drain.

use std::io::{Read, Write};
use std::net::{IpAddr, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::StreamOwned;

use crate::gemini::{Body, Request, RequestError, Response};
use crate::logging::{self, RequestRecord};
use crate::router::ConnectionContext;
use crate::server::Runtime;
use crate::tls::client::{ClientCert, ClientIdentity};
use crate::tls::TlsSession;

/// The bounded streaming buffer size (PLAN.md §5).
const CHUNK: usize = 64 * 1024;

/// Per-connection metadata threaded from `serve` to the request log.
struct Meta {
    request_id: String,
    started: Instant,
    handshake_deadline: Instant,
    peer_ip: Option<IpAddr>,
    peer_port: Option<u16>,
    local_port: u16,
}

/// Serve one accepted connection to completion against the current runtime
/// snapshot. Emits exactly one request record on a served/failed request, or a
/// debug connection error when the connection fails before a request exists.
pub fn serve(runtime: Arc<Runtime>, stream: TcpStream) {
    let request_id = logging::request_id();
    let started = Instant::now();
    let peer = stream.peer_addr().ok();
    let peer_ip = peer.map(|a| a.ip());
    let peer_port = peer.map(|a| a.port());
    let local_port = stream.local_addr().map(|a| a.port()).unwrap_or(1965);

    // A single handshake deadline spans the ClientHello read (in `tls.accept`)
    // and the rest of the handshake (in `serve_session`).
    let handshake_deadline =
        Instant::now() + Duration::from_secs(runtime.server.handshake_timeout_secs);
    let _ = stream.set_read_timeout(Some(
        handshake_deadline.saturating_duration_since(Instant::now()),
    ));

    let session = match runtime.tls.accept(stream, handshake_deadline) {
        Ok(s) => s,
        Err(e) => {
            logging::connection_error(&request_id, peer_ip, &e.to_string());
            return;
        }
    };

    serve_session(
        session,
        runtime,
        Meta {
            request_id,
            started,
            handshake_deadline,
            peer_ip,
            peer_port,
            local_port,
        },
    );
}

/// Serve a single 41 to a connection accepted during graceful drain: complete a
/// TLS handshake with the default certificate and write `41 Server unavailable`
/// + close_notify, without reading a request (P §Status 41; PLAN.md §5).
pub fn serve_unavailable(runtime: Arc<Runtime>, stream: TcpStream) {
    let deadline = Instant::now() + Duration::from_secs(runtime.server.handshake_timeout_secs);
    let _ = stream.set_read_timeout(Some(deadline.saturating_duration_since(Instant::now())));
    let mut session = match runtime.tls.accept(stream, deadline) {
        Ok(s) => s,
        Err(_) => return, // handshake failed during drain; nothing to serve
    };
    if complete_handshake_deadline(&mut session.tls, deadline).is_err() {
        return;
    }
    let header = match Response::server_unavailable().encode_header() {
        Ok(h) => h,
        Err(_) => return,
    };
    let write_deadline = Instant::now() + Duration::from_secs(runtime.server.response_timeout_secs);
    let mut bytes = 0u64;
    let _ = write_all_deadline(&mut session.tls, &header, &mut bytes, write_deadline);
    let _ = session.tls.flush();
    session.tls.conn.send_close_notify();
    let _ = session.tls.flush();
    let _ = session.tls.sock.shutdown(std::net::Shutdown::Both);
}

fn serve_session(mut session: TlsSession, runtime: Arc<Runtime>, meta: Meta) {
    // Rest of the handshake, under the same deadline that began in `serve`.
    if let Err(e) = complete_handshake_deadline(&mut session.tls, meta.handshake_deadline) {
        logging::connection_error(
            &meta.request_id,
            meta.peer_ip,
            &format!("TLS handshake: {e}"),
        );
        return;
    }

    let sni = session.sni.clone();
    let tls_version = negotiated_tls_version(&session);
    let cipher = session
        .tls
        .conn
        .negotiated_cipher_suite()
        .map(|c| c.suite().as_str().unwrap_or("unknown").to_string());
    let client_cert_present = session
        .tls
        .conn
        .peer_certificates()
        .is_some_and(|c| !c.is_empty());

    // Whole-transaction request-read deadline (slowloris protection): the read
    // timeout is refreshed to the remaining budget before each byte read, so a
    // dribbling peer cannot keep the connection alive past the deadline.
    let read_deadline = Instant::now() + Duration::from_secs(runtime.server.request_timeout_secs);
    let request = {
        let mut reader = DeadlineReader {
            tls: &mut session.tls,
            deadline: read_deadline,
        };
        Request::read_from(&mut reader, meta.local_port)
    };

    let mut path: Option<String> = None;
    let mut vhost: Option<String> = None;

    let response = match request {
        Ok(req) => {
            path = Some(req.uri.normalized_path());
            vhost = Some(req.uri.host.clone());
            if let Some(ip) = meta.peer_ip {
                if !runtime.rate_limiter.allow(ip) {
                    logging::rate_limited(&meta.request_id, ip);
                    Response::slow_down()
                } else {
                    route_response(&runtime, &session, &req, sni.clone())
                }
            } else {
                route_response(&runtime, &session, &req, sni.clone())
            }
        }
        Err(RequestError::BadRequest(_)) => Response::bad_request(),
        Err(RequestError::Uri(err)) => crate::gemini::RequestUri::error_response(&err),
        Err(RequestError::Io(e)) => {
            logging::connection_error(
                &meta.request_id,
                meta.peer_ip,
                &format!("request read: {e}"),
            );
            return;
        }
    };

    let response_timeout = Duration::from_secs(runtime.server.response_timeout_secs);
    let (status, bytes_sent, write_ok) = finish(session, response, response_timeout);

    let mut outcome = outcome_for_status(status);
    if !write_ok {
        outcome = "write_error";
    }

    logging::request(&RequestRecord {
        request_id: meta.request_id,
        started: meta.started,
        client_ip: meta.peer_ip,
        client_port: meta.peer_port,
        local_port: meta.local_port,
        sni,
        vhost,
        path,
        status: Some(status),
        bytes_sent,
        outcome,
        client_cert_present: Some(client_cert_present),
        tls_version,
        cipher,
    });
}

/// Inspect the peer certificate and route the request to the router.
fn route_response(
    runtime: &Runtime,
    session: &TlsSession,
    req: &Request,
    sni: Option<String>,
) -> Response {
    let client_cert = match session
        .tls
        .conn
        .peer_certificates()
        .and_then(|chain| chain.first())
    {
        None => ClientCert::Absent,
        Some(cert) => {
            let now = time::OffsetDateTime::now_utc();
            match ClientIdentity::inspect(cert.as_ref(), now) {
                Ok(identity) => ClientCert::Valid(identity),
                Err(reason) => ClientCert::Invalid(reason),
            }
        }
    };
    let ctx = ConnectionContext { sni, client_cert };
    runtime.router.route(req, &ctx)
}

/// The Gemini outcome name for a response status (PLAN.md §10 `outcome`).
fn outcome_for_status(status: u8) -> &'static str {
    match status {
        20 => "success",
        10 | 11 => "input",
        30 | 31 => "redirect",
        40 => "temporary_failure",
        41 => "server_unavailable",
        44 => "rate_limited",
        50 => "permanent_failure",
        51 => "not_found",
        52 => "gone",
        53 => "proxy_refused",
        59 => "bad_request",
        60 => "client_cert_required",
        61 => "client_unauthorized",
        62 => "client_cert_invalid",
        _ => "error",
    }
}

/// Write the response header, stream any body, then close_notify and close.
/// Returns `(status_sent, bytes_sent, write_ok)` for the one request log.
fn finish(
    mut session: TlsSession,
    response: Response,
    response_timeout: Duration,
) -> (u8, u64, bool) {
    let (header, status_sent) = match response.encode_header() {
        Ok(h) => (h, response.status.code()),
        // A header that fails validation is a server defect (config supplied a
        // bad MIME); fall back to a generic 50 rather than writing invalid bytes.
        Err(_) => {
            let fallback = Response::permanent_failure();
            let status = fallback.status.code();
            match fallback.encode_header() {
                Ok(h) => (h, status),
                Err(_) => (Vec::new(), status),
            }
        }
    };

    let mut bytes_sent = 0u64;
    let write_deadline = Instant::now() + response_timeout;

    let result: std::io::Result<()> = (|| {
        write_all_deadline(&mut session.tls, &header, &mut bytes_sent, write_deadline)?;
        if let Body::File { mut file } = response.body {
            let mut buf = [0u8; CHUNK];
            loop {
                match file.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => write_all_deadline(
                        &mut session.tls,
                        &buf[..n],
                        &mut bytes_sent,
                        write_deadline,
                    )?,
                    Err(e) => {
                        // Mid-stream read failure: the body is truncated. This
                        // must never be reported as a clean success; attempt a
                        // best-effort close_notify and surface the error.
                        session.tls.conn.send_close_notify();
                        let _ = session.tls.flush();
                        return Err(e);
                    }
                }
            }
        }
        session.tls.flush()?;
        // P §Closing connections: the server MUST use TLS close_notify.
        session.tls.conn.send_close_notify();
        session.tls.flush()
    })();

    let _ = session.tls.sock.shutdown(std::net::Shutdown::Both);
    (status_sent, bytes_sent, result.is_ok())
}

/// Drive the rustls handshake to completion on a blocking socket, refreshing the
/// read timeout to the remaining budget before each `complete_io` step so a
/// dribbling handshake cannot outlive `deadline` (PLAN.md §5).
fn complete_handshake_deadline(
    tls: &mut StreamOwned<rustls::ServerConnection, TcpStream>,
    deadline: Instant,
) -> std::io::Result<()> {
    while tls.conn.is_handshaking() {
        let remaining = deadline_remaining(deadline)?;
        tls.sock.set_read_timeout(Some(remaining))?;
        tls.conn.complete_io(&mut tls.sock)?;
    }
    Ok(())
}

/// A `Read` adapter over the TLS stream that refreshes the socket read timeout
/// to the remaining budget before every read, enforcing a whole-transaction
/// deadline on the request read (slowloris protection; PLAN.md §5).
struct DeadlineReader<'a> {
    tls: &'a mut StreamOwned<rustls::ServerConnection, TcpStream>,
    deadline: Instant,
}

impl Read for DeadlineReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let remaining = deadline_remaining(self.deadline)?;
        self.tls.sock.set_read_timeout(Some(remaining))?;
        self.tls.read(buf)
    }
}

/// Write `buf` fully to the TLS stream, refreshing the write timeout to the
/// remaining budget before each write so a slow reader cannot extend the
/// whole-transaction deadline (PLAN.md §5). Returns the bytes actually written
/// (accumulated into `count`).
fn write_all_deadline(
    tls: &mut StreamOwned<rustls::ServerConnection, TcpStream>,
    mut buf: &[u8],
    count: &mut u64,
    deadline: Instant,
) -> std::io::Result<()> {
    while !buf.is_empty() {
        let remaining = deadline_remaining(deadline)?;
        tls.sock.set_write_timeout(Some(remaining))?;
        let n = tls.write(buf)?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "TLS write returned zero bytes",
            ));
        }
        *count += n as u64;
        buf = &buf[n..];
    }
    Ok(())
}

/// The time remaining until `deadline`, or a `TimedOut` error once it has
/// passed.
fn deadline_remaining(deadline: Instant) -> std::io::Result<Duration> {
    let now = Instant::now();
    if now >= deadline {
        Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "transaction deadline exceeded",
        ))
    } else {
        Ok(deadline - now)
    }
}

/// The negotiated TLS protocol version as a stable string (debug logging).
fn negotiated_tls_version(session: &TlsSession) -> Option<&'static str> {
    match session.tls.conn.protocol_version()? {
        rustls::ProtocolVersion::TLSv1_2 => Some("TLSv1.2"),
        rustls::ProtocolVersion::TLSv1_3 => Some("TLSv1.3"),
        _ => Some("unknown"),
    }
}
