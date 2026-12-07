//! Protocol-conformance matrix (PLAN.md §11.2/§11.3, §3 inventory).
//!
//! Byte-level and live-binary tests that pin the normative requirements named
//! in the milestone-5 definition of done: TLS `close_notify` on every response,
//! response-meta injection rejection and the 1024-byte meta boundary, the
//! status-code table with per-class meta rules, and query-component handling.
//! Client-certificate statuses live in `tests/client_certs.rs`.

mod support;

use mebsuta::gemini::{Body, Response, Status};

use support::{dns_name, free_port, handshake, request_with_close, spawn_toml, temp_dir};

const HOST: &str = "example.com";

// --- Response codec (tested against the library, not the binary) ------------

#[test]
fn response_rejects_injected_meta() {
    // CR, LF, CRLF, a leading BOM, and control characters must be rejected
    // before a socket write (P §Responses; PLAN.md §3 row 83, §Review Focus 4).
    let injections = [
        "a\rb",
        "a\nb",
        "a\r\nb",
        "\u{feff}oops",
        "a\u{0}b",
        "a\u{1f}b",
        "a\u{7f}b",
        "a\u{9}b",
        "a\r\n20 text/gemini\r\n",
    ];
    for meta in injections {
        let response = Response {
            status: Status::NotFound,
            meta: meta.to_string(),
            body: Body::Empty,
        };
        assert!(
            response.encode_header().is_err(),
            "injected meta {meta:?} must be rejected"
        );
    }
}

#[test]
fn response_meta_boundary_1024() {
    // Exactly 1024 meta bytes encode (header = 2 digits + SP + 1024 + CRLF =
    // 1029); 1025 is rejected (O §3.1 / PLAN.md §3 row 83).
    let ok = Response {
        status: Status::NotFound,
        meta: "x".repeat(1024),
        body: Body::Empty,
    };
    assert_eq!(ok.encode_header().unwrap().len(), 1029);

    let too_long = Response {
        status: Status::NotFound,
        meta: "x".repeat(1025),
        body: Body::Empty,
    };
    assert!(too_long.encode_header().is_err());
}

#[test]
fn status_code_table_verifies_meta_rules() {
    // Every defined status encodes to `<2 digits><SP><meta><CRLF>`; no undefined
    // status is representable (`Status` is a closed enum with no `from_u16`).
    //
    // Per-class meta rules (PLAN.md §3 rows 84, 88, 90, 93, 96–98):
    //   10/11 → the prompt, verbatim; 20 → MIME type; 30/31 → URI-reference;
    //   4x–6x → nonempty human-readable text.
    let input = Response::input("Enter your name", false)
        .encode_header()
        .unwrap();
    assert_eq!(input, b"10 Enter your name\r\n");

    let sensitive = Response::input("Enter your name", true)
        .encode_header()
        .unwrap();
    assert_eq!(sensitive, b"11 Enter your name\r\n");

    let success = Response::success("text/gemini; charset=utf-8")
        .encode_header()
        .unwrap();
    assert_eq!(success, b"20 text/gemini; charset=utf-8\r\n");

    assert_eq!(
        Response::redirect(false, "/target/")
            .encode_header()
            .unwrap(),
        b"30 /target/\r\n"
    );
    assert_eq!(
        Response::redirect(true, "/target/")
            .encode_header()
            .unwrap(),
        b"31 /target/\r\n"
    );

    // The complete 18-status table, byte-prefix checked (two digits + SP).
    let table: &[(Status, &str)] = &[
        (Status::Input, "prompt"),
        (Status::SensitiveInput, "prompt"),
        (Status::Success, "text/plain"),
        (Status::RedirectTemporary, "/x"),
        (Status::RedirectPermanent, "/x"),
        (Status::TemporaryFailure, "Temporary failure"),
        (Status::ServerUnavailable, "Server unavailable"),
        (Status::CgiError, "CGI error"),
        (Status::ProxyError, "Proxy error"),
        (Status::SlowDown, "Slow down"),
        (Status::PermanentFailure, "Permanent failure"),
        (Status::NotFound, "Not found"),
        (Status::Gone, "Gone"),
        (Status::ProxyRequestRefused, "Proxy request refused"),
        (Status::BadRequest, "Bad request"),
        (
            Status::ClientCertificateRequired,
            "Client certificate required",
        ),
        (
            Status::CertificateNotAuthorized,
            "Certificate not authorized",
        ),
        (Status::CertificateNotValid, "Certificate not valid"),
    ];
    for (status, meta) in table {
        let header = Response {
            status: *status,
            meta: (*meta).to_string(),
            body: Body::Empty,
        }
        .encode_header()
        .unwrap();
        assert_eq!(&header[0..2], format!("{:02}", status.code()).as_bytes());
        assert_eq!(header[2], b' ');
        assert!(header.ends_with(b"\r\n"));
        // Non-20 statuses must never carry a body (P §Temporary/Permanent
        // failure, §Client certificates; PLAN.md §3 rows 96–97).
        if *status != Status::Success {
            assert!(Response {
                status: *status,
                meta: (*meta).to_string(),
                body: Body::Empty,
            }
            .with_file(temp_file())
            .is_err());
        }
    }
}

fn temp_file() -> std::fs::File {
    std::fs::File::create(
        std::env::temp_dir().join(format!("mebsuta_conformance_{}.tmp", std::process::id())),
    )
    .unwrap()
}

// --- Live binary tests ------------------------------------------------------

/// Spawn a site with a public index, a subdirectory (for the 31 slash
/// redirect), and a protected `/private/` prefix (for 60). Returns the handle
/// and port.
fn spawn() -> support::ServerHandle {
    let state_dir = temp_dir("mebsuta_conformance_state");
    let root = temp_dir("mebsuta_conformance_root");
    std::fs::write(root.join("index.gmi"), "home\n").unwrap();
    std::fs::create_dir_all(root.join("sub")).unwrap();
    std::fs::write(root.join("sub").join("index.gmi"), "sub\n").unwrap();
    std::fs::create_dir_all(root.join("private")).unwrap();
    std::fs::write(root.join("private").join("index.gmi"), "secret\n").unwrap();

    let port = free_port();
    let config = format!(
        "[server]\nlisten = [\"127.0.0.1:{port}\"]\ndefault_site = \"{HOST}\"\nstate_dir = \"{}\"\n\n\
         [[sites]]\nhostname = \"{HOST}\"\ndocroot = \"{}\"\n\n\
         [[sites.protected]]\nprefix = \"/private/\"\nallowed_client_certificates = [\"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"]\n",
        state_dir.display(),
        root.display(),
    );
    spawn_toml(&config, state_dir, port)
}

fn get_with_close(srv: &support::ServerHandle, uri: &str, expected: &[u8]) -> (Vec<u8>, bool) {
    let (_, mut tls) = handshake(dns_name(HOST), srv.addr);
    let (bytes, clean) = request_with_close(&mut tls, uri);
    assert_eq!(bytes, expected);
    (bytes, clean)
}

#[test]
fn tls_close_notify_on_every_response() {
    // Every response class — success with a body, redirect, not-found, bad
    // request, proxy-refused, and client-certificate-required — must end in a
    // TLS `close_notify` (clean close), never a truncated connection
    // (P §Closing connections; PLAN.md §3 row 86, §Review Focus 2).
    let srv = spawn();
    let base = format!("gemini://{HOST}:{}", srv.addr.port());

    // 20 success with a body.
    let (_, clean) = get_with_close(
        &srv,
        &format!("{base}/"),
        b"20 text/gemini; charset=utf-8\r\nhome\n",
    );
    assert!(clean, "20 response must close with close_notify");

    // 31 permanent redirect (directory without trailing slash).
    let (_, clean) = get_with_close(&srv, &format!("{base}/sub"), b"31 /sub/\r\n");
    assert!(clean, "31 response must close with close_notify");

    // 51 not found.
    let (_, clean) = get_with_close(&srv, &format!("{base}/nope.gmi"), b"51 Not found\r\n");
    assert!(clean, "51 response must close with close_notify");

    // 59 bad request (fragment is rejected).
    let (_, clean) = get_with_close(&srv, &format!("{base}/x#frag"), b"59 Bad request\r\n");
    assert!(clean, "59 response must close with close_notify");

    // 53 proxy request refused (non-gemini scheme).
    let (_, clean) = get_with_close(
        &srv,
        &format!("http://{HOST}:{}/", srv.addr.port()),
        b"53 Proxy request refused\r\n",
    );
    assert!(clean, "53 response must close with close_notify");

    // 60 client certificate required (no certificate presented).
    let (_, clean) = get_with_close(
        &srv,
        &format!("{base}/private/"),
        b"60 Client certificate required\r\n",
    );
    assert!(clean, "60 response must close with close_notify");
}

#[test]
fn query_component_is_accepted_and_ignored_for_static_files() {
    // P §Requests permits a query after the path; mebsuta accepts it and the
    // static handler ignores it (PLAN.md §3 row 89, §7.2 step 6). A query never
    // changes which file is served.
    let state_dir = temp_dir("mebsuta_conformance_query_state");
    let root = temp_dir("mebsuta_conformance_query_root");
    std::fs::write(root.join("index.gmi"), "home\n").unwrap();
    let port = free_port();
    let config = format!(
        "[server]\nlisten = [\"127.0.0.1:{port}\"]\ndefault_site = \"{HOST}\"\nstate_dir = \"{}\"\n\n\
         [[sites]]\nhostname = \"{HOST}\"\ndocroot = \"{}\"\n",
        state_dir.display(),
        root.display(),
    );
    let srv = spawn_toml(&config, state_dir, port);

    // With and without a query both serve the same file.
    assert_eq!(
        support::get(srv.addr, HOST, "/?anything=1"),
        b"20 text/gemini; charset=utf-8\r\nhome\n"
    );
    assert_eq!(
        support::get(srv.addr, HOST, "/"),
        b"20 text/gemini; charset=utf-8\r\nhome\n"
    );
}

#[test]
fn directory_slash_redirect_drops_query() {
    // P §Redirection / PLAN.md §3 row 94: the 31 directory-slash redirect target
    // never carries the client's query.
    let state_dir = temp_dir("mebsuta_conformance_redir_state");
    let root = temp_dir("mebsuta_conformance_redir_root");
    std::fs::create_dir_all(root.join("sub")).unwrap();
    std::fs::write(root.join("sub").join("index.gmi"), "sub\n").unwrap();
    let port = free_port();
    let config = format!(
        "[server]\nlisten = [\"127.0.0.1:{port}\"]\ndefault_site = \"{HOST}\"\nstate_dir = \"{}\"\n\n\
         [[sites]]\nhostname = \"{HOST}\"\ndocroot = \"{}\"\n",
        state_dir.display(),
        root.display(),
    );
    let srv = spawn_toml(&config, state_dir, port);

    let (_, mut tls) = handshake(dns_name(HOST), srv.addr);
    let (bytes, _) = request_with_close(
        &mut tls,
        &format!("gemini://{HOST}:{}/sub?key=value", srv.addr.port()),
    );
    assert_eq!(bytes, b"31 /sub/\r\n", "redirect must drop the query");
}
