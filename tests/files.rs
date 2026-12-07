//! Static-file serving integration tests against the running binary: happy
//! paths (index, direct file, MIME table, charset, streaming) and the full
//! negative/security matrix (traversal, encoded separators, symlink escape,
//! dotfiles, oversize URI, invalid percent-encoding, wrong host, wrong scheme,
//! non-regular files, gone paths). Each test runs a real `mebsuta serve`.

mod support;

use std::path::Path;

use support::{dns_name, free_port, handshake, send_raw, spawn_toml, temp_dir};

const HOST: &str = "example.com";

/// Spawn a single-site server rooted at `docroot`, with optional extra site
/// TOML appended (e.g. `serve_hidden = true`, `gone = [...]`, `[[sites.mime]]`).
fn spawn(docroot: &Path, extra: &str) -> support::ServerHandle {
    let state_dir = temp_dir("mebsuta_files_state");
    let port = free_port();
    let config = format!(
        "[server]\nlisten = [\"127.0.0.1:{port}\"]\ndefault_site = \"{HOST}\"\nstate_dir = \"{}\"\n\n\
         [[sites]]\nhostname = \"{HOST}\"\ndocroot = \"{}\"\n{}\n",
        state_dir.display(),
        docroot.display(),
        extra
    );
    spawn_toml(&config, state_dir, port)
}

fn docroot(label: &str) -> std::path::PathBuf {
    let dir = temp_dir(&format!("mebsuta_files_doc_{label}"));
    dir
}

/// Assert the status line of a response begins with the expected `status`.
fn status_line(resp: &[u8]) -> &[u8] {
    let end = resp.iter().position(|&b| b == b'\n').unwrap_or(resp.len());
    &resp[..=end]
}

// --- Happy paths -------------------------------------------------------------

#[test]
fn serves_index_for_root() {
    let dir = docroot("index_root");
    std::fs::write(dir.join("index.gmi"), "# Hello\n").unwrap();
    let srv = spawn(&dir, "");

    let resp = support::get(srv.addr, HOST, "/");
    assert_eq!(resp, b"20 text/gemini; charset=utf-8\r\n# Hello\n");
}

#[test]
fn empty_path_equals_slash() {
    let dir = docroot("empty_path");
    std::fs::write(dir.join("index.gmi"), "root\n").unwrap();
    let srv = spawn(&dir, "");

    let no_path = {
        let (_, mut tls) = handshake(dns_name(HOST), srv.addr);
        support::request(&mut tls, &format!("gemini://{HOST}:{}", srv.addr.port()))
    };
    let slash = support::get(srv.addr, HOST, "/");
    assert_eq!(no_path, b"20 text/gemini; charset=utf-8\r\nroot\n");
    assert_eq!(no_path, slash);
}

#[test]
fn serves_direct_file_bytes() {
    let dir = docroot("direct");
    std::fs::write(dir.join("hello.gmi"), "hello world\n").unwrap();
    let srv = spawn(&dir, "");

    let resp = support::get(srv.addr, HOST, "/hello.gmi");
    assert_eq!(resp, b"20 text/gemini; charset=utf-8\r\nhello world\n");
}

#[test]
fn serves_empty_file() {
    let dir = docroot("empty");
    std::fs::write(dir.join("empty.gmi"), "").unwrap();
    let srv = spawn(&dir, "");

    assert_eq!(
        support::get(srv.addr, HOST, "/empty.gmi"),
        b"20 text/gemini; charset=utf-8\r\n"
    );
}

#[test]
fn mime_table_for_common_types() {
    let dir = docroot("mime");
    std::fs::write(dir.join("a.png"), b"\x89PNG").unwrap();
    std::fs::write(dir.join("b.txt"), "text\n").unwrap();
    std::fs::write(dir.join("c.md"), "# md\n").unwrap();
    std::fs::write(dir.join("d.pdf"), b"%PDF").unwrap();
    let srv = spawn(&dir, "");

    assert_eq!(
        status_line(&support::get(srv.addr, HOST, "/a.png")),
        b"20 image/png\r\n"
    );
    assert_eq!(
        status_line(&support::get(srv.addr, HOST, "/b.txt")),
        b"20 text/plain; charset=utf-8\r\n"
    );
    assert_eq!(
        status_line(&support::get(srv.addr, HOST, "/c.md")),
        b"20 text/markdown; charset=utf-8\r\n"
    );
    assert_eq!(
        status_line(&support::get(srv.addr, HOST, "/d.pdf")),
        b"20 application/pdf\r\n"
    );
}

#[test]
fn unknown_extension_uses_default_mime() {
    let dir = docroot("unknown");
    std::fs::write(dir.join("blob.xyz"), b"data").unwrap();
    let srv = spawn(&dir, "");

    assert_eq!(
        status_line(&support::get(srv.addr, HOST, "/blob.xyz")),
        b"20 application/octet-stream\r\n"
    );
}

#[test]
fn mime_override_from_config() {
    let dir = docroot("override");
    std::fs::write(dir.join("page.md"), "x").unwrap();
    let srv = spawn(
        &dir,
        "[[sites.mime]]\nextension = \"md\"\nmedia_type = \"text/x-custom\"\n",
    );

    assert_eq!(
        status_line(&support::get(srv.addr, HOST, "/page.md")),
        b"20 text/x-custom\r\n"
    );
}

#[test]
fn large_binary_streams_byte_identical() {
    let dir = docroot("large");
    // 256 KiB of patterned bytes, larger than the 64 KiB streaming buffer.
    let mut data = Vec::with_capacity(256 * 1024);
    for i in 0..(256 * 1024) {
        data.push((i % 251) as u8);
    }
    std::fs::write(dir.join("big.bin"), &data).unwrap();
    let srv = spawn(&dir, "");

    let resp = support::get(srv.addr, HOST, "/big.bin");
    let header = b"20 application/octet-stream\r\n";
    assert!(
        resp.starts_with(header),
        "binary response must start with the header"
    );
    assert_eq!(
        &resp[header.len()..],
        &data[..],
        "binary body must be byte-identical"
    );
}

#[test]
fn directory_without_slash_redirects() {
    let dir = docroot("redirect");
    std::fs::create_dir_all(dir.join("sub")).unwrap();
    std::fs::write(dir.join("sub").join("index.gmi"), "sub\n").unwrap();
    let srv = spawn(&dir, "");

    assert_eq!(support::get(srv.addr, HOST, "/sub"), b"31 /sub/\r\n");
    // Following the redirect serves the index.
    assert_eq!(
        support::get(srv.addr, HOST, "/sub/"),
        b"20 text/gemini; charset=utf-8\r\nsub\n"
    );
}

#[test]
fn second_index_file_is_tried() {
    let dir = docroot("index2");
    std::fs::write(dir.join("index.gemini"), "second\n").unwrap();
    let srv = spawn(&dir, "");

    assert_eq!(
        support::get(srv.addr, HOST, "/"),
        b"20 text/gemini; charset=utf-8\r\nsecond\n"
    );
}

#[test]
fn missing_file_is_51() {
    let dir = docroot("missing");
    let srv = spawn(&dir, "");
    assert_eq!(
        support::get(srv.addr, HOST, "/nope.gmi"),
        b"51 Not found\r\n"
    );
}

#[test]
fn directory_without_index_is_51() {
    let dir = docroot("noindex");
    std::fs::create_dir_all(dir.join("empty")).unwrap();
    let srv = spawn(&dir, "");
    assert_eq!(support::get(srv.addr, HOST, "/empty/"), b"51 Not found\r\n");
}

#[test]
fn gone_path_returns_52() {
    let dir = docroot("gone");
    std::fs::write(dir.join("obsolete"), "x").unwrap();
    let srv = spawn(&dir, "gone = [\"/obsolete\"]\n");

    assert_eq!(support::get(srv.addr, HOST, "/obsolete"), b"52 Gone\r\n");
    // A non-gone path still serves.
    assert_eq!(support::get(srv.addr, HOST, "/nope"), b"51 Not found\r\n");
}

// --- Negative / security matrix ---------------------------------------------

#[test]
fn traversal_attempts_are_59() {
    let dir = docroot("traversal");
    std::fs::write(dir.join("index.gmi"), "root\n").unwrap();
    let srv = spawn(&dir, "");

    for path in [
        "/../secret",
        "/../../secret",
        "/%2e%2e/secret",
        "/%2E%2E/secret",
        "/..%2fsecret",
        "/..%2Fsecret",
    ] {
        let resp = support::get(srv.addr, HOST, path);
        assert_eq!(resp, b"59 Bad request\r\n", "traversal {path} must be 59");
    }
}

#[test]
fn encoded_separators_are_59() {
    let dir = docroot("encsep");
    let srv = spawn(&dir, "");

    for path in ["/a%2fb", "/a%2Fb", "/a%5cb"] {
        assert_eq!(
            support::get(srv.addr, HOST, path),
            b"59 Bad request\r\n",
            "encoded separator {path} must be 59"
        );
    }
}

#[test]
fn invalid_percent_encoding_is_59() {
    let dir = docroot("badpct");
    let srv = spawn(&dir, "");

    for path in ["/a%2g", "/a%2", "/a%", "/a%zz"] {
        assert_eq!(
            support::get(srv.addr, HOST, path),
            b"59 Bad request\r\n",
            "invalid percent-encoding {path} must be 59"
        );
    }
}

#[test]
fn userinfo_and_fragment_are_59() {
    let dir = docroot("userinfo");
    let srv = spawn(&dir, "");

    let resp = support::get(srv.addr, HOST, "/x");
    let _ = resp;

    // Raw userinfo / fragment must be rejected (send via raw bytes to bypass
    // the client's own URI handling).
    let (_, mut tls) = handshake(dns_name(HOST), srv.addr);
    let raw = format!("gemini://user@{HOST}:{}/x\r\n", srv.addr.port());
    assert_eq!(send_raw(&mut tls, raw.as_bytes()), b"59 Bad request\r\n");

    let (_, mut tls) = handshake(dns_name(HOST), srv.addr);
    let raw = format!("gemini://{HOST}:{}/x#frag\r\n", srv.addr.port());
    assert_eq!(send_raw(&mut tls, raw.as_bytes()), b"59 Bad request\r\n");
}

#[test]
fn oversize_url_is_59_and_boundary_is_1024() {
    let dir = docroot("oversize");
    let srv = spawn(&dir, "");

    // A 1025-byte URI must be rejected with 59 (P §Requests: the URI MUST NOT
    // exceed 1024 bytes).
    let mut uri = format!("gemini://{HOST}:{}/", srv.addr.port());
    while uri.len() < 1025 {
        uri.push('a');
    }
    assert_eq!(uri.len(), 1025);
    let (_, mut tls) = handshake(dns_name(HOST), srv.addr);
    let mut line = uri.into_bytes();
    line.extend_from_slice(b"\r\n");
    assert_eq!(send_raw(&mut tls, &line), b"59 Bad request\r\n");

    // Exactly 1024 bytes is accepted (the request parses; the file is missing
    // → 51, not 59).
    let mut uri = format!("gemini://{HOST}:{}/", srv.addr.port());
    while uri.len() < 1024 {
        uri.push('a');
    }
    assert_eq!(uri.len(), 1024);
    let (_, mut tls) = handshake(dns_name(HOST), srv.addr);
    let mut line = uri.into_bytes();
    line.extend_from_slice(b"\r\n");
    assert_eq!(send_raw(&mut tls, &line), b"51 Not found\r\n");
}

#[test]
fn bare_lf_is_59() {
    let dir = docroot("framing");
    let srv = spawn(&dir, "");

    let (_, mut tls) = handshake(dns_name(HOST), srv.addr);
    let raw = format!("gemini://{HOST}:{}/\n", srv.addr.port());
    assert_eq!(send_raw(&mut tls, raw.as_bytes()), b"59 Bad request\r\n");

    // A bare CR is malformed too, but the server can only detect it once it
    // reads the following byte; a client that sends bare CR and then waits for
    // a response deadlocks without a read deadline. That case is covered by the
    // unit test (rejects_bare_cr) and by milestone 6's slow-header deadline.
}

#[test]
fn wrong_host_is_53_proxy_refused() {
    let dir = docroot("wronghost");
    let srv = spawn(&dir, "");

    let resp = support::get(srv.addr, "other.example", "/");
    assert_eq!(resp, b"53 Proxy request refused\r\n");
}

#[test]
fn non_gemini_scheme_is_53() {
    let dir = docroot("scheme");
    let srv = spawn(&dir, "");

    let (_, mut tls) = handshake(dns_name(HOST), srv.addr);
    let raw = format!("http://{HOST}:{}/x\r\n", srv.addr.port());
    assert_eq!(
        send_raw(&mut tls, raw.as_bytes()),
        b"53 Proxy request refused\r\n"
    );
}

#[test]
fn wrong_port_is_53() {
    let dir = docroot("wrongport");
    let srv = spawn(&dir, "");

    let (_, mut tls) = handshake(dns_name(HOST), srv.addr);
    let raw = format!("gemini://{HOST}:9999/x\r\n");
    assert_eq!(
        send_raw(&mut tls, raw.as_bytes()),
        b"53 Proxy request refused\r\n"
    );
}

#[test]
fn symlink_escape_denied_when_follow_disabled() {
    let dir = docroot("symlink_off");
    let outside = temp_dir("mebsuta_files_outside");
    std::fs::write(outside.join("secret.gmi"), "TOP SECRET\n").unwrap();
    std::fs::write(dir.join("index.gmi"), "root\n").unwrap();
    std::os::unix::fs::symlink(&outside, dir.join("escape")).unwrap();

    // follow_symlinks defaults to false: the symlink is rejected outright.
    let srv = spawn(&dir, "");
    assert_eq!(
        support::get(srv.addr, HOST, "/escape/secret.gmi"),
        b"51 Not found\r\n"
    );

    let _ = std::fs::remove_dir_all(&outside);
}

#[test]
fn symlink_escape_denied_even_when_follow_enabled() {
    let dir = docroot("symlink_out");
    let outside = temp_dir("mebsuta_files_outside2");
    std::fs::write(outside.join("secret.gmi"), "TOP SECRET\n").unwrap();
    std::os::unix::fs::symlink(&outside, dir.join("escape")).unwrap();

    // follow_symlinks = true: a symlink resolving inside the docroot is served,
    // but one escaping it is confined away.
    let srv = spawn(&dir, "follow_symlinks = true\n");
    assert_eq!(
        support::get(srv.addr, HOST, "/escape/secret.gmi"),
        b"51 Not found\r\n"
    );

    let _ = std::fs::remove_dir_all(&outside);
}

#[test]
fn symlink_inside_served_when_follow_enabled() {
    let dir = docroot("symlink_in");
    std::fs::write(dir.join("target.gmi"), "target\n").unwrap();
    std::os::unix::fs::symlink("target.gmi", dir.join("link.gmi")).unwrap();

    // Disabled (default): symlink → 51.
    let srv = spawn(&dir, "");
    assert_eq!(
        support::get(srv.addr, HOST, "/link.gmi"),
        b"51 Not found\r\n"
    );
    drop(srv);

    // Enabled: symlink to a file inside the docroot is served.
    let srv = spawn(&dir, "follow_symlinks = true\n");
    assert_eq!(
        support::get(srv.addr, HOST, "/link.gmi"),
        b"20 text/gemini; charset=utf-8\r\ntarget\n"
    );
}

#[test]
fn dotfile_denied_by_default_served_when_enabled() {
    let dir = docroot("dotfile");
    std::fs::write(dir.join(".secret"), "hidden\n").unwrap();
    std::fs::write(dir.join("index.gmi"), "root\n").unwrap();

    // serve_hidden defaults to false.
    let srv = spawn(&dir, "");
    assert_eq!(
        support::get(srv.addr, HOST, "/.secret"),
        b"51 Not found\r\n"
    );
    drop(srv);

    // serve_hidden = true serves it (unknown extension → octet-stream).
    let srv = spawn(&dir, "serve_hidden = true\n");
    assert_eq!(
        support::get(srv.addr, HOST, "/.secret"),
        b"20 application/octet-stream\r\nhidden\n"
    );
}

#[test]
fn non_regular_file_is_51() {
    let dir = docroot("fifo");
    let path = dir.join("pipe");
    let cname = std::ffi::CString::new(path.to_str().unwrap()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(cname.as_ptr(), 0o644) }, 0);

    let srv = spawn(&dir, "");
    assert_eq!(support::get(srv.addr, HOST, "/pipe"), b"51 Not found\r\n");
}

#[test]
fn absolute_url_in_path_is_not_an_escape() {
    // A request whose *path* looks like a URL is just a (weird) path: it must
    // resolve under the docroot and fail as missing, never escape.
    let dir = docroot("absurl");
    std::fs::write(dir.join("index.gmi"), "root\n").unwrap();
    let srv = spawn(&dir, "");

    let resp = support::get(srv.addr, HOST, "/http://evil.example/");
    assert_eq!(resp, b"51 Not found\r\n");
}
