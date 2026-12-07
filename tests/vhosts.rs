//! Milestone 4 integration tests: dual-stack listen, multi-vhost serving with
//! SNI/authority consistency, protected routes, redirects, per-site gone/MIME,
//! rate limiting, and SIGHUP reload. Each test runs a real `mebsuta serve`
//! against the built binary (AGENTS.md).

mod support;

use std::net::{Ipv6Addr, SocketAddr};
use std::path::Path;
use std::time::{Duration, Instant};

use support::{dns_name, free_port, ip_name, spawn_toml, temp_dir};

const DEFAULT: &str = "example.com";

fn docroot(label: &str) -> std::path::PathBuf {
    let dir = temp_dir(&format!("mebsuta_vhost_{label}"));
    dir
}

/// Build a config string for `sites` (a list of `(host, docroot)`), with an
/// optional `[server]` extra block and per-site TOML already embedded in each
/// site's `extra` string. `port` is accepted for caller clarity but the listen
/// addresses are supplied explicitly via `listen`.
fn config(
    _port: u16,
    state_dir: &Path,
    listen: &str,
    default: &str,
    sites: &[(&str, &Path, &str)],
    server_extra: &str,
) -> String {
    let mut out = format!(
        "[server]\nlisten = {listen}\ndefault_site = \"{default}\"\nstate_dir = \"{}\"\n{server_extra}\n",
        state_dir.display()
    );
    for (host, root, extra) in sites {
        out.push_str(&format!(
            "[[sites]]\nhostname = \"{host}\"\ndocroot = \"{}\"\n{extra}\n",
            root.display()
        ));
    }
    out
}

/// A v4 listen with a single address.
fn v4_listen(port: u16) -> String {
    format!("[\"127.0.0.1:{port}\"]")
}

/// Poll until `get` returns a response beginning with `status` (for reload
/// tests, where the change applies asynchronously).
fn wait_for_status(addr: SocketAddr, host: &str, path: &str, status: &[u8]) -> bool {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let resp = support::get(addr, host, path);
        if resp.starts_with(status) {
            return true;
        }
        if Instant::now() > deadline {
            eprintln!(
                "timed out waiting for {host}{path} → {} (last: {:?})",
                String::from_utf8_lossy(status),
                String::from_utf8_lossy(&resp)
            );
            return false;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

// --- Dual-stack listen ------------------------------------------------------

#[test]
fn dual_stack_binds_both_families_concurrently() {
    // The milestone-4 regression test: with `0.0.0.0` and `[::]` both bound,
    // the v6 socket must set IPV6_V6ONLY so the two wildcard binds coexist
    // (Linux bindv6only=0 otherwise makes the second bind EADDRINUSE and the
    // old code silently skipped it). Startup succeeding at all is the first
    // assertion; connections arriving on both stacks is the second.
    let port = free_port();
    let state_dir = temp_dir("mebsuta_dual_stack");
    let root = docroot("dual_stack");
    std::fs::write(root.join("index.gmi"), "# dual\n").unwrap();

    let listen = format!("[\"0.0.0.0:{port}\", \"[::]:{port}\"]");
    let cfg = config(
        port,
        &state_dir,
        &listen,
        DEFAULT,
        &[(DEFAULT, &root, "")],
        "",
    );
    let srv = spawn_toml(&cfg, state_dir, port);

    // IPv4 connection arrives on the v4 socket.
    assert_eq!(
        support::get(srv.addr, DEFAULT, "/"),
        b"20 text/gemini; charset=utf-8\r\n# dual\n"
    );

    // IPv6 connection arrives on the v6 socket.
    let v6 = SocketAddr::from((Ipv6Addr::LOCALHOST, port));
    assert_eq!(
        support::get(v6, DEFAULT, "/"),
        b"20 text/gemini; charset=utf-8\r\n# dual\n"
    );
}

#[test]
fn dual_stack_specific_loopback_addresses_bind() {
    // The literal shape named in the brief: specific `127.0.0.1` + `[::1]`.
    let port = free_port();
    let state_dir = temp_dir("mebsuta_dual_loopback");
    let root = docroot("dual_loopback");
    std::fs::write(root.join("index.gmi"), "# loop\n").unwrap();

    let listen = format!("[\"127.0.0.1:{port}\", \"[::1]:{port}\"]");
    let cfg = config(
        port,
        &state_dir,
        &listen,
        DEFAULT,
        &[(DEFAULT, &root, "")],
        "",
    );
    let srv = spawn_toml(&cfg, state_dir, port);

    // Both specific loopback addresses bind and serve.
    assert_eq!(
        support::get(srv.addr, DEFAULT, "/"),
        b"20 text/gemini; charset=utf-8\r\n# loop\n"
    );
    let v6 = SocketAddr::from((Ipv6Addr::LOCALHOST, port));
    assert_eq!(
        support::get(v6, DEFAULT, "/"),
        b"20 text/gemini; charset=utf-8\r\n# loop\n"
    );
}

#[test]
fn failed_bind_is_fatal_and_names_the_address() {
    // Bind a listener to a port, then ask mebsuta to bind the same port: the
    // second bind must fail startup loudly, naming the address (no silent skip).
    let blocker = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = blocker.local_addr().unwrap().port();

    let state_dir = temp_dir("mebsuta_bind_fatal");
    let root = docroot("bind_fatal");
    std::fs::create_dir_all(&root).unwrap();

    let cfg = config(
        port,
        &state_dir,
        &v4_listen(port),
        DEFAULT,
        &[(DEFAULT, &root, "")],
        "",
    );
    let config_path = state_dir.join("config.toml");
    std::fs::create_dir_all(&state_dir).unwrap();
    std::fs::write(&config_path, &cfg).unwrap();

    let out = std::process::Command::new(env!("CARGO_BIN_EXE_mebsuta"))
        .arg("serve")
        .arg("--config")
        .arg(&config_path)
        .output()
        .expect("run mebsuta serve");

    assert!(
        !out.status.success(),
        "serve must exit nonzero when a listen address cannot be bound"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains(&format!("127.0.0.1:{port}")),
        "the error must name the failing address; got: {stderr}"
    );
}

// --- Multi-vhost serving ----------------------------------------------------

#[test]
fn multi_vhost_serves_each_docroot_by_sni_and_authority() {
    let port = free_port();
    let state_dir = temp_dir("mebsuta_multi");
    let a = docroot("multi_a");
    let b = docroot("multi_b");
    std::fs::write(a.join("index.gmi"), "# alpha\n").unwrap();
    std::fs::write(b.join("index.gmi"), "# beta\n").unwrap();

    let cfg = config(
        port,
        &state_dir,
        &v4_listen(port),
        DEFAULT,
        &[(DEFAULT, &a, ""), ("other.example", &b, "")],
        "",
    );
    let srv = spawn_toml(&cfg, state_dir, port);

    // SNI + authority select the matching site.
    assert_eq!(
        support::get(srv.addr, DEFAULT, "/"),
        b"20 text/gemini; charset=utf-8\r\n# alpha\n"
    );
    assert_eq!(
        support::get(srv.addr, "other.example", "/"),
        b"20 text/gemini; charset=utf-8\r\n# beta\n"
    );
}

#[test]
fn per_site_mime_override_applies_to_each_site() {
    let port = free_port();
    let state_dir = temp_dir("mebsuta_multi_mime");
    let a = docroot("mime_a");
    let b = docroot("mime_b");
    std::fs::write(a.join("page.md"), "a\n").unwrap();
    std::fs::write(b.join("page.md"), "b\n").unwrap();

    let cfg = config(
        port,
        &state_dir,
        &v4_listen(port),
        DEFAULT,
        &[
            (
                DEFAULT,
                &a,
                "[[sites.mime]]\nextension = \"md\"\nmedia_type = \"text/x-alpha\"\n",
            ),
            (
                "other.example",
                &b,
                "[[sites.mime]]\nextension = \"md\"\nmedia_type = \"text/x-beta\"\n",
            ),
        ],
        "",
    );
    let srv = spawn_toml(&cfg, state_dir, port);

    assert_eq!(
        support::get(srv.addr, DEFAULT, "/page.md"),
        b"20 text/x-alpha\r\na\n"
    );
    assert_eq!(
        support::get(srv.addr, "other.example", "/page.md"),
        b"20 text/x-beta\r\nb\n"
    );
}

#[test]
fn per_site_gone_is_scoped_to_its_site() {
    let port = free_port();
    let state_dir = temp_dir("mebsuta_multi_gone");
    let a = docroot("gone_a");
    let b = docroot("gone_b");
    std::fs::write(a.join("obsolete"), "a\n").unwrap();
    std::fs::write(b.join("obsolete"), "b\n").unwrap();

    let cfg = config(
        port,
        &state_dir,
        &v4_listen(port),
        DEFAULT,
        &[
            (DEFAULT, &a, "gone = [\"/obsolete\"]\n"),
            ("other.example", &b, ""),
        ],
        "",
    );
    let srv = spawn_toml(&cfg, state_dir, port);

    assert_eq!(support::get(srv.addr, DEFAULT, "/obsolete"), b"52 Gone\r\n");
    assert_eq!(
        support::get(srv.addr, "other.example", "/obsolete"),
        b"20 application/octet-stream\r\nb\n"
    );
}

#[test]
fn sni_authority_mismatch_is_59() {
    let port = free_port();
    let state_dir = temp_dir("mebsuta_mismatch");
    let a = docroot("mismatch_a");
    let b = docroot("mismatch_b");
    std::fs::write(a.join("index.gmi"), "a\n").unwrap();
    std::fs::write(b.join("index.gmi"), "b\n").unwrap();

    let cfg = config(
        port,
        &state_dir,
        &v4_listen(port),
        DEFAULT,
        &[(DEFAULT, &a, ""), ("other.example", &b, "")],
        "",
    );
    let srv = spawn_toml(&cfg, state_dir, port);

    // SNI names example.com but the request authority names other.example:
    // the server must not silently route another host's request (P §Server Name
    // Indication + PLAN.md §7.1 step 6 — mismatch is a 59 bad request).
    let (_, mut tls) = support::handshake(dns_name(DEFAULT), srv.addr);
    let uri = format!("gemini://other.example:{}/", srv.addr.port());
    assert_eq!(support::request(&mut tls, &uri), b"59 Bad request\r\n");
}

#[test]
fn unknown_authority_is_53() {
    let port = free_port();
    let state_dir = temp_dir("mebsuta_unknown");
    let a = docroot("unknown_a");
    std::fs::write(a.join("index.gmi"), "a\n").unwrap();

    let cfg = config(
        port,
        &state_dir,
        &v4_listen(port),
        DEFAULT,
        &[(DEFAULT, &a, "")],
        "",
    );
    let srv = spawn_toml(&cfg, state_dir, port);

    // Unknown SNI + unknown authority → 53 (P §Status 53: a resource at a
    // domain not served by this server, which does not proxy).
    assert_eq!(
        support::get(srv.addr, "unknown.example", "/"),
        b"53 Proxy request refused\r\n"
    );
}

#[test]
fn no_sni_serves_only_default() {
    let port = free_port();
    let state_dir = temp_dir("mebsuta_no_sni");
    let a = docroot("nosni_a");
    let b = docroot("nosni_b");
    std::fs::write(a.join("index.gmi"), "a\n").unwrap();
    std::fs::write(b.join("index.gmi"), "b\n").unwrap();

    let cfg = config(
        port,
        &state_dir,
        &v4_listen(port),
        DEFAULT,
        &[(DEFAULT, &a, ""), ("other.example", &b, "")],
        "",
    );
    let srv = spawn_toml(&cfg, state_dir, port);

    // No SNI + default authority → default site serves.
    let (_, mut tls) = support::handshake(ip_name(), srv.addr);
    let uri = format!("gemini://{DEFAULT}:{}/", srv.addr.port());
    assert_eq!(
        support::request(&mut tls, &uri),
        b"20 text/gemini; charset=utf-8\r\na\n"
    );

    // No SNI + non-default authority → 53 (no unauthenticated fallback routing).
    let (_, mut tls) = support::handshake(ip_name(), srv.addr);
    let uri = format!("gemini://other.example:{}/", srv.addr.port());
    assert_eq!(
        support::request(&mut tls, &uri),
        b"53 Proxy request refused\r\n"
    );
}

#[test]
fn hostname_case_and_trailing_dot_are_normalised() {
    let port = free_port();
    let state_dir = temp_dir("mebsuta_case");
    let a = docroot("case_a");
    std::fs::write(a.join("index.gmi"), "a\n").unwrap();

    let cfg = config(
        port,
        &state_dir,
        &v4_listen(port),
        DEFAULT,
        &[(DEFAULT, &a, "")],
        "",
    );
    let srv = spawn_toml(&cfg, state_dir, port);

    // SNI "EXAMPLE.com." and request authority "EXAMPLE.com." both normalise.
    let (_, mut tls) = support::handshake(dns_name("EXAMPLE.com."), srv.addr);
    let uri = format!("gemini://EXAMPLE.com.:{}/", srv.addr.port());
    assert_eq!(
        support::request(&mut tls, &uri),
        b"20 text/gemini; charset=utf-8\r\na\n"
    );
}

// --- Redirects --------------------------------------------------------------

#[test]
fn redirects_emit_configured_status_and_location() {
    let port = free_port();
    let state_dir = temp_dir("mebsuta_redirect");
    let root = docroot("redirect");
    std::fs::write(root.join("index.gmi"), "home\n").unwrap();

    let cfg = config(
        port,
        &state_dir,
        &v4_listen(port),
        DEFAULT,
        &[(
            DEFAULT,
            &root,
            "[[sites.redirects]]\nfrom = \"/old-home\"\nto = \"/\"\npermanent = true\n\n\
             [[sites.redirects]]\nfrom = \"/blog/\"\nto = \"/archive/\"\npermanent = false\n",
        )],
        "",
    );
    let srv = spawn_toml(&cfg, state_dir, port);

    // Exact redirect → 31 with the configured target (P §Redirection: 31 is a
    // permanent redirect; the meta is the target URI-reference).
    assert_eq!(support::get(srv.addr, DEFAULT, "/old-home"), b"31 /\r\n");
    // Prefix redirect → 30 (temporary), target used verbatim.
    assert_eq!(
        support::get(srv.addr, DEFAULT, "/blog/post.gmi"),
        b"30 /archive/\r\n"
    );
}

// --- Protected routes -------------------------------------------------------

#[test]
fn protected_path_requires_client_certificate() {
    let port = free_port();
    let state_dir = temp_dir("mebsuta_protected");
    let root = docroot("protected");
    std::fs::write(root.join("index.gmi"), "public\n").unwrap();
    std::fs::create_dir_all(root.join("private")).unwrap();
    std::fs::write(root.join("private").join("index.gmi"), "secret\n").unwrap();

    let fp = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let cfg = config(
        port,
        &state_dir,
        &v4_listen(port),
        DEFAULT,
        &[(
            DEFAULT,
            &root,
            &format!(
                "[[sites.protected]]\nprefix = \"/private/\"\nallowed_client_certificates = [\"{fp}\"]\n"
            ),
        )],
        "",
    );
    let srv = spawn_toml(&cfg, state_dir, port);

    // Public path is unaffected.
    assert_eq!(
        support::get(srv.addr, DEFAULT, "/"),
        b"20 text/gemini; charset=utf-8\r\npublic\n"
    );

    // Protected path without a client certificate → 60 (P §Status 60: the
    // resource requires a client certificate).
    assert_eq!(
        support::get(srv.addr, DEFAULT, "/private/"),
        b"60 Client certificate required\r\n"
    );

    // With a valid but *unapproved* client certificate the protected path is
    // refused with 61 (P §Status 61: the certificate is not authorised). The
    // allowlist holds an unrelated fingerprint.
    let (cert, key) = support::client_identity();
    let mut tls = support::handshake_with_client_cert(dns_name(DEFAULT), srv.addr, cert, key);
    let uri = format!("gemini://{DEFAULT}:{}/private/", srv.addr.port());
    assert_eq!(
        support::request(&mut tls, &uri),
        b"61 Certificate not authorized\r\n"
    );
}

#[test]
fn protected_prefix_scope_covers_subpaths() {
    let port = free_port();
    let state_dir = temp_dir("mebsuta_protected_scope");
    let root = docroot("protected_scope");
    std::fs::write(root.join("index.gmi"), "public\n").unwrap();
    std::fs::create_dir_all(root.join("private").join("deep")).unwrap();
    std::fs::write(
        root.join("private").join("deep").join("index.gmi"),
        "deep\n",
    )
    .unwrap();

    let fp = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let cfg = config(
        port,
        &state_dir,
        &v4_listen(port),
        DEFAULT,
        &[(
            DEFAULT,
            &root,
            &format!(
                "[[sites.protected]]\nprefix = \"/private/\"\nallowed_client_certificates = [\"{fp}\"]\n"
            ),
        )],
        "",
    );
    let srv = spawn_toml(&cfg, state_dir, port);

    // A protected prefix is segment-aware: `/private` and everything below it
    // require a certificate (PLAN.md §3 row 100).
    assert_eq!(
        support::get(srv.addr, DEFAULT, "/private"),
        b"60 Client certificate required\r\n"
    );
    assert_eq!(
        support::get(srv.addr, DEFAULT, "/private/deep/"),
        b"60 Client certificate required\r\n"
    );
    assert_eq!(
        support::get(srv.addr, DEFAULT, "/"),
        b"20 text/gemini; charset=utf-8\r\npublic\n"
    );
}

// --- Rate limiting ----------------------------------------------------------

#[test]
fn rate_limit_bursts_then_throttles() {
    let port = free_port();
    let state_dir = temp_dir("mebsuta_rate");
    let root = docroot("rate");
    std::fs::write(root.join("index.gmi"), "ok\n").unwrap();

    // Burst of 2 tokens, negligible refill (1/minute): the 3rd request is 44.
    let cfg = config(
        port,
        &state_dir,
        &v4_listen(port),
        DEFAULT,
        &[(DEFAULT, &root, "")],
        "rate_limit_per_ip_per_minute = 1\nrate_limit_burst = 2\n",
    );
    let srv = spawn_toml(&cfg, state_dir, port);

    assert_eq!(
        support::get(srv.addr, DEFAULT, "/"),
        b"20 text/gemini; charset=utf-8\r\nok\n"
    );
    assert_eq!(
        support::get(srv.addr, DEFAULT, "/"),
        b"20 text/gemini; charset=utf-8\r\nok\n"
    );
    // Bucket exhausted → 44 (P §Status 44: rate limiting is in effect; PLAN.md §5).
    assert_eq!(support::get(srv.addr, DEFAULT, "/"), b"44 Slow down\r\n");
}

// --- Reload -----------------------------------------------------------------

#[test]
fn sighup_adds_a_site_and_removed_site_stops() {
    let port = free_port();
    let state_dir = temp_dir("mebsuta_reload_add");
    let a = docroot("reload_a");
    let b = docroot("reload_b");
    std::fs::write(a.join("index.gmi"), "alpha\n").unwrap();
    std::fs::write(b.join("index.gmi"), "beta\n").unwrap();

    let listen = v4_listen(port);
    let cfg = config(port, &state_dir, &listen, DEFAULT, &[(DEFAULT, &a, "")], "");
    let srv = spawn_toml(&cfg, state_dir, port);

    assert_eq!(
        support::get(srv.addr, DEFAULT, "/"),
        b"20 text/gemini; charset=utf-8\r\nalpha\n"
    );

    // Add a second site and reload: the new site must start serving, and its
    // certificate is minted on demand (PLAN.md §4.3).
    let cfg2 = config(
        port,
        &srv.state_dir,
        &listen,
        DEFAULT,
        &[(DEFAULT, &a, ""), ("other.example", &b, "")],
        "",
    );
    std::fs::write(&srv.config_path, &cfg2).unwrap();
    srv.signal(libc::SIGHUP);
    assert!(
        wait_for_status(srv.addr, "other.example", "/", b"20"),
        "newly added site must serve after reload"
    );
    assert_eq!(
        support::get(srv.addr, "other.example", "/"),
        b"20 text/gemini; charset=utf-8\r\nbeta\n"
    );

    // Remove the site and reload again: it must stop serving (53).
    let cfg3 = config(
        port,
        &srv.state_dir,
        &listen,
        DEFAULT,
        &[(DEFAULT, &a, "")],
        "",
    );
    std::fs::write(&srv.config_path, &cfg3).unwrap();
    srv.signal(libc::SIGHUP);
    assert!(
        wait_for_status(srv.addr, "other.example", "/", b"53"),
        "removed site must stop serving after reload"
    );
    assert_eq!(
        support::get(srv.addr, DEFAULT, "/"),
        b"20 text/gemini; charset=utf-8\r\nalpha\n"
    );
}

#[test]
fn sighup_bad_config_keeps_old_running() {
    let port = free_port();
    let state_dir = temp_dir("mebsuta_reload_bad");
    let a = docroot("reload_bad_a");
    std::fs::write(a.join("index.gmi"), "alpha\n").unwrap();

    let listen = v4_listen(port);
    let cfg = config(port, &state_dir, &listen, DEFAULT, &[(DEFAULT, &a, "")], "");
    let srv = spawn_toml(&cfg, state_dir, port);

    // Write an invalid config and reload: the old snapshot must stay live.
    std::fs::write(
        &srv.config_path,
        "[server]\ndefault_site = \"example.com\"\n",
    )
    .unwrap();
    srv.signal(libc::SIGHUP);

    // Give the server a moment to attempt (and reject) the reload.
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(
        support::get(srv.addr, DEFAULT, "/"),
        b"20 text/gemini; charset=utf-8\r\nalpha\n",
        "a bad reload must leave the previous configuration serving"
    );
}

#[test]
fn sighup_listen_change_is_rejected() {
    let port = free_port();
    let state_dir = temp_dir("mebsuta_reload_listen");
    let a = docroot("reload_listen_a");
    std::fs::write(a.join("index.gmi"), "alpha\n").unwrap();

    let listen = v4_listen(port);
    let cfg = config(port, &state_dir, &listen, DEFAULT, &[(DEFAULT, &a, "")], "");
    let srv = spawn_toml(&cfg, state_dir, port);

    // Change only the listen port and reload: this requires a restart and must
    // be rejected, keeping the old listener serving.
    let other_port = free_port();
    let cfg2 = config(
        other_port,
        &srv.state_dir,
        &v4_listen(other_port),
        DEFAULT,
        &[(DEFAULT, &a, "")],
        "",
    );
    std::fs::write(&srv.config_path, &cfg2).unwrap();
    srv.signal(libc::SIGHUP);

    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(
        support::get(srv.addr, DEFAULT, "/"),
        b"20 text/gemini; charset=utf-8\r\nalpha\n",
        "a listen-change reload must keep the old listener serving"
    );
}
