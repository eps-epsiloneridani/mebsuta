//! Structured JSON logging (PLAN.md §10).
//!
//! One single-line JSON event per record on stdout — journald-friendly: no
//! ANSI, no shared-library timestamp source, and each line is written under a
//! lock so concurrent worker threads never interleave. Every event carries an
//! RFC 3339 UTC `timestamp` plus `level` and `event`; the per-request record
//! adds the fields PLAN.md §10 names (`request_id`, `duration_ms`, `client_ip`
//! when enabled, `sni`, `vhost`, `port`, `path`, `status`, `bytes_sent`,
//! `outcome`, `client_cert_present`; TLS version/cipher at debug). Queries,
//! private keys, PEM blocks, and authorization allowlists are never logged.
//!
//! `tracing`/`tracing-subscriber` were deliberately NOT added (see the
//! milestone-6 deviation in PLAN.md §12): the observable contract — single-line
//! JSON with the field set below — is satisfied by this ~180-line emitter with
//! no new runtime dependency, consistent with the milestone-4 `signal-hook`
//! deviation.

use std::io::Write as _;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::Instant;

/// Log severity levels (PLAN.md §10: error, warn, info, debug; trace folds to
/// debug in release builds).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Error,
    Warn,
    Info,
    Debug,
}

impl Level {
    pub fn parse(s: &str) -> Level {
        match s.trim().to_ascii_lowercase().as_str() {
            "error" => Level::Error,
            "warn" => Level::Warn,
            "debug" => Level::Debug,
            "trace" => Level::Debug,
            _ => Level::Info,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Level::Error => "error",
            Level::Warn => "warn",
            Level::Info => "info",
            Level::Debug => "debug",
        }
    }
}

/// Logging configuration derived from the validated config.
#[derive(Debug, Clone)]
pub struct LogConfig {
    pub level: Level,
    pub log_client_ip: bool,
}

static CONFIG: OnceLock<LogConfig> = OnceLock::new();
static WRITE_LOCK: Mutex<()> = Mutex::new(());

/// The sampled `rate_limited` warn throttle: at most one such warn per second,
/// so a sustained flood cannot amplify logs (PLAN.md §10).
static LAST_RATE_LIMIT_S: AtomicU64 = AtomicU64::new(0);

/// Initialise logging once at startup. A later call is ignored (the level is
/// fixed for the process lifetime; a reload does not change it).
pub fn init(config: LogConfig) {
    let _ = CONFIG.set(config);
}

fn config() -> &'static LogConfig {
    CONFIG.get_or_init(|| LogConfig {
        level: Level::Info,
        log_client_ip: true,
    })
}

fn enabled(level: Level) -> bool {
    level <= config().level
}

/// A random per-connection request id (16 hex chars) from ring's CSPRNG.
pub fn request_id() -> String {
    use ring::rand::SecureRandom;
    let mut buf = [0u8; 8];
    if ring::rand::SystemRandom::new().fill(&mut buf).is_ok() {
        format!("{:016x}", u64::from_ne_bytes(buf))
    } else {
        // CSPRNG failure is vanishingly unlikely; fall back to a monotonic id.
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        format!("{:016x}", COUNTER.fetch_add(1, Ordering::Relaxed))
    }
}

// --- JSON building ----------------------------------------------------------

#[derive(Clone)]
enum J {
    Str(String),
    Num(u64),
    Bool(bool),
    Null,
}

fn escape(s: &mut String, value: &str) {
    s.push('"');
    for ch in value.chars() {
        match ch {
            '"' => s.push_str("\\\""),
            '\\' => s.push_str("\\\\"),
            '\n' => s.push_str("\\n"),
            '\r' => s.push_str("\\r"),
            '\t' => s.push_str("\\t"),
            c if (c as u32) < 0x20 => s.push_str(&format!("\\u{:04x}", c as u32)),
            c => s.push(c),
        }
    }
    s.push('"');
}

fn write_value(s: &mut String, v: &J) {
    match v {
        J::Str(x) => escape(s, x),
        J::Num(n) => s.push_str(&n.to_string()),
        J::Bool(b) => s.push_str(if *b { "true" } else { "false" }),
        J::Null => s.push_str("null"),
    }
}

/// An RFC 3339 UTC timestamp with a `Z` offset (PLAN.md §10). Built from the
/// `time` crate's `OffsetDateTime` rather than its formatting feature, so no
/// extra `time` feature gate is needed.
fn timestamp() -> String {
    let t = time::OffsetDateTime::now_utc();
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        t.year(),
        t.month() as u8,
        t.day(),
        t.hour(),
        t.minute(),
        t.second()
    )
}

/// Build one single-line JSON object: `timestamp`, `level`, `event`, then the
/// caller's fields in order.
fn build_event(event: &str, level: Level, fields: Vec<(&str, J)>) -> String {
    let mut all: Vec<(&str, J)> = Vec::with_capacity(fields.len() + 3);
    all.push(("timestamp", J::Str(timestamp())));
    all.push(("level", J::Str(level.as_str().to_string())));
    all.push(("event", J::Str(event.to_string())));
    all.extend(fields);

    let mut s = String::with_capacity(256);
    s.push('{');
    for (i, (k, v)) in all.iter().enumerate() {
        if i > 0 {
            s.push(',');
        }
        escape(&mut s, k);
        s.push(':');
        write_value(&mut s, v);
    }
    s.push('}');
    s
}

fn opt_str(s: Option<&str>) -> J {
    match s {
        Some(v) => J::Str(v.to_string()),
        None => J::Null,
    }
}

/// Write one event line to stdout under the global lock, flushing so journald
/// receives it promptly (block-buffered stdout would otherwise delay a daemon's
/// logs indefinitely).
fn write_line(line: &str) {
    let _guard = WRITE_LOCK.lock().unwrap();
    let stdout = std::io::stdout();
    let mut h = stdout.lock();
    let _ = h.write_all(line.as_bytes());
    let _ = h.write_all(b"\n");
    let _ = h.flush();
}

fn emit(level: Level, event: &str, fields: Vec<(&str, J)>) {
    if !enabled(level) {
        return;
    }
    write_line(&build_event(event, level, fields));
}

// --- Request record ---------------------------------------------------------

/// The data for the one per-request `request` event (PLAN.md §10).
pub struct RequestRecord {
    pub request_id: String,
    pub started: Instant,
    pub client_ip: Option<IpAddr>,
    pub client_port: Option<u16>,
    pub local_port: u16,
    pub sni: Option<String>,
    pub vhost: Option<String>,
    pub path: Option<String>,
    pub status: Option<u8>,
    pub bytes_sent: u64,
    pub outcome: &'static str,
    pub client_cert_present: Option<bool>,
    pub tls_version: Option<&'static str>,
    pub cipher: Option<String>,
}

/// Build the `request` event's field list (pure; unit-testable without the
/// process-global config). Query strings and key material are structurally
/// absent — the record never carries them.
fn request_fields(r: &RequestRecord, log_client_ip: bool, debug: bool) -> Vec<(&str, J)> {
    let mut fields: Vec<(&str, J)> = Vec::with_capacity(16);
    fields.push(("request_id", J::Str(r.request_id.clone())));
    fields.push((
        "duration_ms",
        J::Num(r.started.elapsed().as_millis() as u64),
    ));
    if log_client_ip {
        fields.push((
            "client_ip",
            opt_str(r.client_ip.map(|ip| ip.to_string()).as_deref()),
        ));
    }
    fields.push(("port", J::Num(r.local_port as u64)));
    fields.push(("sni", opt_str(r.sni.as_deref())));
    fields.push(("vhost", opt_str(r.vhost.as_deref())));
    fields.push(("path", opt_str(r.path.as_deref())));
    fields.push((
        "status",
        match r.status {
            Some(s) => J::Num(s as u64),
            None => J::Null,
        },
    ));
    fields.push(("bytes_sent", J::Num(r.bytes_sent)));
    fields.push(("outcome", J::Str(r.outcome.to_string())));
    fields.push((
        "client_cert_present",
        match r.client_cert_present {
            Some(b) => J::Bool(b),
            None => J::Null,
        },
    ));
    if debug {
        fields.push((
            "client_port",
            match r.client_port {
                Some(p) => J::Num(p as u64),
                None => J::Null,
            },
        ));
        fields.push(("tls_version", opt_str(r.tls_version)));
        fields.push(("cipher", opt_str(r.cipher.as_deref())));
    }
    fields
}

fn request_line(r: &RequestRecord, cfg: &LogConfig) -> String {
    build_event(
        "request",
        Level::Info,
        request_fields(r, cfg.log_client_ip, cfg.level >= Level::Debug),
    )
}

/// Emit the single per-request record at `info` (PLAN.md §10: one request event
/// per completed or failed request).
pub fn request(r: &RequestRecord) {
    let cfg = config();
    if !enabled(Level::Info) {
        return;
    }
    write_line(&request_line(r, cfg));
}

// --- Lifecycle / diagnostic events ------------------------------------------

/// A connection-level error (handshake failure, peer gone, read timeout) at
/// debug — there is no Gemini request, so no request record (PLAN.md §10).
pub fn connection_error(request_id: &str, peer: Option<IpAddr>, msg: &str) {
    emit(
        Level::Debug,
        "connection_error",
        vec![
            ("request_id", J::Str(request_id.to_string())),
            ("client_ip", opt_str(peer.map(|p| p.to_string()).as_deref())),
            ("error", J::Str(msg.to_string())),
        ],
    );
}

/// A rate-limit trigger (bucket exhausted), sampled to at most one warn per
/// second to avoid log amplification under a flood (PLAN.md §10). The 44
/// response itself is logged as its own request record.
pub fn rate_limited(request_id: &str, ip: IpAddr) {
    let now_s = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let last = LAST_RATE_LIMIT_S.swap(now_s, Ordering::SeqCst);
    if last == now_s {
        return; // already warned this second
    }
    emit(
        Level::Warn,
        "rate_limited",
        vec![
            ("request_id", J::Str(request_id.to_string())),
            ("client_ip", J::Str(ip.to_string())),
        ],
    );
}

pub fn startup(listen: &[String], sites: usize, workers: usize, max_waiting: usize) {
    emit(
        Level::Info,
        "startup",
        vec![
            ("listen", J::Str(listen.join(", "))),
            ("sites", J::Num(sites as u64)),
            ("workers", J::Num(workers as u64)),
            ("max_waiting", J::Num(max_waiting as u64)),
        ],
    );
}

pub fn reload_ok(sites: usize, hosts: &str) {
    emit(
        Level::Info,
        "reload",
        vec![
            ("sites", J::Num(sites as u64)),
            ("hosts", J::Str(hosts.to_string())),
        ],
    );
}

pub fn reload_failed(msg: &str) {
    emit(
        Level::Warn,
        "reload_failed",
        vec![("error", J::Str(msg.to_string()))],
    );
}

pub fn draining() {
    emit(Level::Info, "draining", vec![]);
}

pub fn shutdown() {
    emit(Level::Info, "shutdown", vec![]);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record() -> RequestRecord {
        RequestRecord {
            request_id: "0123456789abcdef".into(),
            started: Instant::now(),
            client_ip: Some("127.0.0.1".parse().unwrap()),
            client_port: Some(12345),
            local_port: 1965,
            sni: Some("example.com".into()),
            vhost: Some("example.com".into()),
            path: Some("/index.gmi".into()),
            status: Some(20),
            bytes_sent: 42,
            outcome: "success",
            client_cert_present: Some(false),
            tls_version: Some("TLSv1.3"),
            cipher: Some("TLS_AES_256_GCM_SHA384".into()),
        }
    }

    #[test]
    fn request_line_is_single_line_valid_json() {
        let cfg = LogConfig {
            level: Level::Debug,
            log_client_ip: true,
        };
        let line = request_line(&record(), &cfg);
        assert!(!line.contains('\n'), "must be single-line: {line}");
        let v: serde_json::Value = serde_json::from_str(&line).expect("valid JSON");
        assert_eq!(v["event"], "request");
        assert_eq!(v["level"], "info");
        assert_eq!(v["status"], 20);
        assert_eq!(v["bytes_sent"], 42);
        assert_eq!(v["client_ip"], "127.0.0.1");
        assert_eq!(v["vhost"], "example.com");
        assert_eq!(v["path"], "/index.gmi");
        assert_eq!(v["outcome"], "success");
        assert_eq!(v["client_cert_present"], false);
        // RFC 3339 UTC timestamp, `Z` offset.
        let ts = v["timestamp"].as_str().unwrap();
        assert!(ts.ends_with('Z') && ts.contains('T'), "timestamp: {ts}");
        // Debug fields present at debug level.
        assert_eq!(v["tls_version"], "TLSv1.3");
        assert_eq!(v["client_port"], 12345);
    }

    #[test]
    fn client_ip_omitted_when_disabled() {
        let cfg = LogConfig {
            level: Level::Info,
            log_client_ip: false,
        };
        let v: serde_json::Value = serde_json::from_str(&request_line(&record(), &cfg)).unwrap();
        assert!(v.get("client_ip").is_none(), "client_ip must be omitted");
    }

    #[test]
    fn never_logs_query_or_key_material() {
        let cfg = LogConfig {
            level: Level::Debug,
            log_client_ip: true,
        };
        let mut r = record();
        r.path = Some("/search".into());
        let v: serde_json::Value = serde_json::from_str(&request_line(&r, &cfg)).unwrap();
        for forbidden in ["query", "key", "fingerprint", "secret", "pem", "allowlist"] {
            assert!(
                v.get(forbidden).is_none(),
                "field {forbidden:?} must never appear in a request record"
            );
        }
    }

    #[test]
    fn escapes_quotes_backslashes_and_controls() {
        let cfg = LogConfig {
            level: Level::Info,
            log_client_ip: true,
        };
        let mut r = record();
        r.path = Some("/a\"b\\c\u{1}d".into());
        let line = request_line(&r, &cfg);
        let v: serde_json::Value = serde_json::from_str(&line).expect("escaped JSON must parse");
        assert_eq!(v["path"], "/a\"b\\c\u{1}d");
    }

    #[test]
    fn level_parse_and_filtering() {
        assert_eq!(Level::parse("debug"), Level::Debug);
        assert_eq!(Level::parse("WARN"), Level::Warn);
        assert_eq!(Level::parse("bogus"), Level::Info);
        assert_eq!(Level::parse("trace"), Level::Debug);
    }
}
