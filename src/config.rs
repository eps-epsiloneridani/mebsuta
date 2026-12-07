//! Strictly validated TOML configuration (PLAN.md §6).
//!
//! The serde model mirrors the schema shape in PLAN.md §6.1/§6.2;
//! `deny_unknown_fields` rejects unknown keys so configuration drift fails
//! fast. Milestone 4 implements the full §6.3 validation rule set: hostname
//! normalisation and duplicate detection, listen-address validation, worker/
//! queue/timeout/rate bounds, index/gone/redirect/protected/mime checks, and
//! the reload listen-diff (`reload_requires_restart`).

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::gemini::format_normalized_path;
use crate::mime::MimeTable;

/// A configuration load or validation error with a human-readable message.
#[derive(Debug, Clone)]
pub struct ConfigError {
    message: String,
}

impl ConfigError {
    fn new(message: impl Into<String>) -> Self {
        ConfigError {
            message: message.into(),
        }
    }
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ConfigError {}

/// The raw, deserialized configuration, before validation.
///
/// This is the serde shape only. Use [`Config::load`] then [`Config::validate`]
/// to obtain a [`ValidatedConfig`].
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub server: ServerConfig,
    #[serde(default)]
    pub sites: Vec<SiteConfig>,
}

impl Config {
    /// Load a TOML file from `path`, failing fast on I/O or parse errors.
    pub fn load(path: &Path) -> Result<Config, ConfigError> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| ConfigError::new(format!("cannot read {}: {e}", path.display())))?;
        toml::from_str(&text)
            .map_err(|e| ConfigError::new(format!("cannot parse {}: {e}", path.display())))
    }

    /// Validate the raw config into a [`ValidatedConfig`].
    ///
    /// Collects *all* errors rather than failing on the first, so an operator
    /// sees every problem in one pass (PLAN.md §6.3). Hostnames are normalised
    /// in place; `server.workers`/`server.max_waiting` are resolved from their
    /// `None` defaults.
    pub fn validate(mut self) -> Result<ValidatedConfig, Vec<ConfigError>> {
        let mut errors = Vec::new();

        if self.sites.is_empty() {
            errors.push(ConfigError::new(
                "no [[sites]] entries: at least one vhost is required",
            ));
        }

        // --- Per-site validation (normalises hostnames in place) ------------
        let mut seen_hosts: HashMap<String, usize> = HashMap::new();
        for (i, site) in self.sites.iter_mut().enumerate() {
            match normalize_hostname(&site.hostname) {
                Err(msg) => errors.push(ConfigError::new(format!("site {}: {msg}", site.hostname))),
                Ok(norm) => {
                    if let Some(&prev) = seen_hosts.get(&norm) {
                        errors.push(ConfigError::new(format!(
                            "duplicate hostname {:?} (sites {} and {} normalise identically)",
                            site.hostname,
                            prev + 1,
                            i + 1
                        )));
                    } else {
                        seen_hosts.insert(norm.clone(), i);
                        site.hostname = norm;
                    }
                }
            }

            if site.docroot.as_os_str().is_empty() {
                errors.push(ConfigError::new(format!(
                    "site {:?} docroot must not be empty",
                    site.hostname
                )));
            }

            errors.extend(validate_index_files(&site.hostname, &site.index_files));
            errors.extend(validate_gone(&site.hostname, &site.gone));
            errors.extend(validate_redirects(&site.hostname, &site.redirects));
            errors.extend(validate_protected(&site.hostname, &site.protected));
            errors.extend(validate_tls(&site.hostname, &site.tls));
            if let Err(e) = MimeTable::new(&site.mime) {
                errors.push(ConfigError::new(format!("site {:?}: {e}", site.hostname)));
            }
        }

        // --- default_site must name a configured site (normalised) ----------
        let default_norm = normalize_hostname(&self.server.default_site).unwrap_or_default();
        if !seen_hosts.contains_key(&default_norm) {
            errors.push(ConfigError::new(format!(
                "server.default_site {:?} does not name any configured [[sites]] hostname",
                self.server.default_site
            )));
        } else {
            self.server.default_site = default_norm;
        }

        // --- IP-literal hostnames are allowed only for the default site -----
        for site in &self.sites {
            if site.hostname != self.server.default_site && is_ip_literal(&site.hostname) {
                errors.push(ConfigError::new(format!(
                    "site {:?} is an IP literal; IP literals are accepted only for server.default_site (PLAN.md §6.3)",
                    site.hostname
                )));
            }
        }

        // --- Listen addresses -------------------------------------------------
        let mut seen_addrs: HashSet<SocketAddr> = HashSet::new();
        if self.server.listen.is_empty() {
            errors.push(ConfigError::new(
                "server.listen must name at least one address",
            ));
        }
        for addr in &self.server.listen {
            match addr.parse::<SocketAddr>() {
                Err(_) => errors.push(ConfigError::new(format!(
                    "server.listen {:?} is not a valid `host:port` socket address",
                    addr
                ))),
                Ok(sa) => {
                    if !seen_addrs.insert(sa) {
                        errors.push(ConfigError::new(format!(
                            "server.listen contains duplicate address {sa}"
                        )));
                    }
                }
            }
        }

        // --- Worker pool and queue -------------------------------------------
        match self.server.workers {
            None => self.server.workers = Some(default_workers()),
            Some(w) => {
                if !(1..=1024).contains(&w) {
                    errors.push(ConfigError::new(format!(
                        "server.workers = {w} is out of range (1..=1024)"
                    )));
                }
            }
        }
        let workers = self.server.workers.unwrap();
        match self.server.max_waiting {
            None => self.server.max_waiting = Some(4 * workers),
            Some(w) => {
                if !(1..=1_000_000).contains(&w) {
                    errors.push(ConfigError::new(format!(
                        "server.max_waiting = {w} is out of range (1..=1_000_000)"
                    )));
                }
            }
        }

        // --- Timeouts ---------------------------------------------------------
        for (name, secs) in [
            ("handshake_timeout_secs", self.server.handshake_timeout_secs),
            ("request_timeout_secs", self.server.request_timeout_secs),
            ("response_timeout_secs", self.server.response_timeout_secs),
        ] {
            if !(1..=86_400).contains(&secs) {
                errors.push(ConfigError::new(format!(
                    "server.{name} = {secs} is out of range (1..=86400 seconds)"
                )));
            }
        }

        // --- Rate limiting ----------------------------------------------------
        if self.server.rate_limit_per_ip_per_minute > 0 && self.server.rate_limit_burst < 1 {
            errors.push(ConfigError::new(
                "server.rate_limit_burst must be >= 1 when rate_limit_per_ip_per_minute > 0",
            ));
        }
        if self.server.rate_limit_max_entries < 1 {
            errors.push(ConfigError::new(
                "server.rate_limit_max_entries must be >= 1",
            ));
        }

        if !errors.is_empty() {
            return Err(errors);
        }

        Ok(ValidatedConfig {
            server: self.server,
            sites: self.sites,
        })
    }
}

/// A validated configuration snapshot (immutable; replaced atomically on reload).
#[derive(Debug, Clone)]
pub struct ValidatedConfig {
    pub server: ServerConfig,
    pub sites: Vec<SiteConfig>,
}

impl ValidatedConfig {
    /// Whether applying `new` in place of `old` requires a restart.
    ///
    /// Listen-address changes cannot be applied by a SIGHUP reload (PLAN.md
    /// §6.3/§9.2): the listener is bound once and never rebound. Any difference
    /// in the listen set returns `true`.
    pub fn reload_requires_restart(old: &ValidatedConfig, new: &ValidatedConfig) -> bool {
        old.server.listen != new.server.listen
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    #[serde(default = "default_listen")]
    pub listen: Vec<String>,
    pub default_site: String,
    #[serde(default = "default_state_dir")]
    pub state_dir: PathBuf,
    /// `None` means "CPU-derived formula": `max(4, min(32, 2*cores))`.
    #[serde(default)]
    pub workers: Option<usize>,
    /// `None` means `4 * workers`.
    #[serde(default)]
    pub max_waiting: Option<usize>,
    #[serde(default = "default_handshake_timeout")]
    pub handshake_timeout_secs: u64,
    #[serde(default = "default_request_timeout")]
    pub request_timeout_secs: u64,
    #[serde(default = "default_response_timeout")]
    pub response_timeout_secs: u64,
    #[serde(default = "default_log_level")]
    pub log_level: String,
    #[serde(default = "default_log_client_ip")]
    pub log_client_ip: bool,
    #[serde(default)]
    pub rate_limit_per_ip_per_minute: u64,
    #[serde(default = "default_rate_limit_burst")]
    pub rate_limit_burst: u64,
    #[serde(default = "default_rate_limit_max_entries")]
    pub rate_limit_max_entries: u64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SiteConfig {
    pub hostname: String,
    pub docroot: PathBuf,
    #[serde(default = "default_index_files")]
    pub index_files: Vec<String>,
    #[serde(default)]
    pub serve_hidden: bool,
    #[serde(default)]
    pub follow_symlinks: bool,
    #[serde(default = "default_mime")]
    pub default_mime: String,
    #[serde(default)]
    pub gone: Vec<String>,
    #[serde(default)]
    pub tls: TlsConfig,
    #[serde(default)]
    pub redirects: Vec<RedirectConfig>,
    #[serde(default)]
    pub protected: Vec<ProtectedConfig>,
    #[serde(default)]
    pub mime: Vec<MimeOverrideConfig>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsConfig {
    #[serde(default = "default_tls_mode")]
    pub mode: String,
    #[serde(default)]
    pub cert_path: Option<PathBuf>,
    #[serde(default)]
    pub key_path: Option<PathBuf>,
}

impl Default for TlsConfig {
    fn default() -> Self {
        TlsConfig {
            mode: default_tls_mode(),
            cert_path: None,
            key_path: None,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedirectConfig {
    pub from: String,
    pub to: String,
    #[serde(default)]
    pub permanent: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProtectedConfig {
    pub prefix: String,
    #[serde(default)]
    pub allowed_client_certificates: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MimeOverrideConfig {
    pub extension: String,
    pub media_type: String,
}

// --- Hostname normalisation and validation ----------------------------------

/// Normalise a hostname: trim whitespace, strip a single trailing root dot, and
/// lowercase ASCII. Non-ASCII input is rejected (full IDNA/A-label conversion is
/// out of scope; A-label `xn--` hostnames are ASCII already).
pub fn normalize_hostname(host: &str) -> Result<String, String> {
    let host = host.trim();
    if host.is_empty() {
        return Err("hostname must not be empty".to_string());
    }
    if !host.is_ascii() {
        return Err(format!(
            "hostname {host:?} must be ASCII (use an A-label/punycode form for IDN names)"
        ));
    }
    for ch in host.chars() {
        if ch.is_whitespace() || matches!(ch, '/' | ':' | '@' | '#' | '?' | '*') {
            return Err(format!(
                "hostname {host:?} contains a forbidden character {ch:?}"
            ));
        }
    }
    Ok(host.trim_end_matches('.').to_ascii_lowercase())
}

/// Whether `host` is an IPv4 or IPv6 literal (bare form, no brackets).
fn is_ip_literal(host: &str) -> bool {
    host.parse::<Ipv4Addr>().is_ok() || host.parse::<Ipv6Addr>().is_ok()
}

// --- Field validators (return lists of ConfigError) --------------------------

fn validate_index_files(host: &str, index: &[String]) -> Vec<ConfigError> {
    let mut errs = Vec::new();
    let mut seen: HashSet<&str> = HashSet::new();
    for name in index {
        if name.is_empty()
            || name == "."
            || name == ".."
            || name.contains('/')
            || name.contains('\\')
            || name.contains('\0')
        {
            errs.push(ConfigError::new(format!(
                "site {host:?}: index filename {name:?} must be a single relative file name"
            )));
        }
        if !seen.insert(name.as_str()) {
            errs.push(ConfigError::new(format!(
                "site {host:?}: duplicate index filename {name:?}"
            )));
        }
    }
    errs
}

/// Normalise a configured path (gone path, redirect source) into its canonical
/// `/<segments>[ / ]` form, rejecting traversal, encoded separators, queries,
/// and fragments. Used by both validation and the router.
pub fn normalize_route_path(raw: &str, what: &str) -> Result<String, String> {
    if raw.is_empty() {
        return Err(format!("{what} must not be empty"));
    }
    if raw.contains('#') || raw.contains('?') {
        return Err(format!(
            "{what} {raw:?} must not contain a fragment or query"
        ));
    }
    let (segments, trailing_slash) = crate::gemini::normalize_raw_path(raw.as_bytes())
        .map_err(|e| format!("{what} {raw:?} is not a valid path: {e:?}"))?;
    Ok(format_normalized_path(&segments, trailing_slash))
}

fn validate_gone(host: &str, gone: &[String]) -> Vec<ConfigError> {
    let mut errs = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for g in gone {
        match normalize_route_path(g, "gone path") {
            Err(msg) => errs.push(ConfigError::new(format!("site {host:?}: {msg}"))),
            Ok(norm) => {
                if !seen.insert(norm) {
                    errs.push(ConfigError::new(format!(
                        "site {host:?}: duplicate gone path {g:?}"
                    )));
                }
            }
        }
    }
    errs
}

fn validate_redirects(host: &str, redirects: &[RedirectConfig]) -> Vec<ConfigError> {
    let mut errs = Vec::new();
    let mut normalized: HashMap<String, String> = HashMap::new(); // from -> to
    let mut seen_from: HashSet<String> = HashSet::new();

    for r in redirects {
        let from = match normalize_route_path(&r.from, "redirect source") {
            Err(msg) => {
                errs.push(ConfigError::new(format!("site {host:?}: {msg}")));
                continue;
            }
            Ok(f) => f,
        };
        if !seen_from.insert(from.clone()) {
            errs.push(ConfigError::new(format!(
                "site {host:?}: duplicate redirect source {:?}",
                r.from
            )));
        }
        if r.to.is_empty() {
            errs.push(ConfigError::new(format!(
                "site {host:?}: redirect target for {:?} must not be empty",
                r.from
            )));
            continue;
        }
        if r.to.contains('#') {
            errs.push(ConfigError::new(format!(
                "site {host:?}: redirect target {:?} must not contain a fragment",
                r.to
            )));
        }
        if r.to.chars().any(|c| c.is_control()) {
            errs.push(ConfigError::new(format!(
                "site {host:?}: redirect target {:?} must not contain control characters",
                r.to
            )));
        }
        if r.to.len() > 1024 {
            errs.push(ConfigError::new(format!(
                "site {host:?}: redirect target {:?} exceeds 1024 bytes",
                r.to
            )));
        }
        normalized.insert(from, r.to.clone());
    }

    // Same-site chain/cycle detection: only follow targets that are absolute
    // paths (start with `/`) and normalise to a known redirect source.
    for start in normalized.keys() {
        let mut visited = HashSet::new();
        let mut cur = start.clone();
        for hop in 0..=5 {
            if !visited.insert(cur.clone()) {
                errs.push(ConfigError::new(format!(
                    "site {host:?}: redirect cycle at {cur:?}"
                )));
                break;
            }
            let Some(target) = normalized.get(&cur) else {
                break;
            };
            if !target.starts_with('/') {
                break; // external/off-site target: not chased
            }
            let Ok(next) = normalize_route_path(target, "redirect target") else {
                break;
            };
            if !normalized.contains_key(&next) {
                break; // terminal target (not itself a redirect source)
            }
            if hop == 5 {
                errs.push(ConfigError::new(format!(
                    "site {host:?}: redirect chain from {start:?} exceeds five hops"
                )));
                break;
            }
            cur = next;
        }
    }

    errs
}

fn validate_protected(host: &str, protected: &[ProtectedConfig]) -> Vec<ConfigError> {
    let mut errs = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for p in protected {
        let prefix = p.prefix.as_str();
        if !prefix.starts_with('/') || !prefix.ends_with('/') {
            errs.push(ConfigError::new(format!(
                "site {host:?}: protected prefix {prefix:?} must begin and end with '/'"
            )));
            continue;
        }
        if prefix.contains('#') || prefix.contains('?') {
            errs.push(ConfigError::new(format!(
                "site {host:?}: protected prefix {prefix:?} must not contain a fragment or query"
            )));
        }
        let norm = match normalize_route_path(prefix, "protected prefix") {
            Err(msg) => {
                errs.push(ConfigError::new(format!("site {host:?}: {msg}")));
                continue;
            }
            Ok(n) => n,
        };
        if !norm.ends_with('/') {
            errs.push(ConfigError::new(format!(
                "site {host:?}: protected prefix {prefix:?} must be segment-aligned (end in '/')"
            )));
        }
        if !seen.insert(norm) {
            errs.push(ConfigError::new(format!(
                "site {host:?}: duplicate protected prefix {prefix:?}"
            )));
        }
        if p.allowed_client_certificates.is_empty() {
            errs.push(ConfigError::new(format!(
                "site {host:?}: protected prefix {prefix:?} needs at least one allowed client certificate fingerprint"
            )));
        } else {
            for fp in &p.allowed_client_certificates {
                if !valid_fingerprint(fp) {
                    errs.push(ConfigError::new(format!(
                        "site {host:?}: invalid client certificate fingerprint {fp:?} (expected `sha256:` + 64 lowercase hex digits)"
                    )));
                }
            }
        }
    }
    errs
}

fn valid_fingerprint(fp: &str) -> bool {
    let hex = fp
        .strip_prefix("sha256:")
        .or_else(|| fp.strip_prefix("SHA256:"))
        .unwrap_or(fp);
    hex.len() == 64
        && hex
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

fn validate_tls(host: &str, tls: &TlsConfig) -> Vec<ConfigError> {
    let mut errs = Vec::new();
    match tls.mode.as_str() {
        "auto" => {}
        "files" => {
            if tls.cert_path.is_none() || tls.key_path.is_none() {
                errs.push(ConfigError::new(format!(
                    "site {host:?}: tls mode \"files\" requires both cert_path and key_path"
                )));
            }
        }
        other => errs.push(ConfigError::new(format!(
            "site {host:?}: unknown tls mode {other:?} (expected \"auto\" or \"files\")"
        ))),
    }
    errs
}

// --- serde defaults (PLAN.md §6.2) -----------------------------------------

fn default_listen() -> Vec<String> {
    vec!["0.0.0.0:1965".to_string()]
}
fn default_state_dir() -> PathBuf {
    PathBuf::from("/var/lib/mebsuta")
}
fn default_handshake_timeout() -> u64 {
    10
}
fn default_request_timeout() -> u64 {
    15
}
fn default_response_timeout() -> u64 {
    60
}
fn default_log_level() -> String {
    "info".to_string()
}
fn default_log_client_ip() -> bool {
    true
}
fn default_rate_limit_burst() -> u64 {
    60
}
fn default_rate_limit_max_entries() -> u64 {
    10000
}
fn default_index_files() -> Vec<String> {
    vec!["index.gmi".to_string(), "index.gemini".to_string()]
}
fn default_mime() -> String {
    "application/octet-stream".to_string()
}
fn default_tls_mode() -> String {
    "auto".to_string()
}

/// The CPU-derived default worker count (PLAN.md §5): `max(4, min(32, 2*cores))`.
pub fn default_workers() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .map(|n| (2 * n).clamp(4, 32))
        .unwrap_or(4)
}

#[cfg(test)]
mod tests {
    use super::*;

    const MINIMAL: &str = "\
[server]
default_site = \"example.com\"

[[sites]]
hostname = \"example.com\"
docroot = \"/srv/gemini/example.com\"
";

    fn parse(text: &str) -> Result<Config, ConfigError> {
        toml::from_str(text).map_err(|e| ConfigError::new(e.to_string()))
    }

    #[test]
    fn parses_and_validates_minimal_config() {
        let config = parse(MINIMAL).expect("minimal config should parse");
        let validated = config.validate().expect("minimal config should validate");
        assert_eq!(validated.sites.len(), 1);
        assert_eq!(validated.server.default_site, "example.com");
        assert_eq!(validated.server.listen, vec!["0.0.0.0:1965"]);
        assert_eq!(
            validated.server.state_dir,
            std::path::PathBuf::from("/var/lib/mebsuta")
        );
        assert_eq!(validated.server.handshake_timeout_secs, 10);
        assert!(
            validated.server.workers.is_some(),
            "workers must be resolved"
        );
        assert!(
            validated.server.max_waiting.is_some(),
            "max_waiting must be resolved"
        );
        assert_eq!(
            validated.server.max_waiting.unwrap(),
            4 * validated.server.workers.unwrap()
        );
    }

    #[test]
    fn applies_site_defaults() {
        let validated = parse(MINIMAL).unwrap().validate().unwrap();
        let site = &validated.sites[0];
        assert_eq!(site.index_files, vec!["index.gmi", "index.gemini"]);
        assert!(!site.serve_hidden);
        assert!(!site.follow_symlinks);
        assert_eq!(site.default_mime, "application/octet-stream");
        assert_eq!(site.tls.mode, "auto");
    }

    #[test]
    fn normalises_hostname_case_and_trailing_dot() {
        let text = "\
[server]
default_site = \"EXAMPLE.com.\"

[[sites]]
hostname = \"EXAMPLE.com.\"
docroot = \"/srv\"
";
        let validated = parse(text).unwrap().validate().unwrap();
        assert_eq!(validated.sites[0].hostname, "example.com");
        assert_eq!(validated.server.default_site, "example.com");
    }

    #[test]
    fn rejects_duplicate_hostname_after_normalisation() {
        let text = "\
[server]
default_site = \"example.com\"

[[sites]]
hostname = \"example.com\"
docroot = \"/srv/a\"

[[sites]]
hostname = \"EXAMPLE.COM\"
docroot = \"/srv/b\"
";
        let config = parse(text).unwrap();
        assert!(config.validate().is_err());
    }

    #[test]
    fn rejects_hostname_with_forbidden_characters() {
        for bad in [
            "exa mple.com",
            "example.com:1965",
            "example.com/path",
            "a@b.com",
        ] {
            let text = format!(
                "[server]\ndefault_site = \"example.com\"\n\n[[sites]]\nhostname = \"{bad}\"\ndocroot = \"/srv\"\n\n[[sites]]\nhostname = \"example.com\"\ndocroot = \"/srv\"\n"
            );
            let config = parse(&text).unwrap();
            assert!(
                config.validate().is_err(),
                "hostname {bad:?} must be rejected"
            );
        }
    }

    #[test]
    fn rejects_unknown_server_field() {
        let bad = "\
[server]
default_site = \"example.com\"
bogus = true
";
        assert!(parse(bad).is_err());
    }

    #[test]
    fn rejects_missing_default_site() {
        let bad = "[server]\n";
        assert!(parse(bad).is_err());
    }

    #[test]
    fn rejects_default_site_not_matching_any_host() {
        let bad = "\
[server]
default_site = \"nowhere.example\"

[[sites]]
hostname = \"example.com\"
docroot = \"/srv\"
";
        let config = parse(bad).expect("should parse");
        assert!(config.validate().is_err());
    }

    #[test]
    fn rejects_empty_hostname() {
        let bad = "\
[server]
default_site = \"\"

[[sites]]
hostname = \"\"
docroot = \"/srv\"
";
        let config = parse(bad).expect("should parse");
        assert!(config.validate().is_err());
    }

    #[test]
    fn rejects_invalid_listen_address() {
        let bad = "\
[server]
default_site = \"example.com\"
listen = [\"not-a-socket\"]

[[sites]]
hostname = \"example.com\"
docroot = \"/srv\"
";
        let config = parse(bad).expect("should parse");
        assert!(config.validate().is_err());
    }

    #[test]
    fn rejects_out_of_range_workers() {
        let bad = "\
[server]
default_site = \"example.com\"
workers = 0

[[sites]]
hostname = \"example.com\"
docroot = \"/srv\"
";
        let config = parse(bad).expect("should parse");
        assert!(config.validate().is_err());
    }

    #[test]
    fn rejects_zero_burst_when_rate_limited() {
        let bad = "\
[server]
default_site = \"example.com\"
rate_limit_per_ip_per_minute = 60
rate_limit_burst = 0

[[sites]]
hostname = \"example.com\"
docroot = \"/srv\"
";
        let config = parse(bad).expect("should parse");
        assert!(config.validate().is_err());
    }

    #[test]
    fn rejects_bad_protected_prefix() {
        let bad = "\
[server]
default_site = \"example.com\"

[[sites]]
hostname = \"example.com\"
docroot = \"/srv\"

[[sites.protected]]
prefix = \"private\"
allowed_client_certificates = [\"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"]
";
        let config = parse(bad).expect("should parse");
        let errs = config.validate().unwrap_err();
        assert!(
            errs.iter().any(|e| e.to_string().contains("protected")),
            "{errs:?}"
        );
    }

    #[test]
    fn rejects_invalid_fingerprint() {
        let bad = "\
[server]
default_site = \"example.com\"

[[sites]]
hostname = \"example.com\"
docroot = \"/srv\"

[[sites.protected]]
prefix = \"/private/\"
allowed_client_certificates = [\"not-a-fingerprint\"]
";
        let config = parse(bad).expect("should parse");
        assert!(config.validate().is_err());
    }

    #[test]
    fn rejects_redirect_cycle() {
        let bad = "\
[server]
default_site = \"example.com\"

[[sites]]
hostname = \"example.com\"
docroot = \"/srv\"

[[sites.redirects]]
from = \"/a\"
to = \"/b\"

[[sites.redirects]]
from = \"/b\"
to = \"/a\"
";
        let config = parse(bad).expect("should parse");
        let errs = config.validate().unwrap_err();
        assert!(
            errs.iter().any(|e| e.to_string().contains("cycle")),
            "{errs:?}"
        );
    }

    #[test]
    fn reload_requires_restart_detects_listen_change() {
        let a = parse(MINIMAL).unwrap().validate().unwrap();
        let changed = "\
[server]
default_site = \"example.com\"
listen = [\"0.0.0.0:9999\"]

[[sites]]
hostname = \"example.com\"
docroot = \"/srv\"
";
        let b = parse(changed).unwrap().validate().unwrap();
        assert!(ValidatedConfig::reload_requires_restart(&a, &b));

        // Same listen → reloadable (no restart).
        let c = parse(MINIMAL).unwrap().validate().unwrap();
        assert!(!ValidatedConfig::reload_requires_restart(&a, &c));
    }

    #[test]
    fn default_workers_is_in_range() {
        let w = default_workers();
        assert!((4..=32).contains(&w), "got {w}");
    }

    #[test]
    fn normalize_hostname_round_trips() {
        assert_eq!(normalize_hostname("EXAMPLE.com.").unwrap(), "example.com");
        assert_eq!(
            normalize_hostname("  example.com  ").unwrap(),
            "example.com"
        );
        assert!(normalize_hostname("exa\u{00e9}mple.com").is_err());
        assert!(normalize_hostname("").is_err());
    }

    #[test]
    fn rejects_files_mode_without_paths() {
        let bad = "\
[server]
default_site = \"example.com\"

[[sites]]
hostname = \"example.com\"
docroot = \"/srv\"

[sites.tls]
mode = \"files\"
";
        let config = parse(bad).expect("should parse");
        assert!(config.validate().is_err());
    }

    #[test]
    fn ip_literal_host_allowed_only_for_default_site() {
        // P §Overview item 5: IP literals SHOULD NOT be used as authorities, so
        // mebsuta accepts an IP-literal hostname only for server.default_site
        // (PLAN.md §6.3); a non-default IP-literal site is rejected.
        let ipv4 = "\
[server]
default_site = \"127.0.0.1\"

[[sites]]
hostname = \"127.0.0.1\"
docroot = \"/srv\"

[[sites]]
hostname = \"example.com\"
docroot = \"/srv\"
";
        assert!(parse(ipv4).unwrap().validate().is_ok());

        let bad = "\
[server]
default_site = \"example.com\"

[[sites]]
hostname = \"example.com\"
docroot = \"/srv\"

[[sites]]
hostname = \"127.0.0.1\"
docroot = \"/srv\"
";
        let errs = parse(bad).unwrap().validate().unwrap_err();
        assert!(
            errs.iter().any(|e| e.to_string().contains("IP literal")),
            "{errs:?}"
        );
    }
}
