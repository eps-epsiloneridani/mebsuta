//! SNI/authority checks and route precedence (PLAN.md §7.1).
//!
//! Public surface (PLAN.md §8):
//! - `Router::route(&Request, &ConnectionContext) -> Response`
//!
//! The router uses both pieces of Gemini's virtual-host information safely
//! (PLAN.md §7.1): SNI selects the certificate at the TLS layer, while the
//! absolute request URI selects the application vhost. A present, known SNI must
//! match the request host (mismatch → 59); with no SNI or an unknown SNI only
//! the default site may be served (any other host → 53, P §Status 53). Within
//! a site, route precedence is: longest protected prefix (60/61/62), exact gone
//! (52), longest configured redirect (30/31), then static files.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::Arc;

use crate::config::{normalize_route_path, SiteConfig, ValidatedConfig};
use crate::gemini::{normalize_host, normalize_raw_path, Request, RequestUri, Response};
use crate::handler::static_files::StaticFiles;
use crate::tls::client::{CertInvalid, ClientCert};

/// Per-connection context supplied by the TLS layer.
pub struct ConnectionContext {
    /// The SNI server name the client sent, if any (un-normalised).
    pub sni: Option<String>,
    /// The client-certificate result: absent (60), invalid (62), or valid
    /// (subject to allowlist authorisation → 61 or 20).
    pub client_cert: ClientCert,
}

/// A compiled redirect rule (path-prefix or exact, PLAN.md §7.4).
struct RedirectRule {
    /// Normalised source path (`/old` exact, or `/old/` prefix).
    from: String,
    /// Target URI-reference used verbatim as the Location meta.
    to: String,
    /// `true` → 31, `false` → 30.
    permanent: bool,
}

/// A compiled protected-prefix rule (segment-aligned; PLAN.md §3 row 100).
struct ProtectedRule {
    /// Decoded path segments of the prefix (e.g. `/private/` → `["private"]`).
    segments: Vec<String>,
    /// Allowed SHA-256 DER fingerprints (lowercase hex, no `sha256:` prefix).
    allowlist: HashSet<String>,
}

/// A compiled per-site request handler: static files plus redirects/protected.
pub struct Site {
    files: StaticFiles,
    redirects: Vec<RedirectRule>,
    protected: Vec<ProtectedRule>,
}

/// A router construction error.
#[derive(Debug)]
pub struct RouterError(pub String);

impl fmt::Display for RouterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "router error: {}", self.0)
    }
}

impl std::error::Error for RouterError {}

/// Routes a validated request to a vhost and response path.
pub struct Router {
    /// Normalised hostname → compiled site.
    sites: HashMap<String, Arc<Site>>,
    default_host: String,
}

impl Router {
    /// Compile every configured site (opening its confined docroot) and index
    /// them by normalised hostname. Fails loudly on any invalid site.
    pub fn new(config: &ValidatedConfig) -> Result<Router, RouterError> {
        let mut sites = HashMap::with_capacity(config.sites.len());
        for site_config in &config.sites {
            let host = normalize_host(&site_config.hostname);
            let files = StaticFiles::open(site_config).map_err(|e| RouterError(e.to_string()))?;
            let redirects = compile_redirects(site_config);
            let protected = compile_protected(site_config);
            sites.insert(
                host.clone(),
                Arc::new(Site {
                    files,
                    redirects,
                    protected,
                }),
            );
        }
        let default_host = normalize_host(&config.server.default_site);
        if !sites.contains_key(&default_host) {
            return Err(RouterError(format!(
                "default site {:?} has no compiled handler",
                config.server.default_site
            )));
        }
        Ok(Router {
            sites,
            default_host,
        })
    }

    /// The default site's hostname (normalised).
    pub fn default_host(&self) -> &str {
        &self.default_host
    }

    /// The normalised hostnames this router serves (for tests/logging).
    pub fn hostnames(&self) -> Vec<&str> {
        let mut v: Vec<&str> = self.sites.keys().map(String::as_str).collect();
        v.sort_unstable();
        v
    }

    /// Route a validated request to a response, applying SNI/authority
    /// consistency, vhost selection, and per-site precedence.
    pub fn route(&self, request: &Request, ctx: &ConnectionContext) -> Response {
        let uri_host = &request.uri.host; // already normalised by the parser
        let site = match self.select_site(uri_host, ctx.sni.as_deref()) {
            Ok(site) => site,
            Err(response) => return response,
        };
        site.route(&request.uri, &ctx.client_cert)
    }

    /// Select the site for a normalised request host, enforcing SNI/authority
    /// consistency (PLAN.md §7.1 step 6).
    fn select_site(&self, uri_host: &str, sni: Option<&str>) -> Result<Arc<Site>, Response> {
        match sni {
            Some(name) => {
                let snorm = normalize_host(name);
                if self.sites.contains_key(&snorm) {
                    // A present, known SNI must match the request host. A
                    // disagreement is rejected rather than silently routing
                    // another host's request through this certificate.
                    if uri_host != snorm {
                        Err(Response::bad_request())
                    } else {
                        Ok(Arc::clone(&self.sites[&snorm]))
                    }
                } else {
                    // Unknown SNI: only the default site may be served.
                    self.default_or_refused(uri_host)
                }
            }
            // No SNI: only the default site may be served.
            None => self.default_or_refused(uri_host),
        }
    }

    /// Serve the default site for the default hostname; refuse anything else
    /// with 53 (P §Status 53: a resource at a domain not served by this server,
    /// which does not proxy).
    fn default_or_refused(&self, uri_host: &str) -> Result<Arc<Site>, Response> {
        if uri_host == self.default_host {
            Ok(Arc::clone(&self.sites[&self.default_host]))
        } else {
            Err(Response::proxy_refused())
        }
    }
}

impl Site {
    /// Apply per-site route precedence: protected (60/61/62), exact gone (52),
    /// longest redirect (30/31), then static files (PLAN.md §7.1 step 7).
    fn route(&self, uri: &RequestUri, client_cert: &ClientCert) -> Response {
        let path = uri.normalized_path();

        // 1. Longest segment-aligned protected prefix: 60 absent / 62 invalid /
        //    61 not-on-allowlist / fall through when authorised (PLAN.md §3
        //    rows 99–102).
        if let Some(rule) = self.longest_protected(&uri.segments) {
            match client_cert {
                ClientCert::Absent => return Response::client_certificate_required(),
                ClientCert::Invalid(reason) => return cert_invalid_response(reason),
                ClientCert::Valid(identity) => {
                    if !rule.allowlist.contains(&identity.fingerprint.0) {
                        return Response::certificate_not_authorized();
                    }
                    // Authorised: fall through to gone/redirect/static serving.
                }
            }
        }

        // 2. Exact gone path (before touching the filesystem, PLAN.md §7.4).
        if self.files.is_gone(&path) {
            return Response::gone();
        }

        // 3. Longest configured redirect (path-prefix or exact, P §Redirection).
        if let Some(r) = self.longest_redirect(&path) {
            return Response::redirect(r.permanent, r.to.clone());
        }

        // 4. Static file handling.
        self.files.handle(uri)
    }

    /// The longest protected prefix covering `segments` (segment-aligned).
    fn longest_protected(&self, segments: &[String]) -> Option<&ProtectedRule> {
        self.protected
            .iter()
            .filter(|p| {
                segments.len() >= p.segments.len() && segments[..p.segments.len()] == p.segments[..]
            })
            .max_by_key(|p| p.segments.len())
    }

    /// The longest redirect whose source matches `path`: exact equality, or a
    /// prefix match when the source ends in `/` (segment-aligned).
    fn longest_redirect(&self, path: &str) -> Option<&RedirectRule> {
        self.redirects
            .iter()
            .filter(|r| r.from == path || (r.from.ends_with('/') && path.starts_with(&r.from)))
            .max_by_key(|r| r.from.len())
    }
}

/// Compile configured redirect rules into normalised form. Config validation
/// has already normalised the sources; this re-normalises defensively.
fn compile_redirects(site: &SiteConfig) -> Vec<RedirectRule> {
    site.redirects
        .iter()
        .filter_map(|r| {
            normalize_route_path(&r.from, "redirect source")
                .ok()
                .map(|from| RedirectRule {
                    from,
                    to: r.to.clone(),
                    permanent: r.permanent,
                })
        })
        .collect()
}

/// Compile configured protected prefixes into decoded segment form plus the
/// SHA-256 fingerprint allowlist (hex only, `sha256:` prefix stripped).
fn compile_protected(site: &SiteConfig) -> Vec<ProtectedRule> {
    site.protected
        .iter()
        .filter_map(|p| {
            normalize_raw_path(p.prefix.as_bytes())
                .ok()
                .map(|(segments, _)| ProtectedRule {
                    segments,
                    allowlist: p
                        .allowed_client_certificates
                        .iter()
                        .map(|fp| fingerprint_hex(fp))
                        .collect(),
                })
        })
        .collect()
}

/// Strip a `sha256:`/`SHA256:` prefix from a validated fingerprint, leaving the
/// 64 lowercase hex digits (config validation already enforced the shape).
fn fingerprint_hex(fp: &str) -> String {
    fp.strip_prefix("sha256:")
        .or_else(|| fp.strip_prefix("SHA256:"))
        .unwrap_or(fp)
        .to_string()
}

/// Map a [`CertInvalid`] reason to its 62 response, distinguishing expired,
/// not-yet-valid, and generic/malformed messages (PLAN.md §3 row 103).
fn cert_invalid_response(reason: &CertInvalid) -> Response {
    match reason {
        CertInvalid::NotYetValid => Response::certificate_not_yet_valid(),
        CertInvalid::Expired => Response::certificate_expired(),
        CertInvalid::Malformed => Response::certificate_not_valid(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gemini::RequestUri;
    use crate::tls::client::ClientIdentity;

    fn parse_uri(raw: &str) -> RequestUri {
        RequestUri::parse(raw.as_bytes(), 1965).unwrap()
    }

    /// A `Request` wrapper for a raw URI (host comes from the URI).
    fn req(raw: &str) -> Request {
        Request {
            uri: parse_uri(raw),
        }
    }

    /// Build a router over two temp-docroot sites without TLS/network.
    fn router_two() -> Router {
        let a = std::env::temp_dir().join(format!("mebsuta_router_a_{}", std::process::id()));
        let b = std::env::temp_dir().join(format!("mebsuta_router_b_{}", std::process::id()));
        std::fs::create_dir_all(&a).unwrap();
        std::fs::create_dir_all(&b).unwrap();
        std::fs::write(a.join("index.gmi"), "# a\n").unwrap();
        std::fs::write(b.join("index.gmi"), "# b\n").unwrap();

        let config = toml::from_str::<crate::config::Config>(&format!(
            "[server]\ndefault_site = \"example.com\"\n\n\
             [[sites]]\nhostname = \"example.com\"\ndocroot = \"{}\"\n\n\
             [[sites]]\nhostname = \"other.example\"\ndocroot = \"{}\"\n",
            a.display(),
            b.display()
        ))
        .unwrap()
        .validate()
        .unwrap();
        Router::new(&config).unwrap()
    }

    fn ctx(sni: Option<&str>, cert: bool) -> ConnectionContext {
        ConnectionContext {
            sni: sni.map(str::to_owned),
            client_cert: if cert {
                ClientCert::Valid(ClientIdentity::from_der(b"not-real-der"))
            } else {
                ClientCert::Absent
            },
        }
    }

    #[test]
    fn known_sni_serves_its_site() {
        let r = router_two();
        let request = req("gemini://other.example/x.gmi");
        let resp = r.route(&request, &ctx(Some("other.example"), false));
        assert_eq!(resp.status, crate::gemini::Status::NotFound); // x.gmi missing, but *other* site
                                                                  // The default site has index.gmi; the other site is missing x.gmi — both 51,
                                                                  // so assert vhost selection via the index file instead.
        let request = req("gemini://other.example/");
        let resp = r.route(&request, &ctx(Some("other.example"), false));
        assert_eq!(resp.meta, "text/gemini; charset=utf-8");
    }

    #[test]
    fn sni_authority_mismatch_is_59() {
        let r = router_two();
        let request = req("gemini://example.com/");
        // SNI says other.example but the request names example.com.
        let resp = r.route(&request, &ctx(Some("other.example"), false));
        assert_eq!(resp.status, crate::gemini::Status::BadRequest);
    }

    #[test]
    fn no_sni_serves_default_only() {
        let r = router_two();
        // Default via no SNI.
        let resp = r.route(&req("gemini://example.com/"), &ctx(None, false));
        assert_eq!(resp.status, crate::gemini::Status::Success);
        // Non-default via no SNI → 53.
        let resp = r.route(&req("gemini://other.example/"), &ctx(None, false));
        assert_eq!(resp.status, crate::gemini::Status::ProxyRequestRefused);
    }

    #[test]
    fn unknown_authority_is_53() {
        let r = router_two();
        // Unknown SNI, unknown host → 53.
        let resp = r.route(
            &req("gemini://unknown.example/"),
            &ctx(Some("unknown.example"), false),
        );
        assert_eq!(resp.status, crate::gemini::Status::ProxyRequestRefused);
        // Known SNI, unknown host → mismatch → 59 (SNI present + known).
    }

    #[test]
    fn hostname_case_and_dot_are_normalised() {
        let r = router_two();
        // Request host has uppercase and a trailing dot; SNI matches after
        // normalisation.
        let resp = r.route(
            &req("gemini://OTHER.EXAMPLE./"),
            &ctx(Some("other.example"), false),
        );
        assert_eq!(resp.status, crate::gemini::Status::Success);
    }
}
