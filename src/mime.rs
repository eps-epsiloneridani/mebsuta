//! Embedded media-type table and per-site overrides (PLAN.md §7.4).
//!
//! No `/etc/mime.types` is ever read. The built-in table maps a lowercase
//! filename extension to a media type; `.gmi`/`.gemini` (and the text types)
//! carry an explicit `charset=utf-8` parameter per P §Responses/§Success.
//! Unknown extensions fall back to the site `default_mime`
//! (`application/octet-stream` by default). Per-site `[[sites.mime]]`
//! overrides are embedded in the binary config and validated at startup.

use std::collections::HashMap;
use std::path::Path;

use crate::config::MimeOverrideConfig;

/// A validated media type (`type/subtype` with optional parameters).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MediaType(pub String);

impl std::fmt::Display for MediaType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// A media-type parse/validation error.
#[derive(Debug, Clone)]
pub struct MimeError(pub String);

impl std::fmt::Display for MimeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "invalid media type: {}", self.0)
    }
}

impl std::error::Error for MimeError {}

impl MediaType {
    /// Parse and validate a media type string. Accepts `type/subtype` with
    /// optional `; name=value` parameters. Rejects empty parts, control
    /// characters, and whitespace inside the type/subtype tokens.
    pub fn parse(s: &str) -> Result<MediaType, MimeError> {
        let s = s.trim();
        if s.is_empty() {
            return Err(MimeError("empty media type".to_string()));
        }
        // Split off the parameter list (validated loosely).
        let essence = match s.split_once(';') {
            Some((e, _)) => e.trim(),
            None => s,
        };
        let (ty, sub) = essence
            .split_once('/')
            .ok_or_else(|| MimeError("missing '/' separator".to_string()))?;
        if !is_token(ty) {
            return Err(MimeError(format!("invalid type token {ty:?}")));
        }
        if !is_token(sub) {
            return Err(MimeError(format!("invalid subtype token {sub:?}")));
        }
        if s.chars().any(|c| c.is_control()) {
            return Err(MimeError("contains a control character".to_string()));
        }
        Ok(MediaType(s.to_string()))
    }
}

/// An RFC 2045 token: 1*( ALPHA / DIGIT / `!#$%&'*+-.^_`|~` ).
fn is_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

/// The built-in extension → media-type table (PLAN.md §7.4). Text types carry
/// an explicit `charset=utf-8`; the rest are canonical binary/format types.
const BUILTIN: &[(&str, &str)] = &[
    ("gmi", "text/gemini; charset=utf-8"),
    ("gemini", "text/gemini; charset=utf-8"),
    ("txt", "text/plain; charset=utf-8"),
    ("md", "text/markdown; charset=utf-8"),
    ("markdown", "text/markdown; charset=utf-8"),
    ("html", "text/html; charset=utf-8"),
    ("htm", "text/html; charset=utf-8"),
    ("css", "text/css; charset=utf-8"),
    ("csv", "text/csv; charset=utf-8"),
    ("xml", "application/xml; charset=utf-8"),
    ("json", "application/json"),
    ("pdf", "application/pdf"),
    ("zip", "application/zip"),
    ("gz", "application/gzip"),
    ("gzip", "application/gzip"),
    ("tar", "application/x-tar"),
    ("wasm", "application/wasm"),
    ("jpg", "image/jpeg"),
    ("jpeg", "image/jpeg"),
    ("png", "image/png"),
    ("gif", "image/gif"),
    ("svg", "image/svg+xml"),
    ("webp", "image/webp"),
    ("avif", "image/avif"),
    ("ico", "image/x-icon"),
    ("mp3", "audio/mpeg"),
    ("ogg", "audio/ogg"),
    ("opus", "audio/opus"),
    ("flac", "audio/flac"),
    ("wav", "audio/wav"),
    ("mp4", "video/mp4"),
    ("webm", "video/webm"),
];

/// The built-in table plus validated per-site overrides.
#[derive(Debug, Default)]
pub struct MimeTable {
    /// lowercase extension → media type (overrides shadow built-ins).
    overrides: HashMap<String, String>,
}

impl MimeTable {
    /// Build a table from the configured per-site MIME overrides, validating
    /// each override's media type. Duplicate/normalised-extension conflicts are
    /// a validation error (PLAN.md §6.3).
    pub fn new(overrides: &[MimeOverrideConfig]) -> Result<Self, MimeError> {
        let mut table = MimeTable {
            overrides: HashMap::new(),
        };
        for o in overrides {
            let ext = o.extension.trim().to_ascii_lowercase();
            if ext.is_empty() || ext.starts_with('.') || ext.contains('/') {
                return Err(MimeError(format!(
                    "extension {ext:?} must be a bare ASCII suffix (no leading dot, no slash)"
                )));
            }
            let media = MediaType::parse(&o.media_type)?;
            if table.overrides.insert(ext.clone(), media.0).is_some() {
                return Err(MimeError(format!("duplicate MIME override for {ext:?}")));
            }
        }
        Ok(table)
    }

    /// The media type for a filename extension (lowercase), consulting
    /// overrides first, then the built-in table. `None` when unknown.
    pub fn for_extension(&self, ext: &str) -> Option<&str> {
        self.overrides.get(ext).map(String::as_str).or_else(|| {
            BUILTIN
                .iter()
                .find(|(e, _)| *e == ext)
                .map(|(_, mime)| *mime)
        })
    }

    /// The media type for a full path, falling back to `default` for an
    /// unknown or absent extension. The extension is ASCII-case-folded.
    pub fn for_path(&self, path: &Path, default: &str) -> String {
        match extension_lowercase(path) {
            Some(ext) => self.for_extension(&ext).unwrap_or(default).to_string(),
            None => default.to_string(),
        }
    }
}

/// The final filename extension, ASCII-lowercased, or `None` (e.g. `foo`,
/// `foo.`, no name). Unlike `Path::extension`, a leading-dot name like
/// `.gmi` still yields `gmi`.
pub fn extension_lowercase(path: &Path) -> Option<String> {
    let name = path.file_name()?.to_str()?;
    let dot = name.rfind('.')?;
    if dot + 1 >= name.len() {
        return None;
    }
    Some(name[dot + 1..].to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_table_is_valid() {
        for (ext, mime) in BUILTIN {
            assert!(
                MediaType::parse(mime).is_ok(),
                "built-in {ext} => {mime} must be a valid media type"
            );
        }
    }

    #[test]
    fn maps_gemini_extensions() {
        let t = MimeTable::new(&[]).unwrap();
        assert_eq!(t.for_extension("gmi"), Some("text/gemini; charset=utf-8"));
        assert_eq!(
            t.for_extension("gemini"),
            Some("text/gemini; charset=utf-8")
        );
        assert_eq!(t.for_extension("txt"), Some("text/plain; charset=utf-8"));
    }

    #[test]
    fn maps_binary_and_media_types() {
        let t = MimeTable::new(&[]).unwrap();
        assert_eq!(t.for_extension("png"), Some("image/png"));
        assert_eq!(t.for_extension("jpg"), Some("image/jpeg"));
        assert_eq!(t.for_extension("pdf"), Some("application/pdf"));
        assert_eq!(t.for_extension("mp3"), Some("audio/mpeg"));
        assert_eq!(t.for_extension("mp4"), Some("video/mp4"));
    }

    #[test]
    fn unknown_extension_is_none() {
        let t = MimeTable::new(&[]).unwrap();
        assert_eq!(t.for_extension("xyzzy"), None);
    }

    #[test]
    fn overrides_shadow_builtin() {
        let t = MimeTable::new(&[MimeOverrideConfig {
            extension: "md".to_string(),
            media_type: "text/x-custom".to_string(),
        }])
        .unwrap();
        assert_eq!(t.for_extension("md"), Some("text/x-custom"));
        assert_eq!(t.for_extension("txt"), Some("text/plain; charset=utf-8"));
    }

    #[test]
    fn rejects_invalid_override() {
        let t = MimeTable::new(&[MimeOverrideConfig {
            extension: "md".to_string(),
            media_type: "no-separator".to_string(),
        }]);
        assert!(t.is_err());
    }

    #[test]
    fn rejects_duplicate_override() {
        let overrides = [
            MimeOverrideConfig {
                extension: "MD".to_string(),
                media_type: "text/a".to_string(),
            },
            MimeOverrideConfig {
                extension: "md".to_string(),
                media_type: "text/b".to_string(),
            },
        ];
        assert!(MimeTable::new(&overrides).is_err());
    }

    #[test]
    fn for_path_applies_default() {
        let t = MimeTable::new(&[]).unwrap();
        let p = Path::new("a/b/c.unknown");
        assert_eq!(
            t.for_path(p, "application/octet-stream"),
            "application/octet-stream"
        );
        assert_eq!(
            t.for_path(Path::new("noext"), "application/octet-stream"),
            "application/octet-stream"
        );
    }

    #[test]
    fn extension_lowercase_cases() {
        assert_eq!(
            extension_lowercase(Path::new("foo.GMI")),
            Some("gmi".to_string())
        );
        assert_eq!(
            extension_lowercase(Path::new("foo.tar.gz")),
            Some("gz".to_string())
        );
        assert_eq!(extension_lowercase(Path::new("foo")), None);
        assert_eq!(
            extension_lowercase(Path::new(".gmi")),
            Some("gmi".to_string())
        );
        assert_eq!(extension_lowercase(Path::new("foo.")), None);
    }
}
