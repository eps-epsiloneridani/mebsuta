//! Confined FD resolution, index/redirect logic, and body streaming decisions
//! (PLAN.md §7.3/§7.4).
//!
//! The docroot is canonicalised and opened as a directory capability at
//! construction. Requests are resolved with a dirfd-relative, `O_NOFOLLOW`
//! component walk when `follow_symlinks = false` (race-resistant: no symlink
//! can be traversed at all), or with canonicalise-plus-component-prefix-check
//! when `follow_symlinks = true` (symlinks allowed but confined to the
//! docroot). The prefix check uses `Path::starts_with`, which is
//! component-aware, never a string-prefix comparison.
//!
//! Status selection is factored into pure functions so the mapping is unit
//! testable without I/O.

use std::collections::HashSet;
use std::ffi::CString;
use std::fs::File;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::{Path, PathBuf};

use crate::config::SiteConfig;
use crate::gemini::{
    encode_segments, format_normalized_path, normalize_raw_path, RequestUri, Response,
};
use crate::mime::MimeTable;

/// A static-file-handler construction error.
#[derive(Debug, Clone)]
pub struct StaticFilesError(pub String);

impl std::fmt::Display for StaticFilesError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "static file handler error: {}", self.0)
    }
}

impl std::error::Error for StaticFilesError {}

/// A single confined filesystem observation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FsKind {
    /// A regular file, opened and ready to stream.
    RegularFile,
    /// A directory.
    Directory,
    /// The path does not exist.
    Missing,
    /// A symlink (when disabled), a non-regular file, a permission failure, or
    /// a symlink that escapes the docroot. Never reveal which (→ 51).
    Disallowed,
    /// An unexpected I/O error (→ 40).
    Transient,
}

/// A pure status decision for a resolved request path (no I/O here).
#[derive(Debug, PartialEq, Eq)]
pub enum Selected {
    /// Serve a regular file whose name is `name` (last segment or index file).
    ServeFile { name: String },
    /// 31 redirect: append a trailing slash to the directory path.
    RedirectSlash { location: String },
    /// 51 not found.
    NotFound,
    /// 52 gone.
    Gone,
    /// 40 temporary failure.
    TemporaryFailure,
}

/// A single-vhost static file handler bound to one canonicalised docroot.
pub struct StaticFiles {
    docroot: PathBuf,
    root: File,
    index_files: Vec<String>,
    serve_hidden: bool,
    follow_symlinks: bool,
    default_mime: String,
    gone: HashSet<String>,
    mime: MimeTable,
}

/// A confined lookup result: the filesystem kind plus an opened file for the
/// regular-file/directory cases.
struct Lookup {
    kind: FsKind,
    file: Option<File>,
}

impl StaticFiles {
    /// Canonicalise the site docroot, open it as a directory capability, and
    /// build the MIME table / gone set / validated index list. Fails loudly if
    /// the docroot is missing, not a directory, or not canonicalisable, or if
    /// an index filename or MIME override is invalid.
    pub fn open(site: &SiteConfig) -> Result<StaticFiles, StaticFilesError> {
        let docroot = std::fs::canonicalize(&site.docroot)
            .map_err(|e| StaticFilesError(format!("docroot {}: {e}", site.docroot.display())))?;
        if !docroot.is_dir() {
            return Err(StaticFilesError(format!(
                "docroot {} is not a directory",
                docroot.display()
            )));
        }
        let root = File::open(&docroot).map_err(|e| {
            StaticFilesError(format!("cannot open docroot {}: {e}", docroot.display()))
        })?;

        for index in &site.index_files {
            validate_index_name(index)?;
        }

        let mime = MimeTable::new(&site.mime).map_err(|e| StaticFilesError(e.to_string()))?;

        let mut gone = HashSet::new();
        for g in &site.gone {
            let (segments, trailing_slash) = normalize_raw_path(g.as_bytes())
                .map_err(|e| StaticFilesError(format!("invalid gone path {g:?}: {e:?}")))?;
            gone.insert(format_normalized_path(&segments, trailing_slash));
        }

        Ok(StaticFiles {
            docroot,
            root,
            index_files: site.index_files.clone(),
            serve_hidden: site.serve_hidden,
            follow_symlinks: site.follow_symlinks,
            default_mime: site.default_mime.clone(),
            gone,
            mime,
        })
    }

    /// The canonicalised docroot path (for tests and logging).
    pub fn docroot(&self) -> &Path {
        &self.docroot
    }

    /// Pure: is this normalised request path explicitly gone? (→ 52)
    pub fn is_gone(&self, normalized_path: &str) -> bool {
        self.gone.contains(normalized_path)
    }

    /// Pure: does this request path touch a hidden component while hidden
    /// files are disabled? (→ 51)
    pub fn is_hidden(&self, segments: &[String]) -> bool {
        !self.serve_hidden && segments.iter().any(|s| s.starts_with('.'))
    }

    /// Pure: map a primary filesystem observation (plus trailing-slash flag and
    /// an optional index outcome) to a concrete selection. No I/O here.
    pub fn decide_status(
        segments: &[String],
        trailing_slash: bool,
        primary: FsKind,
        index: Option<(String, FsKind)>,
    ) -> Selected {
        match primary {
            FsKind::RegularFile => Selected::ServeFile {
                name: segments.last().cloned().unwrap_or_default(),
            },
            FsKind::Directory => {
                if trailing_slash {
                    match index {
                        Some((name, FsKind::RegularFile)) => Selected::ServeFile { name },
                        Some((_, FsKind::Transient)) => Selected::TemporaryFailure,
                        Some((_, _)) | None => Selected::NotFound,
                    }
                } else {
                    Selected::RedirectSlash {
                        location: format!("{}/", encode_segments(segments)),
                    }
                }
            }
            FsKind::Missing | FsKind::Disallowed => Selected::NotFound,
            FsKind::Transient => Selected::TemporaryFailure,
        }
    }

    /// Resolve and serve one request URI into a response. The response body
    /// carries the already-open file (no re-open, no TOCTOU) when successful.
    pub fn handle(&self, uri: &RequestUri) -> Response {
        if self.is_gone(&uri.normalized_path()) {
            return Response::gone();
        }
        if self.is_hidden(&uri.segments) {
            return Response::not_found();
        }

        let primary = self.resolve(&uri.segments);

        let mut chosen: Option<(String, File)> = None;
        match primary.kind {
            FsKind::RegularFile => {
                let name = uri.segments.last().cloned().unwrap_or_default();
                chosen = primary.file.map(|f| (name, f));
            }
            FsKind::Directory => {
                if uri.trailing_slash {
                    for index in &self.index_files {
                        let mut segs = uri.segments.clone();
                        segs.push(index.clone());
                        let lk = self.resolve(&segs);
                        match lk.kind {
                            FsKind::RegularFile => {
                                chosen = lk.file.map(|f| (index.clone(), f));
                                break;
                            }
                            FsKind::Missing => continue,
                            FsKind::Transient => return Response::temporary_failure(),
                            _ => return Response::not_found(),
                        }
                    }
                } else {
                    let location = format!("{}/", encode_segments(&uri.segments));
                    return Response::redirect(true, location);
                }
            }
            FsKind::Missing | FsKind::Disallowed => return Response::not_found(),
            FsKind::Transient => return Response::temporary_failure(),
        }

        let (name, file) = match chosen {
            Some(pair) => pair,
            None => return Response::not_found(),
        };
        let mime = self.mime.for_path(Path::new(&name), &self.default_mime);
        Response::success(mime)
            .with_file(file)
            .unwrap_or_else(|_| Response::temporary_failure())
    }

    /// Confined-open `segments` relative to the docroot and classify the result.
    fn resolve(&self, segments: &[String]) -> Lookup {
        if self.follow_symlinks {
            self.resolve_follow(segments)
        } else {
            self.resolve_no_follow(segments)
        }
    }

    /// `follow_symlinks = false`: per-component `openat` walk with `O_NOFOLLOW`
    /// and `O_DIRECTORY` on intermediates, `O_NONBLOCK` on the final component
    /// (so a FIFO/device can never block the worker), ending in `fstat`.
    fn resolve_no_follow(&self, segments: &[String]) -> Lookup {
        let mut dir: Option<OwnedFd> = None;
        let last = segments.len().saturating_sub(1);

        for (i, seg) in segments.iter().enumerate() {
            let parent = dir
                .as_ref()
                .map(AsRawFd::as_raw_fd)
                .unwrap_or(self.root.as_raw_fd());
            let is_last = i == last;
            let flags = libc::O_RDONLY
                | libc::O_CLOEXEC
                | libc::O_NOFOLLOW
                | if is_last {
                    libc::O_NONBLOCK
                } else {
                    libc::O_DIRECTORY
                };

            match open_component(parent, seg, flags) {
                Ok(fd) => {
                    if is_last {
                        return self.classify(File::from(fd));
                    }
                    dir = Some(fd);
                }
                Err(e) => return Lookup::from_error(e),
            }
        }

        // Empty path: the docroot itself.
        match self.root.try_clone() {
            Ok(f) => Lookup {
                kind: FsKind::Directory,
                file: Some(f),
            },
            Err(_) => Lookup::transient(),
        }
    }

    /// `follow_symlinks = true`: canonicalise (which follows symlinks), require
    /// the result to be beneath the canonical docroot (component-aware), then
    /// open. NOTE: not race-free between canonicalise and open; the full
    /// `openat2(RESOLVE_BENEATH)` hardening lands in milestone 5 (PLAN.md §7.3).
    fn resolve_follow(&self, segments: &[String]) -> Lookup {
        let candidate = self.docroot.join(join_segments(segments));
        let canonical = match std::fs::canonicalize(&candidate) {
            Ok(c) => c,
            Err(e) => return Lookup::from_error(e),
        };
        if !canonical.starts_with(&self.docroot) {
            return Lookup {
                kind: FsKind::Disallowed,
                file: None,
            };
        }
        match File::open(&canonical) {
            Ok(file) => self.classify(file),
            Err(e) => Lookup::from_error(e),
        }
    }

    /// `fstat` an opened FD and classify it as a regular file, directory, or
    /// disallowed (FIFO, socket, device, etc.).
    fn classify(&self, file: File) -> Lookup {
        let meta = match file.metadata() {
            Ok(m) => m,
            Err(_) => return Lookup::transient(),
        };
        let ft = meta.file_type();
        let kind = if ft.is_file() {
            FsKind::RegularFile
        } else if ft.is_dir() {
            FsKind::Directory
        } else {
            FsKind::Disallowed
        };
        Lookup {
            kind,
            file: Some(file),
        }
    }
}

impl Lookup {
    fn transient() -> Lookup {
        Lookup {
            kind: FsKind::Transient,
            file: None,
        }
    }

    /// Map an `open`/`canonicalize` error to a kind, revealing nothing about
    /// the filesystem. `ENOENT`/`ENOTDIR` → missing, symlink/permission →
    /// disallowed, anything else → transient (40).
    fn from_error(e: std::io::Error) -> Lookup {
        let kind = match e.raw_os_error() {
            // Missing (51): no such file, a non-directory component, or a name
            // longer than the filesystem allows (such a file can never exist).
            Some(libc::ENOENT) | Some(libc::ENOTDIR) | Some(libc::ENAMETOOLONG) => FsKind::Missing,
            // Disallowed (51): symlink (no-follow), permission, or link-loop.
            Some(libc::ELOOP) | Some(libc::EACCES) | Some(libc::EPERM) | Some(libc::EMLINK) => {
                FsKind::Disallowed
            }
            _ => FsKind::Transient,
        };
        Lookup { kind, file: None }
    }
}

/// `openat(parent_fd, name, flags)` for a single path component (no slashes).
fn open_component(parent: RawFd, name: &str, flags: libc::c_int) -> std::io::Result<OwnedFd> {
    let cname = CString::new(name).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL in path component")
    })?;
    let fd = unsafe { libc::openat(parent, cname.as_ptr(), flags) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn join_segments(segments: &[String]) -> PathBuf {
    let mut p = PathBuf::new();
    for s in segments {
        p.push(s);
    }
    p
}

fn validate_index_name(name: &str) -> Result<(), StaticFilesError> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.contains('\0')
    {
        return Err(StaticFilesError(format!(
            "index filename {name:?} must be a single, non-empty, relative file name"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmpdir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("mebsuta_fs_{label}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn site(docroot: &Path) -> SiteConfig {
        SiteConfig {
            hostname: "example.com".to_string(),
            docroot: docroot.to_path_buf(),
            index_files: vec!["index.gmi".to_string(), "index.gemini".to_string()],
            serve_hidden: false,
            follow_symlinks: false,
            default_mime: "application/octet-stream".to_string(),
            gone: vec![],
            tls: Default::default(),
            redirects: vec![],
            protected: vec![],
            mime: vec![],
        }
    }

    fn uri_from(path: &str) -> RequestUri {
        crate::gemini::RequestUri::parse(format!("gemini://example.com{path}").as_bytes(), 1965)
            .unwrap()
    }

    #[test]
    fn serves_regular_file() {
        let dir = tmpdir("regular");
        std::fs::write(dir.join("hello.gmi"), "# Hello\n").unwrap();
        let h = StaticFiles::open(&site(&dir)).unwrap();

        let resp = h.handle(&uri_from("/hello.gmi"));
        assert_eq!(resp.status, crate::gemini::Status::Success);
        assert_eq!(resp.meta, "text/gemini; charset=utf-8");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn serves_index_for_directory_with_slash() {
        let dir = tmpdir("index");
        std::fs::write(dir.join("index.gmi"), "# Index\n").unwrap();
        let h = StaticFiles::open(&site(&dir)).unwrap();

        assert_eq!(
            h.handle(&uri_from("/")).status,
            crate::gemini::Status::Success
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn second_index_is_tried() {
        let dir = tmpdir("index2");
        std::fs::write(dir.join("index.gemini"), "# Second\n").unwrap();
        let h = StaticFiles::open(&site(&dir)).unwrap();

        let resp = h.handle(&uri_from("/"));
        assert_eq!(resp.status, crate::gemini::Status::Success);
        assert_eq!(resp.meta, "text/gemini; charset=utf-8");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn directory_without_slash_redirects() {
        let dir = tmpdir("redirect");
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        let h = StaticFiles::open(&site(&dir)).unwrap();

        let resp = h.handle(&uri_from("/sub"));
        assert_eq!(resp.status, crate::gemini::Status::RedirectPermanent);
        assert_eq!(resp.meta, "/sub/");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_file_is_not_found() {
        let dir = tmpdir("missing");
        let h = StaticFiles::open(&site(&dir)).unwrap();
        assert_eq!(
            h.handle(&uri_from("/nope.gmi")).status,
            crate::gemini::Status::NotFound
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn directory_without_index_is_not_found() {
        let dir = tmpdir("noindex");
        std::fs::create_dir_all(dir.join("empty")).unwrap();
        let h = StaticFiles::open(&site(&dir)).unwrap();
        assert_eq!(
            h.handle(&uri_from("/empty/")).status,
            crate::gemini::Status::NotFound
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn hidden_file_denied_by_default() {
        let dir = tmpdir("hidden");
        std::fs::write(dir.join(".secret"), "x").unwrap();
        let h = StaticFiles::open(&site(&dir)).unwrap();
        assert_eq!(
            h.handle(&uri_from("/.secret")).status,
            crate::gemini::Status::NotFound
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn hidden_file_served_when_enabled() {
        let dir = tmpdir("hidden_on");
        std::fs::write(dir.join(".secret.gmi"), "# s\n").unwrap();
        let mut s = site(&dir);
        s.serve_hidden = true;
        let h = StaticFiles::open(&s).unwrap();
        assert_eq!(
            h.handle(&uri_from("/.secret.gmi")).status,
            crate::gemini::Status::Success
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn symlink_rejected_when_disabled() {
        let dir = tmpdir("symlink_off");
        std::fs::write(dir.join("target.gmi"), "# t\n").unwrap();
        std::os::unix::fs::symlink("target.gmi", dir.join("link.gmi")).unwrap();
        let h = StaticFiles::open(&site(&dir)).unwrap();
        assert_eq!(
            h.handle(&uri_from("/link.gmi")).status,
            crate::gemini::Status::NotFound
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn symlink_inside_allowed_when_enabled() {
        let dir = tmpdir("symlink_in");
        std::fs::write(dir.join("target.gmi"), "# t\n").unwrap();
        std::os::unix::fs::symlink("target.gmi", dir.join("link.gmi")).unwrap();
        let mut s = site(&dir);
        s.follow_symlinks = true;
        let h = StaticFiles::open(&s).unwrap();
        assert_eq!(
            h.handle(&uri_from("/link.gmi")).status,
            crate::gemini::Status::Success
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn symlink_escape_denied_even_when_enabled() {
        let dir = tmpdir("symlink_out");
        let outside = tmpdir("symlink_out_outer");
        std::fs::write(outside.join("secret.gmi"), "# secret\n").unwrap();
        std::os::unix::fs::symlink(&outside, dir.join("escape")).unwrap();
        let mut s = site(&dir);
        s.follow_symlinks = true;
        let h = StaticFiles::open(&s).unwrap();
        assert_eq!(
            h.handle(&uri_from("/escape/secret.gmi")).status,
            crate::gemini::Status::NotFound
        );
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&outside);
    }

    #[test]
    fn fifo_is_disallowed() {
        let dir = tmpdir("fifo");
        let path = dir.join("pipe");
        let rc = unsafe {
            libc::mkfifo(
                std::ffi::CString::new(path.to_str().unwrap())
                    .unwrap()
                    .as_ptr(),
                0o644,
            )
        };
        assert_eq!(rc, 0, "mkfifo should succeed");
        let h = StaticFiles::open(&site(&dir)).unwrap();
        assert_eq!(
            h.handle(&uri_from("/pipe")).status,
            crate::gemini::Status::NotFound
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn gone_path_returns_52() {
        let dir = tmpdir("gone");
        std::fs::write(dir.join("obsolete"), "x").unwrap();
        let mut s = site(&dir);
        s.gone = vec!["/obsolete".to_string()];
        let h = StaticFiles::open(&s).unwrap();
        assert_eq!(
            h.handle(&uri_from("/obsolete")).status,
            crate::gemini::Status::Gone
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn decide_status_is_pure_and_correct() {
        let seg = vec!["sub".to_string()];

        // Regular file → serve.
        assert_eq!(
            StaticFiles::decide_status(&seg, false, FsKind::RegularFile, None),
            Selected::ServeFile {
                name: "sub".to_string()
            }
        );
        // Directory without slash → redirect.
        assert_eq!(
            StaticFiles::decide_status(&seg, false, FsKind::Directory, None),
            Selected::RedirectSlash {
                location: "/sub/".to_string()
            }
        );
        // Directory with slash, no index → not found.
        assert_eq!(
            StaticFiles::decide_status(&seg, true, FsKind::Directory, None),
            Selected::NotFound
        );
        // Directory with slash, index file → serve index.
        assert_eq!(
            StaticFiles::decide_status(
                &seg,
                true,
                FsKind::Directory,
                Some(("index.gmi".to_string(), FsKind::RegularFile))
            ),
            Selected::ServeFile {
                name: "index.gmi".to_string()
            }
        );
        // Missing → not found.
        assert_eq!(
            StaticFiles::decide_status(&seg, false, FsKind::Missing, None),
            Selected::NotFound
        );
        // Disallowed → not found.
        assert_eq!(
            StaticFiles::decide_status(&seg, false, FsKind::Disallowed, None),
            Selected::NotFound
        );
        // Transient → temporary failure.
        assert_eq!(
            StaticFiles::decide_status(&seg, false, FsKind::Transient, None),
            Selected::TemporaryFailure
        );
    }
}
