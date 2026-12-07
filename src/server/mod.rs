//! Listener, worker pool, queue, shutdown, atomic snapshot.
//!
//! Public surface (PLAN.md §8):
//! - `Server::bind(ValidatedConfig, config_path) -> io::Result<Server>`
//! - `Server::run(self) -> Result<(), ServerError>`
//!
//! Milestone 4 implements the full accept pipeline (PLAN.md §5/§7.1): bind
//! every configured listen address (dual-stack with `IPV6_V6ONLY`, a failed bind
//! is fatal and names the address), a bounded worker pool with a waiting queue,
//! immutable `Arc<Runtime>` snapshots swapped atomically on a validated SIGHUP
//! reload, and graceful SIGTERM/SIGINT drain.

use std::net::{SocketAddr, TcpListener};
use std::os::fd::FromRawFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use crate::config::{ServerConfig, ValidatedConfig};
use crate::logging::{self, Level, LogConfig};
use crate::router::Router;
use crate::tls::{TlsError, TlsManager};

use self::pool::{Job, Pool};
use self::rate::RateLimiter;

pub mod connection;
pub mod pool;
pub mod rate;

// --- Process-wide signal flags (set from async-signal-safe handlers) ---------

static SIGHUP_RECEIVED: AtomicBool = AtomicBool::new(false);
static SHUTDOWN_RECEIVED: AtomicBool = AtomicBool::new(false);
/// Set once SIGTERM/SIGINT is observed: accept threads stop serving normal
/// requests and answer 41 to newly accepted connections (PLAN.md §5).
static DRAINING: AtomicBool = AtomicBool::new(false);
/// The drain grace deadline (unix millis); accept threads keep serving 41 until
/// it passes, then exit.
static DRAIN_DEADLINE_MS: AtomicU64 = AtomicU64::new(0);

/// The graceful-drain window (PLAN.md §5: "allow in-flight responses until 15 s
/// grace, then exit").
const DRAIN_GRACE_MS: u64 = 15_000;

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

extern "C" fn on_sighup(_sig: libc::c_int) {
    SIGHUP_RECEIVED.store(true, Ordering::SeqCst);
}

extern "C" fn on_shutdown(_sig: libc::c_int) {
    SHUTDOWN_RECEIVED.store(true, Ordering::SeqCst);
}

fn install_signal_handlers() {
    unsafe {
        // Coerce to a function pointer before casting to `sighandler_t` (an
        // integer type in the libc crate) — avoids the fn-item-to-integer cast.
        let sighup: extern "C" fn(libc::c_int) = on_sighup;
        let shutdown: extern "C" fn(libc::c_int) = on_shutdown;
        libc::signal(libc::SIGHUP, sighup as libc::sighandler_t);
        libc::signal(libc::SIGTERM, shutdown as libc::sighandler_t);
        libc::signal(libc::SIGINT, shutdown as libc::sighandler_t);
    }
}

/// A server bind/run error.
#[derive(Debug)]
pub enum ServerError {
    Io(std::io::Error),
    Tls(TlsError),
    Config(String),
    Router(crate::router::RouterError),
}

impl std::fmt::Display for ServerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ServerError::Io(e) => write!(f, "server I/O error: {e}"),
            ServerError::Tls(e) => write!(f, "{e}"),
            ServerError::Config(msg) => write!(f, "server configuration error: {msg}"),
            ServerError::Router(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for ServerError {}

impl From<std::io::Error> for ServerError {
    fn from(e: std::io::Error) -> Self {
        ServerError::Io(e)
    }
}

impl From<TlsError> for ServerError {
    fn from(e: TlsError) -> Self {
        ServerError::Tls(e)
    }
}

/// The immutable per-process runtime snapshot: TLS manager, router, server
/// settings, and the rate limiter. Replaced atomically on a validated reload;
/// each accepted connection clones the current snapshot (PLAN.md §7.1).
pub struct Runtime {
    pub tls: Arc<TlsManager>,
    pub router: Arc<Router>,
    pub server: ServerConfig,
    pub rate_limiter: Arc<RateLimiter>,
}

impl Runtime {
    /// Build a runtime snapshot from a validated config: per-vhost TLS
    /// identities (minting certs for new hostnames on demand), compiled router,
    /// and the per-IP rate limiter.
    pub fn build(config: &ValidatedConfig) -> Result<Arc<Runtime>, ServerError> {
        let tls = Arc::new(TlsManager::new(config)?);
        let router = Arc::new(Router::new(config).map_err(ServerError::Router)?);
        let rate_limiter = Arc::new(RateLimiter::new(
            config.server.rate_limit_per_ip_per_minute,
            config.server.rate_limit_burst,
            config.server.rate_limit_max_entries as usize,
        ));
        Ok(Arc::new(Runtime {
            tls,
            router,
            server: config.server.clone(),
            rate_limiter,
        }))
    }
}

/// A configured server instance: the bound listeners, the current runtime
/// snapshot (swappable), and the reload inputs.
pub struct Server {
    listeners: Vec<(SocketAddr, TcpListener)>,
    runtime: Arc<RwLock<Arc<Runtime>>>,
    config_path: PathBuf,
    original_listen: Vec<String>,
    workers: usize,
    waiting: usize,
}

impl Server {
    /// Build the runtime (failing loudly on corrupt certs or an invalid
    /// docroot), then bind every configured listen address. Each address binds
    /// independently and a failed bind is FATAL — the error names the address,
    /// with no silent skipping (milestone-4 dual-stack fix).
    pub fn bind(config: &ValidatedConfig, config_path: &Path) -> Result<Server, ServerError> {
        let runtime = Runtime::build(config)?;

        let mut listeners = Vec::with_capacity(config.server.listen.len());
        for addr in &config.server.listen {
            let socket_addr: SocketAddr = addr
                .parse()
                .map_err(|_| ServerError::Config(format!("invalid listen address {addr:?}")))?;
            let listener = bind_listener(&socket_addr).map_err(|e| {
                ServerError::Config(format!("cannot bind listen address {addr}: {e}"))
            })?;
            listeners.push((socket_addr, listener));
        }

        let workers = config
            .server
            .workers
            .unwrap_or_else(crate::config::default_workers);
        let waiting = config.server.max_waiting.unwrap_or(4 * workers);

        Ok(Server {
            listeners,
            runtime: Arc::new(RwLock::new(runtime)),
            config_path: config_path.to_path_buf(),
            original_listen: config.server.listen.clone(),
            workers,
            waiting,
        })
    }

    /// The bound listen addresses (for startup logs and tests).
    pub fn listener_addrs(&self) -> Vec<SocketAddr> {
        self.listeners.iter().map(|(a, _)| *a).collect()
    }

    /// The current runtime snapshot (for tests).
    pub fn snapshot(&self) -> Arc<Runtime> {
        self.runtime.read().unwrap().clone()
    }

    /// Run the server: install signal handlers, spawn one accept thread per
    /// listener feeding the bounded pool, and loop until SIGTERM/SIGINT. SIGHUP
    /// triggers an all-or-nothing reload; a bad reload keeps the old snapshot.
    pub fn run(self) -> Result<(), ServerError> {
        install_signal_handlers();

        // Initialise structured logging from the initial config snapshot
        // (level/log_client_ip; fixed for the process lifetime — a reload does
        // not change them).
        {
            let rt = self.runtime.read().unwrap();
            logging::init(LogConfig {
                level: Level::parse(&rt.server.log_level),
                log_client_ip: rt.server.log_client_ip,
            });
        }

        let addrs: Vec<String> = self.listeners.iter().map(|(a, _)| a.to_string()).collect();
        let site_count = self.runtime.read().unwrap().router.hostnames().len();
        logging::startup(&addrs, site_count, self.workers, self.waiting);

        let pool = Pool::new(self.workers, self.waiting);
        let mut accept_handles = Vec::with_capacity(self.listeners.len());

        for (_addr, listener) in &self.listeners {
            let listener = listener.try_clone()?;
            let sender = pool.sender();
            let runtime_slot = Arc::clone(&self.runtime);
            let handle = std::thread::Builder::new()
                .name("mebsuta-accept".to_string())
                .spawn(move || accept_loop(listener, sender, runtime_slot))
                .map_err(|e| ServerError::Io(std::io::Error::other(e.to_string())))?;
            accept_handles.push(handle);
        }

        // Main loop: poll signal flags (async-signal-safe atomics set by the
        // handlers above). SIGHUP reloads; SIGTERM/SIGINT initiate drain.
        while !SHUTDOWN_RECEIVED.load(Ordering::SeqCst) {
            if SIGHUP_RECEIVED.swap(false, Ordering::SeqCst) {
                self.reload();
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }

        // Graceful drain (PLAN.md §5): stop serving normal requests, answer 41
        // to newly accepted connections for the grace window, then wait for
        // in-flight work and exit. systemd's TimeoutStopSec is the outer guard.
        // The deadline is stored *before* DRAINING so an accept thread can never
        // observe DRAINING with a stale zero deadline and exit early.
        DRAIN_DEADLINE_MS.store(now_ms() + DRAIN_GRACE_MS, Ordering::SeqCst);
        DRAINING.store(true, Ordering::SeqCst);
        logging::draining();
        for handle in accept_handles {
            let _ = handle.join();
        }
        pool.drain();
        logging::shutdown();
        Ok(())
    }

    /// All-or-nothing reload: re-read and validate the config, reject listen
    /// changes ("restart required"), build a fresh runtime, and swap it in
    /// atomically. On any failure the previous runtime stays live and the error
    /// is logged (never crash on a bad reload — PLAN.md §6.3/§9.2).
    fn reload(&self) {
        match self.load_and_build() {
            Ok(runtime) => {
                let site_count = runtime.router.hostnames().len();
                let hosts = runtime.router.hostnames().join(", ");
                *self.runtime.write().unwrap() = runtime;
                logging::reload_ok(site_count, &hosts);
            }
            Err(e) => {
                logging::reload_failed(&e);
            }
        }
    }

    fn load_and_build(&self) -> Result<Arc<Runtime>, String> {
        let config = crate::config::Config::load(&self.config_path).map_err(|e| e.to_string())?;
        let validated = config
            .validate()
            .map_err(|errors| format!("validation failed: {errors:?}"))?;
        if validated.server.listen != self.original_listen {
            return Err(
                "listen address change requires a restart (SIGHUP cannot rebind)".to_string(),
            );
        }
        Runtime::build(&validated).map_err(|e| e.to_string())
    }
}

/// The accept loop for one listener: accept connections, snapshot the current
/// runtime, and submit to the bounded pool. When the queue is full the
/// connection is dropped (backpressure via the TCP backlog, PLAN.md §5). During
/// a graceful drain, newly accepted connections are answered 41 (server
/// unavailable) instead of served.
fn accept_loop(
    listener: TcpListener,
    sender: std::sync::mpsc::SyncSender<Job>,
    runtime_slot: Arc<RwLock<Arc<Runtime>>>,
) {
    let _ = listener.set_nonblocking(true);
    loop {
        // Exit only once the drain grace has elapsed; until then keep accepting
        // (normally, or serving 41 during a drain). `DRAINING` is the gate — not
        // `SHUTDOWN_RECEIVED` — because the deadline is set atomically with it.
        if DRAINING.load(Ordering::SeqCst) && now_ms() >= DRAIN_DEADLINE_MS.load(Ordering::SeqCst) {
            break;
        }
        match listener.accept() {
            Ok((stream, _)) => {
                let _ = stream.set_nodelay(true);
                let runtime = runtime_slot.read().unwrap().clone();
                if DRAINING.load(Ordering::SeqCst) {
                    let job: Job = Box::new(move || connection::serve_unavailable(runtime, stream));
                    // Bounded: a saturated pool still applies backpressure.
                    let _ = sender.try_send(job);
                } else {
                    let job: Job = Box::new(move || connection::serve(runtime, stream));
                    if sender.try_send(job).is_err() {
                        // Waiting queue full: drop the connection and let the TCP
                        // backlog apply backpressure. Never block the accept loop.
                    }
                }
            }
            Err(_) => {
                // WouldBlock (no pending connection) or a transient error; yield
                // briefly and re-check the shutdown flag.
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        }
    }
}

/// Bind a listener for `addr`, setting `SO_REUSEADDR` and (for IPv6)
/// `IPV6_V6ONLY=1` before bind so a `[::]:P` socket can coexist with a
/// `0.0.0.0:P` socket (Linux `bindv6only=0` otherwise makes the second bind
/// fail with EADDRINUSE). Returns the bound `TcpListener`.
fn bind_listener(addr: &SocketAddr) -> std::io::Result<TcpListener> {
    let is_v6 = addr.is_ipv6();
    let domain = if is_v6 { libc::AF_INET6 } else { libc::AF_INET };

    let fd = unsafe { libc::socket(domain, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }

    let one: libc::c_int = 1;
    // SO_REUSEADDR: allow quick restart without TIME_WAIT bind failures.
    unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_REUSEADDR,
            &one as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }
    if is_v6 {
        // The dual-stack fix: a v6 socket must bind its own family only.
        unsafe {
            libc::setsockopt(
                fd,
                libc::IPPROTO_IPV6,
                libc::IPV6_V6ONLY,
                &one as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
    }

    let bind_rc = unsafe {
        match addr {
            SocketAddr::V4(v4) => {
                let sa = libc::sockaddr_in {
                    sin_family: libc::AF_INET as libc::sa_family_t,
                    sin_port: v4.port().to_be(),
                    sin_addr: libc::in_addr {
                        // `s_addr` must hold the 4 address octets in network
                        // byte order in memory; `from_ne_bytes` places the
                        // octets verbatim regardless of host endianness.
                        s_addr: u32::from_ne_bytes(v4.ip().octets()),
                    },
                    sin_zero: [0; 8],
                };
                libc::bind(
                    fd,
                    &sa as *const _ as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                )
            }
            SocketAddr::V6(v6) => {
                let sa = libc::sockaddr_in6 {
                    sin6_family: libc::AF_INET6 as libc::sa_family_t,
                    sin6_port: v6.port().to_be(),
                    sin6_flowinfo: 0,
                    sin6_addr: libc::in6_addr {
                        s6_addr: v6.ip().octets(),
                    },
                    sin6_scope_id: 0,
                };
                libc::bind(
                    fd,
                    &sa as *const _ as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                )
            }
        }
    };
    if bind_rc < 0 {
        let e = std::io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(e);
    }

    if unsafe { libc::listen(fd, 128) } < 0 {
        let e = std::io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(e);
    }

    Ok(unsafe { TcpListener::from_raw_fd(fd) })
}
