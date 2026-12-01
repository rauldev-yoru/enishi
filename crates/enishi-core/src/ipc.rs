//! Local IPC between the CLI and the daemon: a unix socket (0600) or a named pipe.
//! One [`IpcRequest`] frame in, one [`IpcResponse`] frame out per connection.

use std::time::Duration;

use anyhow::Result;
use enishi_proto::ipc::{IpcRequest, IpcResponse};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::{paths::Paths, wire};

/// Bound on a whole CLI request, so a wedged daemon never hangs the caller.
pub const CLIENT_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug)]
pub enum ClientError {
    /// No daemon is listening on this instance's IPC endpoint.
    DaemonDown(String),
    Other(anyhow::Error),
}

impl std::fmt::Display for ClientError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ClientError::DaemonDown(m) => write!(f, "daemon not running ({m})"),
            ClientError::Other(e) => write!(f, "{e:#}"),
        }
    }
}

impl std::error::Error for ClientError {}

/// Connect to the local daemon (for streaming requests such as exec).
pub async fn connect(paths: &Paths) -> Result<ClientStream, ClientError> {
    sys::connect(paths)
        .await
        .map_err(|e| ClientError::DaemonDown(format!("{}: {e}", paths.ipc_display())))
}

/// Start a streaming session (`Exec` / `Run`): returns the connection once the daemon
/// answered [`IpcResponse::ExecStarted`]; `ExecFrame`s follow on it. Errors carry the
/// `enishi_proto::exit` code to report. Keep the connection open until the session ends:
/// closing it tells the daemon the caller is gone (the remote process is killed).
pub async fn open_session(paths: &Paths, req: &IpcRequest) -> Result<ClientStream, (i32, String)> {
    use enishi_proto::exit;
    let mut stream = connect(paths)
        .await
        .map_err(|e| (exit::DAEMON_DOWN, e.to_string()))?;
    let pre = preamble(paths, req, false);
    let exchange = async {
        if let Some(p) = &pre {
            wire::write_frame(&mut stream, p).await?;
        }
        wire::write_frame(&mut stream, req).await?;
        wire::read_frame::<_, IpcResponse>(&mut stream).await
    };
    let resp = tokio::time::timeout(CLIENT_TIMEOUT, exchange)
        .await
        .map_err(|_| {
            (
                exit::DAEMON_DOWN,
                format!("daemon did not answer within {CLIENT_TIMEOUT:?}"),
            )
        })?
        .map_err(|e| (exit::DAEMON_DOWN, format!("daemon connection lost: {e:#}")))?;
    match resp {
        IpcResponse::ExecStarted => Ok(stream),
        IpcResponse::Error { code, message } => Err((code, message)),
        other => Err((exit::DAEMON_DOWN, format!("unexpected reply {other:?}"))),
    }
}

/// [`open_session`] for a resumable session (`SessionKind::Resumable`, design D18),
/// falling back to `legacy` when the daemon predates 0.1.2 (it drops the connection on
/// the unknown header).
pub async fn open_session_or(
    paths: &Paths,
    req: &IpcRequest,
    legacy: &IpcRequest,
) -> Result<ClientStream, (i32, String)> {
    match open_session(paths, req).await {
        Err((code, m))
            if code == enishi_proto::exit::DAEMON_DOWN
                && m.starts_with("daemon connection lost") =>
        {
            open_session(paths, legacy).await
        }
        r => r,
    }
}

/// Send one request to the local daemon.
pub async fn request(paths: &Paths, req: &IpcRequest) -> Result<IpcResponse, ClientError> {
    request_timeout(paths, req, CLIENT_TIMEOUT).await
}

/// [`request`] with a custom bound, for requests that wait on the network (pairing).
pub async fn request_timeout(
    paths: &Paths,
    req: &IpcRequest,
    timeout: Duration,
) -> Result<IpcResponse, ClientError> {
    request_confirmed(paths, req, timeout, false).await
}

/// [`request_timeout`] telling the daemon whether the user confirmed this request on a
/// terminal (design D20; the daemon checks the claim against the client process).
pub async fn request_confirmed(
    paths: &Paths,
    req: &IpcRequest,
    timeout: Duration,
    confirmed: bool,
) -> Result<IpcResponse, ClientError> {
    let mut stream = connect(paths).await?;
    let pre = preamble(paths, req, confirmed);
    let exchange = async {
        if let Some(p) = &pre {
            wire::write_frame(&mut stream, p).await?;
        }
        wire::write_frame(&mut stream, req).await?;
        wire::read_frame::<_, IpcResponse>(&mut stream).await
    };
    match tokio::time::timeout(timeout, exchange).await {
        Ok(r) => r.map_err(ClientError::Other),
        Err(_) => Err(ClientError::Other(anyhow::anyhow!(
            "daemon did not answer within {timeout:?}"
        ))),
    }
}

/// Write `req` on a raw connection from [`connect`], with the D19 preamble when it needs
/// one (for requests that stream, like `Forward`).
pub async fn send(paths: &Paths, stream: &mut ClientStream, req: &IpcRequest) -> Result<()> {
    if let Some(p) = preamble(paths, req, false) {
        wire::write_frame(stream, &p).await?;
    }
    wire::write_frame(stream, req).await
}

/// The D19 preamble for a privileged request: the daemon's capability token, read from
/// `ipc.token` (absent → no preamble: a daemon older than 0.1.3 does not know it).
fn preamble(paths: &Paths, req: &IpcRequest, confirmed: bool) -> Option<IpcRequest> {
    if !req.is_privileged() {
        return None;
    }
    let token = std::fs::read_to_string(paths.ipc_token()).ok()?;
    Some(IpcRequest::Auth {
        token: token.trim().to_string(),
        confirmed,
    })
}

/// Create a fresh capability token for this daemon start and write it user-only.
pub fn write_token(paths: &Paths) -> Result<String> {
    use std::io::Write;
    let bytes = iroh::SecretKey::generate().to_bytes();
    let token: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    let path = paths.ipc_token();
    let _ = std::fs::remove_file(&path);
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let mut f = o
        .open(&path)
        .map_err(|e| anyhow::anyhow!("creating {}: {e}", path.display()))?;
    f.write_all(token.as_bytes())?;
    drop(f);
    crate::trust::restrict(&path);
    Ok(token)
}

/// The process on the other end of an IPC connection (design D19).
#[derive(Debug, Clone, Default)]
pub struct ClientInfo {
    pub pid: Option<u32>,
    /// Its executable image (Linux `/proc/<pid>/exe`, Windows `QueryFullProcessImageNameW`).
    pub exe: Option<std::path::PathBuf>,
    /// It has a controlling terminal (Linux; always `false` elsewhere).
    pub tty: bool,
    /// It descends from this daemon, i.e. it runs inside a session a peer opened here
    /// (`exec`, a service, transparent MCP). Such a client never gives local consent
    /// (design D20). Best effort: a process that detached from its parent is not seen.
    pub remote_session: bool,
}

impl ClientInfo {
    pub fn describe(&self) -> String {
        format!(
            "pid {} exe {}{}",
            self.pid.map_or("?".into(), |p| p.to_string()),
            self.exe
                .as_deref()
                .map_or("?".into(), |e| e.display().to_string()),
            if self.remote_session {
                " (inside a remote peer's session)"
            } else {
                ""
            }
        )
    }
}

/// `/proc/<pid>/exe` without the ` (deleted)` suffix of a replaced binary.
#[cfg(target_os = "linux")]
pub fn exe_of(pid: u32) -> Option<std::path::PathBuf> {
    let p = std::fs::read_link(format!("/proc/{pid}/exe")).ok()?;
    let s = p.to_string_lossy();
    Some(match s.strip_suffix(" (deleted)") {
        Some(t) => t.into(),
        None => p,
    })
}

/// Does `pid` descend from this process (walking parent pids, at most 64 levels)?
pub fn descends_from_me(pid: u32) -> bool {
    descends_from(pid, std::process::id())
}

/// Does `pid` descend from `ancestor` (walking parent pids, at most 64 levels)?
fn descends_from(pid: u32, ancestor: u32) -> bool {
    let me = ancestor;
    let parents = parent_map();
    let mut cur = pid;
    for _ in 0..64 {
        let Some(&pp) = parents.get(&cur) else {
            return false;
        };
        if pp == me {
            return true;
        }
        if pp == 0 || pp == cur {
            return false;
        }
        cur = pp;
    }
    false
}

#[cfg(target_os = "linux")]
fn parent_map() -> std::collections::HashMap<u32, u32> {
    let mut m = std::collections::HashMap::new();
    let Ok(dir) = std::fs::read_dir("/proc") else {
        return m;
    };
    for e in dir.flatten() {
        let Some(pid) = e.file_name().to_str().and_then(|n| n.parse::<u32>().ok()) else {
            continue;
        };
        let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
            continue;
        };
        if let Some(pp) = stat
            .rsplit_once(')')
            .and_then(|(_, rest)| rest.split_whitespace().nth(1))
            .and_then(|p| p.parse::<u32>().ok())
        {
            m.insert(pid, pp);
        }
    }
    m
}

#[cfg(windows)]
fn parent_map() -> std::collections::HashMap<u32, u32> {
    use windows_sys::Win32::{
        Foundation::{CloseHandle, INVALID_HANDLE_VALUE},
        System::Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
            TH32CS_SNAPPROCESS,
        },
    };
    let mut m = std::collections::HashMap::new();
    // SAFETY: snapshot handle checked and closed; entry sized as required.
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE {
            return m;
        }
        let mut e: PROCESSENTRY32W = std::mem::zeroed();
        e.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        let mut more = Process32FirstW(snap, &mut e) != 0;
        while more {
            m.insert(e.th32ProcessID, e.th32ParentProcessID);
            more = Process32NextW(snap, &mut e) != 0;
        }
        CloseHandle(snap);
    }
    m
}

#[cfg(not(any(target_os = "linux", windows)))]
fn parent_map() -> std::collections::HashMap<u32, u32> {
    std::collections::HashMap::new()
}

/// Field 7 of `/proc/<pid>/stat` (`tty_nr`) is non-zero.
#[cfg(target_os = "linux")]
fn has_tty(pid: u32) -> bool {
    let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
        return false;
    };
    let Some((_, rest)) = stat.rsplit_once(')') else {
        return false;
    };
    // state ppid pgrp session tty_nr …
    rest.split_whitespace()
        .nth(4)
        .and_then(|t| t.parse::<i64>().ok())
        .is_some_and(|t| t != 0)
}

/// Serve one client connection with `handle`.
pub async fn serve_one<S, F>(mut stream: S, handle: F) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
    F: FnOnce(IpcRequest) -> IpcResponse,
{
    let req: IpcRequest =
        tokio::time::timeout(CLIENT_TIMEOUT, wire::read_frame(&mut stream)).await??;
    let resp = handle(req);
    wire::write_frame(&mut stream, &resp).await?;
    Ok(())
}

pub use sys::{ClientStream, Listener, client_info};

/// Client side of the daemon's D20 check: does this process run inside a session the local
/// daemon opened for a peer (`exec`, a service)? Asks the daemon's process id from the IPC
/// connection itself (unix `SO_PEERCRED`, Windows `GetNamedPipeServerProcessId`) and walks
/// this process's ancestry the same way the daemon does. `false` when it cannot tell.
pub async fn inside_remote_session(paths: &Paths) -> bool {
    let Ok(mut stream) = sys::connect(paths).await else {
        return false;
    };
    let Some(server) = sys::server_pid(&stream) else {
        return false;
    };
    // A complete, harmless exchange so the daemon sees a normal client.
    let req = IpcRequest::Status { device: None };
    let _ = tokio::time::timeout(CLIENT_TIMEOUT, async {
        wire::write_frame(&mut stream, &req).await?;
        wire::read_frame::<_, IpcResponse>(&mut stream).await
    })
    .await;
    descends_from(std::process::id(), server)
}

/// How long `enishi up` waits for a previous instance that holds the IPC endpoint but no
/// longer answers (it is shutting down: `systemctl restart`, `schtasks /End` + `/Run`,
/// bug #12) before giving up.
pub const TAKEOVER_WAIT: Duration = Duration::from_secs(10);
/// A live daemon answers a status request well within this.
const PROBE_TIMEOUT: Duration = Duration::from_millis(1000);
/// An instance that answers is "already running" only if it keeps answering this long:
/// `schtasks /End` returns before the old daemon even starts to exit (it was measured
/// gone ~1 s later), so a `/Run` right after it first meets a fully healthy instance.
pub const HEALTHY_CONFIRM: Duration = Duration::from_secs(3);

impl Listener {
    /// [`Listener::bind`], but when another instance holds the endpoint and does not
    /// answer (shutting down), retry for up to `wait`. A daemon that keeps answering for
    /// [`HEALTHY_CONFIRM`] is a live instance: "already running".
    pub async fn bind_waiting(paths: &Paths, wait: Duration) -> Result<Listener> {
        let t0 = std::time::Instant::now();
        let mut waiting = false;
        let mut healthy_since: Option<std::time::Instant> = None;
        loop {
            let err = match Listener::bind(paths).await {
                Ok(l) => {
                    if waiting || healthy_since.is_some() {
                        tracing::info!(
                            "previous instance gone after {:.1}s",
                            t0.elapsed().as_secs_f64()
                        );
                    }
                    return Ok(l);
                }
                Err(e) => e,
            };
            let probe = IpcRequest::Status { device: None };
            if request_timeout(paths, &probe, PROBE_TIMEOUT).await.is_ok() {
                let since = *healthy_since.get_or_insert_with(std::time::Instant::now);
                if since.elapsed() >= HEALTHY_CONFIRM {
                    return Err(err.context("a daemon of this instance is already running"));
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
                continue;
            }
            healthy_since = None;
            if t0.elapsed() >= wait {
                return Err(err.context(format!(
                    "the previous instance still holds the IPC endpoint without answering \
                     after {wait:?}"
                )));
            }
            if !waiting {
                tracing::info!(
                    "another instance holds the IPC endpoint but does not answer (shutting \
                     down?); waiting up to {wait:?}"
                );
                waiting = true;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }
}

#[cfg(unix)]
mod sys {
    use std::path::PathBuf;

    use anyhow::{Context, Result, bail};
    use tokio::net::{UnixListener, UnixStream};

    use crate::paths::Paths;

    pub type ClientStream = UnixStream;

    pub fn client_info(s: &UnixStream) -> super::ClientInfo {
        let pid = s
            .peer_cred()
            .ok()
            .and_then(|c| c.pid())
            .and_then(|p| u32::try_from(p).ok());
        #[cfg(target_os = "linux")]
        {
            super::ClientInfo {
                pid,
                exe: pid.and_then(super::exe_of),
                tty: pid.is_some_and(super::has_tty),
                remote_session: pid.is_some_and(super::descends_from_me),
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            super::ClientInfo {
                pid,
                exe: None,
                tty: false,
                remote_session: false,
            }
        }
    }

    pub fn server_pid(s: &UnixStream) -> Option<u32> {
        s.peer_cred()
            .ok()
            .and_then(|c| c.pid())
            .and_then(|p| u32::try_from(p).ok())
    }

    pub async fn connect(paths: &Paths) -> std::io::Result<UnixStream> {
        UnixStream::connect(paths.ipc_socket()).await
    }

    pub struct Listener {
        inner: UnixListener,
        path: PathBuf,
    }

    impl Listener {
        /// Fails if another daemon of this instance is already listening.
        pub async fn bind(paths: &Paths) -> Result<Listener> {
            use std::os::unix::fs::PermissionsExt;
            let path = paths.ipc_socket();
            if path.exists() {
                if UnixStream::connect(&path).await.is_ok() {
                    bail!("socket {} is in use", path.display());
                }
                std::fs::remove_file(&path)
                    .with_context(|| format!("removing stale socket {}", path.display()))?;
            }
            if let Some(dir) = path.parent() {
                std::fs::create_dir_all(dir)?;
            }
            let inner =
                UnixListener::bind(&path).with_context(|| format!("binding {}", path.display()))?;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
            Ok(Listener { inner, path })
        }

        pub async fn accept(&mut self) -> std::io::Result<UnixStream> {
            Ok(self.inner.accept().await?.0)
        }

        pub fn display(&self) -> String {
            self.path.display().to_string()
        }
    }

    impl Drop for Listener {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

#[cfg(windows)]
mod sys {
    use std::time::Duration;

    use anyhow::{Context, Result};
    use tokio::net::windows::named_pipe::{
        ClientOptions, NamedPipeClient, NamedPipeServer, ServerOptions,
    };

    use crate::paths::Paths;

    const ERROR_PIPE_BUSY: i32 = 231;

    pub type ClientStream = NamedPipeClient;

    pub fn client_info(s: &NamedPipeServer) -> super::ClientInfo {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::{
            Foundation::CloseHandle,
            System::{
                Pipes::GetNamedPipeClientProcessId,
                Threading::{
                    OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
                    QueryFullProcessImageNameW,
                },
            },
        };
        let mut pid = 0u32;
        // SAFETY: a valid pipe handle owned by `s`, and an out pointer to a local.
        let ok = unsafe { GetNamedPipeClientProcessId(s.as_raw_handle() as _, &mut pid) };
        if ok == 0 || pid == 0 {
            return super::ClientInfo::default();
        }
        // SAFETY: plain Win32 calls; the handle is closed below.
        let exe = unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if h.is_null() {
                None
            } else {
                let mut buf = vec![0u16; 32768];
                let mut len = buf.len() as u32;
                let r =
                    QueryFullProcessImageNameW(h, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut len);
                CloseHandle(h);
                (r != 0).then(|| {
                    use std::os::windows::ffi::OsStringExt;
                    std::path::PathBuf::from(std::ffi::OsString::from_wide(&buf[..len as usize]))
                })
            }
        };
        super::ClientInfo {
            pid: Some(pid),
            exe,
            tty: false,
            remote_session: super::descends_from_me(pid),
        }
    }

    pub fn server_pid(s: &NamedPipeClient) -> Option<u32> {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::System::Pipes::GetNamedPipeServerProcessId;
        let mut pid = 0u32;
        // SAFETY: a valid pipe handle owned by `s`, and an out pointer to a local.
        let ok = unsafe { GetNamedPipeServerProcessId(s.as_raw_handle() as _, &mut pid) };
        (ok != 0 && pid != 0).then_some(pid)
    }

    pub async fn connect(paths: &Paths) -> std::io::Result<NamedPipeClient> {
        let name = paths.ipc_pipe_name();
        let mut tries = 0;
        loop {
            match ClientOptions::new().open(&name) {
                Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY) && tries < 20 => {
                    tries += 1;
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                r => return r,
            }
        }
    }

    pub struct Listener {
        name: String,
        next: NamedPipeServer,
    }

    impl Listener {
        /// `first_pipe_instance` fails if another daemon of this instance owns the pipe.
        pub async fn bind(paths: &Paths) -> Result<Listener> {
            let name = paths.ipc_pipe_name();
            let next = ServerOptions::new()
                .first_pipe_instance(true)
                .reject_remote_clients(true)
                .create(&name)
                .with_context(|| format!("creating pipe {name} (is a daemon already running?)"))?;
            Ok(Listener { name, next })
        }

        pub async fn accept(&mut self) -> std::io::Result<NamedPipeServer> {
            self.next.connect().await?;
            let fresh = ServerOptions::new()
                .reject_remote_clients(true)
                .create(&self.name)?;
            Ok(std::mem::replace(&mut self.next, fresh))
        }

        pub fn display(&self) -> String {
            self.name.clone()
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use enishi_proto::exit;

    #[cfg(target_os = "linux")]
    #[test]
    fn identifies_the_client_process() {
        let me = std::process::id();
        assert_eq!(exe_of(me), std::env::current_exe().ok());
        let _ = has_tty(me); // depends on how tests run; must not panic
        assert!(exe_of(u32::MAX).is_none());
    }

    #[cfg(any(target_os = "linux", windows))]
    #[test]
    fn children_and_grandchildren_are_remote_sessions() {
        #[cfg(windows)]
        let mut child = std::process::Command::new("cmd")
            .args(["/c", "ping -n 30 127.0.0.1 >nul"])
            .spawn()
            .unwrap();
        #[cfg(not(windows))]
        let mut child = std::process::Command::new("sh")
            .args(["-c", "sleep 30; true"])
            .spawn()
            .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(500));
        assert!(descends_from_me(child.id()), "direct child");
        let grandchild = parent_map()
            .into_iter()
            .find(|&(_, pp)| pp == child.id())
            .map(|(p, _)| p)
            .expect("the shell spawned a grandchild");
        assert!(descends_from_me(grandchild), "grandchild");
        let _ = child.kill();
        let _ = child.wait();
        assert!(!descends_from_me(std::process::id()), "not itself");
        assert!(!descends_from_me(u32::MAX), "unknown pid");
    }

    #[tokio::test]
    async fn client_learns_the_daemon_pid_and_its_own_ancestry() {
        let dir = std::env::temp_dir().join(format!("enishi-rs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let paths = Paths::resolve(Some(&dir.join("enishi.toml"))).unwrap();
        assert!(
            !inside_remote_session(&paths).await,
            "no daemon: cannot tell"
        );
        let mut l = Listener::bind(&paths).await.unwrap();
        let server = tokio::spawn(async move {
            let raw = l.accept().await.unwrap();
            let _ = serve_one(raw, |_| IpcResponse::ExecStarted).await; // hangs up without a frame
            let s = l.accept().await.unwrap();
            serve_one(s, |req| {
                assert_eq!(req, IpcRequest::Status { device: None });
                IpcResponse::ExecStarted
            })
            .await
            .unwrap();
        });
        // The "daemon" is this very process: the client sees its pid…
        let s = sys::connect(&paths).await.unwrap();
        assert_eq!(sys::server_pid(&s), Some(std::process::id()));
        drop(s);
        // …and is not inside one of its sessions (a process is not its own descendant).
        assert!(!inside_remote_session(&paths).await);
        server.await.unwrap();
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn preamble_only_for_privileged_requests_with_a_token() {
        let dir = std::env::temp_dir().join(format!("enishi-tok-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let paths = Paths::resolve(Some(&dir.join("enishi.toml"))).unwrap();
        let exec = IpcRequest::Reload;
        assert!(
            preamble(&paths, &exec, false).is_none(),
            "no token file: old daemon"
        );
        let tok = write_token(&paths).unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            let m = std::fs::metadata(paths.ipc_token())
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(m & 0o777, 0o600);
        }
        assert_eq!(
            preamble(&paths, &exec, true),
            Some(IpcRequest::Auth {
                token: tok.clone(),
                confirmed: true
            })
        );
        assert!(preamble(&paths, &IpcRequest::Status { device: None }, false).is_none());
        assert_ne!(write_token(&paths).unwrap(), tok, "fresh token per start");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn client_server_roundtrip_and_daemon_down() {
        let dir = std::env::temp_dir().join(format!("enishi-ipc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let paths = Paths::resolve(Some(&dir.join("enishi.toml"))).unwrap();

        match request(&paths, &IpcRequest::Status { device: None }).await {
            Err(ClientError::DaemonDown(_)) => {}
            other => panic!("expected DaemonDown, got {other:?}"),
        }

        let mut l = Listener::bind(&paths).await.unwrap();
        assert!(
            Listener::bind(&paths).await.is_err(),
            "second daemon refused"
        );
        let server = tokio::spawn(async move {
            // First connection is the liveness probe of the refused second bind: it sends
            // nothing and hangs up, which must only fail that one client.
            let probe = l.accept().await.unwrap();
            assert!(serve_one(probe, |_| unreachable!()).await.is_err());
            let s = l.accept().await.unwrap();
            serve_one(s, |req| match req {
                IpcRequest::Status { device } => IpcResponse::Error {
                    code: exit::NOT_ALLOWED,
                    message: format!("{device:?}"),
                },
                _ => unreachable!(),
            })
            .await
            .unwrap();
            l
        });
        let resp = request(
            &paths,
            &IpcRequest::Status {
                device: Some("pc".into()),
            },
        )
        .await
        .unwrap();
        assert_eq!(
            resp,
            IpcResponse::Error {
                code: exit::NOT_ALLOWED,
                message: "Some(\"pc\")".into()
            }
        );
        let l = server.await.unwrap();
        let sock = paths.ipc_socket();
        assert!(sock.exists());
        drop(l);
        assert!(!sock.exists(), "socket removed on drop");
        std::fs::remove_dir_all(dir).unwrap();
    }
}
