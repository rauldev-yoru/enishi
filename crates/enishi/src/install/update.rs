//! `enishi update`: replace the installed enishi with a release (or a given binary) through
//! a *detached* updater, so the update survives stopping the daemon it may have been
//! started from (bug #11, design D16/D17).
//!
//! Stage 1 (`enishi update`, in the caller's process tree — possibly an `exec` child or
//! the daemon itself): pick the source, download + verify (SHA256SUMS, minisign release
//! signature bound to asset + version — D24 —, `--version` probe), stage the new binary and a copy of the updater, then launch stage 2 outside the
//! daemon's lifetime (Linux: a transient `systemd-run --user` unit, outside the daemon's
//! cgroup; Windows: a process broken away from every job object, or a one-shot scheduled
//! task). Stage 2 (`update --stage2`, hidden) stops the daemon, swaps the binary, starts it
//! and waits for it to answer with the new version; on any failure after stopping it puts
//! the old binary back and restarts the daemon, so a device is never left without one.
//! Both stages record their phases in `update.json` (and `update.log`) next to the config.

use std::{
    path::{Path, PathBuf},
    process::ExitCode,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, bail};
use clap::Args;
use enishi_core::{daemon::UpdateOrder, ipc, paths::Paths};
use enishi_proto::exit;
use enishi_proto::ipc::{IpcRequest, IpcResponse, StatusReport};
use serde::{Deserialize, Serialize};

use super::{Ctx, InstallArgs, Manifest, data_dir, describe, fetch, parse_name, platform};

#[derive(Args, Debug, Default)]
pub struct UpdateArgs {
    /// Release tag to install [default: the newest release, pre-releases included]
    #[arg(long, value_name = "vX.Y.Z", conflicts_with = "from_file")]
    pub version: Option<String>,
    /// Install this binary instead of downloading one (a path on the device being updated).
    /// It needs a release signature `<PATH>.minisig` next to it (Windows: also
    /// `enishiw….exe` + its `.minisig`), unless --allow-unsigned
    #[arg(long, value_name = "PATH")]
    pub from_file: Option<PathBuf>,
    /// With --from-file: accept a binary without a release signature (dev builds). Local
    /// only: asks for confirmation on this device's terminal (Windows: a dialog) and is
    /// audited; never available to a remote `-d` caller
    #[arg(long, requires = "from_file")]
    pub allow_unsigned: bool,
    /// Only report the installed, running and newest versions
    #[arg(long, conflicts_with_all = ["from_file", "status"])]
    pub check: bool,
    /// Show the last update's phases and result
    #[arg(long)]
    pub status: bool,
    /// Install name [default: the install this binary belongs to, else "enishi"]
    #[arg(long, value_parser = parse_name)]
    pub name: Option<String>,
    /// Update even when the new binary is identical to the installed one
    #[arg(long)]
    pub force: bool,
    /// Do not wait for the updater to finish
    #[arg(long)]
    pub no_wait: bool,
    /// How long to wait for the result, in seconds (remote: including the device coming
    /// back online)
    #[arg(long, default_value_t = 180, value_name = "SECS")]
    pub timeout: u64,
    /// Internal: run as the detached updater
    #[arg(long, hide = true)]
    pub stage2: bool,
    #[arg(long, hide = true)]
    pub id: Option<String>,
    #[arg(long, hide = true)]
    pub origin: Option<String>,
    #[arg(long, hide = true)]
    pub expect_version: Option<String>,
    #[arg(long, hide = true, default_value_t = 1000)]
    pub grace_ms: u64,
    /// Internal (Windows): the one-shot task that runs this updater, deleted when done.
    #[arg(long, hide = true)]
    pub task: Option<String>,
    /// Testing only: fail stage 2 at stop|swap|start|health (also `ENISHI_UPDATE_FAIL_AT`).
    #[arg(long, hide = true)]
    pub fail_at: Option<String>,
    /// Testing only: make stage 2 hang (so a test can kill it) right after
    /// stopped|swapped|started|rolling_back (also `ENISHI_UPDATE_HANG_AT`).
    #[arg(long, hide = true)]
    pub hang_at: Option<String>,
    /// Internal: finish or roll back an update whose updater died (Linux: the updater
    /// unit's `ExecStopPost`), then clean the staging dir. Idempotent.
    #[arg(long, hide = true)]
    pub recover: bool,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    #[default]
    Running,
    Done,
    Failed,
    RolledBack,
    RollbackFailed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Phase {
    pub phase: String,
    /// Unix time, milliseconds.
    pub at: u64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub detail: String,
}

/// `update.json`.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    pub id: String,
    pub name: String,
    /// `local`, `exec`/`daemon` (started from inside the daemon), `peer:<name>`.
    pub origin: String,
    pub state: State,
    pub from_version: String,
    #[serde(default)]
    pub to_version: Option<String>,
    #[serde(default)]
    pub source: String,
    pub phases: Vec<Phase>,
    #[serde(default)]
    pub error: Option<String>,
    /// The detached updater (stage 2) process, so a recovery can tell it died.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updater_pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updater_exe: Option<PathBuf>,
    /// Installed file → its backup, written before the daemon is stopped (the recovery
    /// journal: what to put back if the update cannot be completed).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub backup: Vec<(PathBuf, PathBuf)>,
}

impl Status {
    pub fn finished(&self) -> bool {
        self.state != State::Running
    }

    fn last_at(&self) -> u64 {
        self.phases.last().map(|p| p.at).unwrap_or(0)
    }

    fn reached(&self, phase: &str) -> bool {
        self.phases.iter().any(|p| p.phase == phase)
    }
}

/// An update still marked running this long after its last phase is considered dead.
const STALE_MS: u64 = 15 * 60 * 1000;
/// How long stage 2 waits for the restarted daemon to answer.
const HEALTH_TIMEOUT: Duration = Duration::from_secs(30);

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn new_id() -> String {
    format!("{:x}-{:x}", now_ms(), std::process::id())
}

/// UTC `HH:MM:SS.mmm` of a unix-ms time, for the log.
fn clock(ms: u64) -> String {
    let s = ms / 1000;
    format!(
        "{:02}:{:02}:{:02}.{:03}Z",
        (s / 3600) % 24,
        (s / 60) % 60,
        s % 60,
        ms % 1000
    )
}

/// Reads and writes `update.json` and appends to `update.log`.
struct Tracker {
    file: PathBuf,
    log: PathBuf,
    st: Status,
    /// Echo phases to stderr (an interactive stage 1).
    echo: bool,
}

pub fn read_status(paths: &Paths) -> Option<Status> {
    let text = std::fs::read_to_string(paths.update_status()).ok()?;
    serde_json::from_str(&text).ok()
}

/// Refuse to start while another update of this instance is in flight.
fn check_not_running(paths: &Paths, own_id: Option<&str>) -> Result<()> {
    if let Some(s) = read_status(paths)
        && s.state == State::Running
        && Some(s.id.as_str()) != own_id
        && now_ms().saturating_sub(s.last_at()) < STALE_MS
    {
        bail!(
            "another update ({}) is in progress since {}; see `enishi update --status` (it is considered dead after 15 min)",
            s.id,
            clock(s.phases.first().map(|p| p.at).unwrap_or(0))
        );
    }
    Ok(())
}

impl Tracker {
    fn create(paths: &Paths, st: Status, echo: bool) -> Result<Tracker> {
        std::fs::create_dir_all(&paths.dir)?;
        let t = Tracker {
            file: paths.update_status(),
            log: paths.update_log(),
            st,
            echo,
        };
        t.save()?;
        Ok(t)
    }

    /// Continue the record `id` (written by an earlier stage), or start one.
    fn resume(
        paths: &Paths,
        id: &str,
        fresh: impl FnOnce() -> Status,
        echo: bool,
    ) -> Result<Tracker> {
        match read_status(paths) {
            Some(st) if st.id == id => Ok(Tracker {
                file: paths.update_status(),
                log: paths.update_log(),
                st,
                echo,
            }),
            _ => Tracker::create(paths, fresh(), echo),
        }
    }

    fn reload(&mut self) {
        if let Ok(t) = std::fs::read_to_string(&self.file)
            && let Ok(st) = serde_json::from_str::<Status>(&t)
            && st.id == self.st.id
        {
            self.st = st;
        }
    }

    fn save(&self) -> Result<()> {
        let tmp = self.file.with_extension("json.tmp");
        std::fs::write(&tmp, serde_json::to_string_pretty(&self.st)? + "\n")
            .with_context(|| format!("writing {}", tmp.display()))?;
        std::fs::rename(&tmp, &self.file)
            .with_context(|| format!("writing {}", self.file.display()))?;
        Ok(())
    }

    fn log(&self, line: &str) {
        use std::io::Write;
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.log)
        {
            let _ = writeln!(f, "{} [{}] {line}", clock(now_ms()), self.st.id);
        }
    }

    fn phase(&mut self, phase: &str, detail: impl Into<String>) {
        let p = Phase {
            phase: phase.into(),
            at: now_ms(),
            detail: detail.into(),
        };
        self.log(&format!("{}: {}", p.phase, p.detail));
        if self.echo {
            eprintln!("  {:<13} {}", p.phase, p.detail);
        }
        self.st.phases.push(p);
        if let Err(e) = self.save() {
            self.log(&format!("cannot write the status file: {e:#}"));
        }
    }

    fn end(&mut self, state: State, phase: &str, detail: impl Into<String>) {
        let detail = detail.into();
        if state != State::Done {
            self.st.error = Some(self.st.error.clone().unwrap_or_else(|| detail.clone()));
        }
        self.st.state = state;
        self.phase(phase, detail);
    }
}

/// `enishi [-d dev] update …`.
pub async fn run(paths: &Paths, device: Option<String>, mut args: UpdateArgs) -> Result<ExitCode> {
    if args.fail_at.is_none() {
        args.fail_at = std::env::var("ENISHI_UPDATE_FAIL_AT")
            .ok()
            .filter(|v| !v.is_empty());
    }
    if args.hang_at.is_none() {
        args.hang_at = std::env::var("ENISHI_UPDATE_HANG_AT")
            .ok()
            .filter(|v| !v.is_empty());
    }
    if args.stage2 {
        return stage2(paths, args).await;
    }
    if args.recover {
        return recover(paths, args).await;
    }
    if let Some(d) = device {
        if args.allow_unsigned {
            bail!(
                "--allow-unsigned is local only: run it on {d} itself (it asks for confirmation there)"
            );
        }
        return remote(paths, d, args).await;
    }
    let m = resolve_install(args.name.as_deref())?;
    let ipaths = instance_paths(&m)?;
    if args.status {
        return Ok(match read_status(&ipaths) {
            Some(s) => {
                print_status(&s);
                result_code(&s)
            }
            None => {
                println!("{}: no update recorded", m.name);
                ExitCode::SUCCESS
            }
        });
    }
    if args.check {
        let running = running_version(&ipaths).await;
        return check_report(&m.name, &m.version, running.as_deref()).await;
    }
    let origin = args.origin.clone().unwrap_or_else(|| {
        if platform::inside_daemon(&m) {
            "exec".into()
        } else {
            "local".into()
        }
    });
    stage1(&m, &ipaths, args, origin).await
}

/// The install `name`, or the one whose binary is running, or `enishi`.
pub(super) fn resolve_install(name: Option<&str>) -> Result<Manifest> {
    let name = match name {
        Some(n) => n.to_string(),
        None => own_install()
            .map(|m| m.name)
            .unwrap_or_else(|| "enishi".into()),
    };
    Manifest::load(&name)?.with_context(|| {
        format!(
            "no install record for {name:?}: install with `enishi install`{}",
            if name == "enishi" {
                " (or pick another with --name)"
            } else {
                ""
            }
        )
    })
}

/// The install whose CLI or daemon binary is the running executable.
pub fn own_install() -> Option<Manifest> {
    let exe = std::env::current_exe().ok()?;
    let dir = data_dir().ok()?.join("installs");
    std::fs::read_dir(dir).ok()?.flatten().find_map(|e| {
        let name = e.path().file_stem()?.to_string_lossy().into_owned();
        let m = Manifest::load(&name).ok()??;
        let mine = super::same_file(&exe, &m.bin)
            || m.daemon_bin
                .as_deref()
                .is_some_and(|d| super::same_file(&exe, d));
        mine.then_some(m)
    })
}

/// Paths of the config the installed daemon runs.
pub(super) fn instance_paths(m: &Manifest) -> Result<Paths> {
    Paths::resolve(m.config.as_deref())
}

async fn running_version(paths: &Paths) -> Option<String> {
    match ipc::request_timeout(
        paths,
        &IpcRequest::Status { device: None },
        Duration::from_secs(3),
    )
    .await
    {
        Ok(IpcResponse::Status(r)) => Some(r.version),
        _ => None,
    }
}

async fn check_report(who: &str, installed: &str, running: Option<&str>) -> Result<ExitCode> {
    let latest = fetch::latest_tag().await?;
    println!("{who}: installed {installed}");
    match running {
        Some(v) => println!("  daemon running {v}"),
        None => println!("  daemon not answering"),
    }
    let note = match fetch::compare(&latest, installed) {
        Some(std::cmp::Ordering::Greater) | None if fetch::tag_of(installed) != latest => {
            format!(" — update with `enishi update` (or `--version {latest}`)")
        }
        Some(std::cmp::Ordering::Less) => " — the installed version is newer".into(),
        _ => " — up to date".into(),
    };
    println!("  newest release {latest}{note}");
    Ok(ExitCode::SUCCESS)
}

/// The staging dir of install `name`: new binary, updater copy, backup.
fn staging_dir(name: &str) -> Result<PathBuf> {
    Ok(data_dir()?.join("update").join(name))
}

/// `enishi uninstall`: drop the update staging dir (new binary, updater copy, backups).
pub fn remove_staging(name: &str) {
    let Ok(dir) = staging_dir(name) else { return };
    match std::fs::remove_dir_all(&dir) {
        Ok(()) => println!("deleted {}", dir.display()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => eprintln!("enishi: could not delete {}: {e}", dir.display()),
    }
}

/// The staged new binary: the release asset's own name (and, for a release, its exact
/// bytes — the published, signed hash), never a renamed copy.
fn staged_path(stage: &Path) -> Result<PathBuf> {
    Ok(stage.join(fetch::asset_name()?))
}

/// The process that runs stage 2: the staged NEW binary itself (Windows: its windowless
/// `enishiw…` companion), so no extra copy of any executable is written.
fn updater_of(new_path: &Path) -> PathBuf {
    if cfg!(windows) {
        super::gui_companion(new_path).unwrap_or_else(|| new_path.to_path_buf())
    } else {
        new_path.to_path_buf()
    }
}

/// Delete everything in the staging dir (staged binaries, backups, legacy updater
/// copies such as the `enishi-updater.exe` of ≤ 0.1.3-rc.2). A file still in use (Windows: the updater that is exiting) stays; returns
/// what could not be deleted. Only call it when no update is running.
pub fn cleanup_staging(name: &str) -> Vec<PathBuf> {
    let Ok(dir) = staging_dir(name) else {
        return Vec::new();
    };
    let Ok(rd) = std::fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mut left = Vec::new();
    for e in rd.flatten() {
        let p = e.path();
        let r = if p.is_dir() {
            std::fs::remove_dir_all(&p)
        } else {
            std::fs::remove_file(&p)
        };
        if r.is_err() && p.exists() {
            left.push(p);
        }
    }
    if left.is_empty() {
        let _ = std::fs::remove_dir(&dir);
    }
    left
}

/// `<bin> --version` → `0.1.1`.
fn probe_version(bin: &Path) -> Result<String> {
    let mut cmd = std::process::Command::new(bin);
    cmd.arg("--version")
        .stdin(std::process::Stdio::null())
        .env_remove("ENISHI_CONFIG");
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    let out = cmd
        .output()
        .with_context(|| format!("{} does not run", bin.display()))?;
    let text = String::from_utf8_lossy(&out.stdout);
    match text.trim().strip_prefix("enishi ") {
        Some(v) if out.status.success() && !v.is_empty() && !v.contains(char::is_whitespace) => {
            Ok(v.to_string())
        }
        _ => bail!(
            "{} is not an enishi binary (`--version` printed {:?})",
            bin.display(),
            text.trim()
        ),
    }
}

/// Stage 1: fetch, verify, stage, detach.
async fn stage1(
    m: &Manifest,
    ipaths: &Paths,
    args: UpdateArgs,
    origin: String,
) -> Result<ExitCode> {
    let interactive = origin == "local" && !args.no_wait;
    let id = match &args.id {
        Some(id) => id.clone(),
        None => {
            check_not_running(ipaths, None)?;
            new_id()
        }
    };
    let fresh = || Status {
        id: id.clone(),
        name: m.name.clone(),
        origin: origin.clone(),
        state: State::Running,
        from_version: m.version.clone(),
        to_version: None,
        source: String::new(),
        phases: Vec::new(),
        error: None,
        ..Default::default()
    };
    let mut tr = Tracker::resume(ipaths, &id, fresh, interactive)?;
    if interactive {
        eprintln!("updating {} (enishi {}) — id {id}", m.name, m.version);
    }
    match prepare_and_detach(m, ipaths, &args, &origin, &mut tr).await {
        Ok(Detached::UpToDate) => Ok(ExitCode::SUCCESS),
        Ok(Detached::Started(method)) => {
            if interactive {
                Ok(wait_local(ipaths, &mut tr, Duration::from_secs(args.timeout)).await)
            } else {
                println!(
                    "updater for {} started ({method}), id {id}: it stops the daemon in ~{:.0} s, swaps the binary and starts it again{}",
                    m.name,
                    if origin == "exec" { 2.0 } else { 1.0 },
                    if origin == "exec" {
                        ", which ends this session; follow with `enishi -d <this device> update --status`"
                    } else {
                        "; follow with `enishi update --status`"
                    }
                );
                Ok(ExitCode::SUCCESS)
            }
        }
        Err(e) => {
            tr.end(State::Failed, "failed", format!("{e:#}"));
            Err(e)
        }
    }
}

enum Detached {
    UpToDate,
    Started(String),
}

async fn prepare_and_detach(
    m: &Manifest,
    ipaths: &Paths,
    args: &UpdateArgs,
    origin: &str,
    tr: &mut Tracker,
) -> Result<Detached> {
    // No update is running (checked by the caller): drop leftovers of earlier ones.
    cleanup_staging(&m.name);
    let stage = staging_dir(&m.name)?;
    std::fs::create_dir_all(&stage).with_context(|| format!("creating {}", stage.display()))?;
    let new_path = staged_path(&stage)?;

    // 1. Source — nothing is staged unless it is signed by the release key (or, for
    // --from-file, explicitly allowed unsigned with local consent).
    let (bytes, gui, tag, signed_version) = match &args.from_file {
        Some(f) => {
            let f = std::path::absolute(f)?;
            let src = read_from_file(&f, args, origin, ipaths)?;
            tr.st.source = format!(
                "file {}{}",
                f.display(),
                if src.signed.is_some() {
                    " (release signature ok)"
                } else {
                    " (UNSIGNED, allowed locally)"
                }
            );
            (src.bytes, src.gui, None, src.signed)
        }
        None => {
            let tag = match &args.version {
                Some(v) => fetch::tag_of(v),
                None => fetch::latest_tag()
                    .await
                    .context("finding the newest release")?,
            };
            let d = fetch::download(&tag).await?;
            tr.st.source = format!("release {tag} ({})", d.url);
            let v = tag.trim_start_matches('v').to_string();
            (d.bytes, d.gui, Some(tag), Some(v))
        }
    };
    let sha = fetch::sha256_hex(&bytes);
    tr.phase(
        "downloaded",
        format!(
            "{} — {} bytes, sha256 {}{}",
            tr.st.source,
            bytes.len(),
            &sha[..16],
            if tag.is_some() {
                " (matches SHA256SUMS, release signature ok)"
            } else {
                ""
            }
        ),
    );
    if super::same_file(&new_path, &m.bin) {
        bail!("the staging file is the installed binary");
    }
    super::copy_atomic(&bytes, &new_path)?;
    if let Some(g) = &gui {
        let gp = super::gui_companion(&new_path).context("staging name has no companion")?;
        super::copy_atomic(g, &gp)?;
    }

    // 2. Verify it is an enishi that runs here, and the version the signature vouches for.
    let version = probe_version(&new_path)?;
    if let Some(tag) = &tag
        && fetch::tag_of(&version) != *tag
    {
        bail!("release {tag} contains enishi {version}");
    }
    if let Some(sv) = &signed_version
        && *sv != version
    {
        bail!("the signature is for enishi {sv} but the binary is enishi {version}");
    }
    if gui.is_some() {
        let gp = super::gui_companion(&new_path).context("staging name has no companion")?;
        let gv = probe_version(&gp)?;
        if gv != version {
            bail!(
                "{} is enishi {gv}, the CLI is enishi {version}",
                gp.display()
            );
        }
    }
    tr.st.to_version = Some(version.clone());
    let installed_same = std::fs::read(&m.bin)
        .map(|b| fetch::sha256_hex(&b) == sha)
        .unwrap_or(false);
    if installed_same && !args.force {
        let _ = std::fs::remove_file(&new_path);
        tr.end(
            State::Done,
            "done",
            format!("already up to date (enishi {version}, same binary); --force reinstalls"),
        );
        return Ok(Detached::UpToDate);
    }
    tr.phase("verified", format!("runs as enishi {version}"));

    // 3. The updater is the staged new binary itself (Windows: its windowless `enishiw`
    // companion): no renamed copy of any executable, and the bytes of a release are the
    // published signed asset (design §7, "update robustness"). Stage 2's command line is a
    // stable contract between versions: only optional flags are ever added.
    let updater = updater_of(&new_path);

    // 4. Detach.
    let grace = if origin == "local" { 1000 } else { 2000 };
    let mut a: Vec<String> = vec![
        "--config".into(),
        ipaths.config_file.to_string_lossy().into_owned(),
        "update".into(),
        "--stage2".into(),
        "--name".into(),
        m.name.clone(),
        "--id".into(),
        tr.st.id.clone(),
        "--from-file".into(),
        new_path.to_string_lossy().into_owned(),
        "--expect-version".into(),
        version,
        "--grace-ms".into(),
        grace.to_string(),
    ];
    if let Some(f) = &args.fail_at {
        a.extend(["--fail-at".into(), f.clone()]);
    }
    if let Some(h) = &args.hang_at {
        a.extend(["--hang-at".into(), h.clone()]);
    }
    // Run by the platform when the updater exits for ANY reason, killed included (Linux:
    // the transient unit's ExecStopPost): completes or rolls back, then cleans up.
    let recover: Vec<String> = vec![
        "--config".into(),
        ipaths.config_file.to_string_lossy().into_owned(),
        "update".into(),
        "--recover".into(),
        "--name".into(),
        m.name.clone(),
        "--id".into(),
        tr.st.id.clone(),
    ];
    let unit = updater_unit(&m.name, &tr.st.id);
    let method = platform::spawn_detached(&updater, &a, &ipaths.update_log(), &unit, &recover)
        .context("starting the detached updater")?;
    tr.phase("detached", method.clone());
    Ok(Detached::Started(method))
}

/// A `--from-file` source after its signature check.
struct FileSource {
    bytes: Vec<u8>,
    gui: Option<Vec<u8>>,
    /// The signed version; `None` = unsigned, allowed with local consent.
    signed: Option<String>,
}

/// Read `f` (and on Windows its `enishiw…` companion) and check `<file>.minisig`: a present
/// signature must be valid (release key, this platform's asset name); a missing one is
/// refused unless `--allow-unsigned` was given *and* confirmed locally (design §6.5).
fn read_from_file(f: &Path, args: &UpdateArgs, origin: &str, ipaths: &Paths) -> Result<FileSource> {
    let mut files = vec![(f.to_path_buf(), fetch::asset_name()?)];
    if let Some(asset) = fetch::gui_asset_name() {
        let g = super::gui_companion(f)
            .filter(|g| g != f && g.is_file())
            .with_context(|| {
                format!(
                    "no enishiw companion next to {} (Windows needs both: enishi….exe and enishiw….exe — `cargo build` makes both; releases ship enishiw-x86_64-pc-windows-msvc.exe)",
                    f.display()
                )
            })?;
        files.push((g, asset));
    }
    let mut out = Vec::new();
    let mut signed: Vec<Option<String>> = Vec::new();
    for (p, asset) in &files {
        let bytes = std::fs::read(p).with_context(|| format!("reading {}", p.display()))?;
        let sp = super::sig::sig_path(p);
        match std::fs::read_to_string(&sp) {
            Ok(text) => {
                let s = super::sig::verify(&bytes, &text, &[asset], None).with_context(|| {
                    format!("{}: invalid release signature — refusing it", p.display())
                })?;
                signed.push(Some(s.version));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => signed.push(None),
            Err(e) => return Err(e).with_context(|| format!("reading {}", sp.display())),
        }
        out.push(bytes);
    }
    let signed = if signed.iter().all(Option::is_some) {
        let v = signed[0].clone();
        if signed.iter().any(|s| *s != v) {
            bail!("the CLI and enishiw signatures are for different versions");
        }
        v
    } else {
        let missing: Vec<String> = files
            .iter()
            .zip(&signed)
            .filter(|(_, s)| s.is_none())
            .map(|((p, _), _)| super::sig::sig_path(p).display().to_string())
            .collect();
        if !args.allow_unsigned {
            bail!(
                "no release signature ({} not found): refusing an unsigned binary. For a dev build, run `enishi update --from-file {} --allow-unsigned` on this device (asks for local confirmation)",
                missing.join(", "),
                f.display()
            );
        }
        confirm_unsigned(f, origin, ipaths)?;
        None
    };
    let mut it = out.into_iter();
    let bytes = it.next().expect("main file");
    Ok(FileSource {
        bytes,
        gui: it.next(),
        signed,
    })
}

/// `--allow-unsigned`: only from a local caller, confirmed by a person on this device
/// (Linux: `[y/N]` on the terminal; Windows: a dialog), and audited either way.
fn confirm_unsigned(f: &Path, origin: &str, ipaths: &Paths) -> Result<()> {
    let cmd = vec![
        "update".to_string(),
        "--from-file".into(),
        f.display().to_string(),
        "--allow-unsigned".into(),
    ];
    let audit = |ok: bool, why: &str| {
        let a = enishi_core::audit::Audit::new(ipaths.dir.join(enishi_core::audit::AUDIT_FILE));
        let detail = format!("origin {origin}, pid {}: {why}", std::process::id());
        a.record(
            &enishi_core::audit::Entry::update(enishi_core::audit::Direction::In, "local", &cmd)
                .event("unsigned-update", Some(&detail))
                .finish(None, (!ok).then_some(why), Duration::ZERO),
        );
    };
    if origin != "local" {
        audit(false, "refused: not a local caller");
        bail!("--allow-unsigned needs a person on this device: it is refused for {origin} callers");
    }
    let question = format!(
        "Install the UNSIGNED binary {} as enishi? It is not signed by the enishi release key.",
        f.display()
    );
    #[cfg(windows)]
    let answer = Some(super::platform::confirm_dialog(&question));
    #[cfg(not(windows))]
    let answer = crate::trust_cmd::ask_yes(&question);
    match answer {
        Some(true) => {
            audit(true, "confirmed locally");
            eprintln!("enishi: installing an UNSIGNED binary (confirmed, audited)");
            Ok(())
        }
        Some(false) => {
            audit(false, "declined");
            bail!("unsigned binary declined; nothing installed")
        }
        None => {
            audit(false, "refused: no interactive terminal to confirm");
            bail!(
                "--allow-unsigned needs an interactive terminal on this device to confirm; nothing installed"
            )
        }
    }
}

/// Interactive local update: follow the status file until the updater finishes.
async fn wait_local(ipaths: &Paths, tr: &mut Tracker, timeout: Duration) -> ExitCode {
    let t0 = Instant::now();
    let mut shown = tr.st.phases.len();
    loop {
        tokio::time::sleep(Duration::from_millis(300)).await;
        tr.reload();
        for p in &tr.st.phases[shown.min(tr.st.phases.len())..] {
            eprintln!("  {:<13} {}", p.phase, p.detail);
        }
        shown = tr.st.phases.len();
        if tr.st.finished() {
            print_result(&tr.st, None);
            return result_code(&tr.st);
        }
        if t0.elapsed() > timeout {
            eprintln!(
                "enishi: still running after {} s; follow with `enishi update --status` ({})",
                timeout.as_secs(),
                ipaths.update_log().display()
            );
            return ExitCode::FAILURE;
        }
    }
}

fn result_code(s: &Status) -> ExitCode {
    match s.state {
        State::Done => ExitCode::SUCCESS,
        State::Running => ExitCode::from(3),
        _ => ExitCode::FAILURE,
    }
}

fn print_result(s: &Status, version: Option<&str>) {
    let to = s.to_version.as_deref().unwrap_or("?");
    match s.state {
        State::Done => println!(
            "updated {}: {} → {to}{}",
            s.name,
            s.from_version,
            version
                .map(|v| format!(" (daemon reports {v})"))
                .unwrap_or_default()
        ),
        State::Running => println!("update {} still running", s.id),
        State::Failed => println!(
            "update failed, nothing changed: {}",
            s.error.as_deref().unwrap_or("?")
        ),
        State::RolledBack => println!(
            "update to {to} failed and was rolled back to {}: {}",
            s.from_version,
            s.error.as_deref().unwrap_or("?")
        ),
        State::RollbackFailed => println!(
            "update to {to} failed AND the rollback failed — the daemon may be down: {}",
            s.error.as_deref().unwrap_or("?")
        ),
    }
}

/// Phase timeline relative to the first phase.
pub fn print_status(s: &Status) {
    println!(
        "update {} of {} ({}, from {}): {}",
        s.id,
        s.name,
        s.origin,
        s.from_version,
        serde_json::to_value(s.state)
            .ok()
            .and_then(|v| v.as_str().map(str::to_string))
            .unwrap_or_default()
    );
    let t0 = s.phases.first().map(|p| p.at).unwrap_or(0);
    for p in &s.phases {
        println!(
            "  +{:>6.1}s  {:<13} {}",
            p.at.saturating_sub(t0) as f64 / 1000.0,
            p.phase,
            p.detail
        );
    }
}

/// `enishi install` run from inside the installed daemon (an `exec` child): stopping the
/// daemon would kill this process, so hand the upgrade to the detached updater.
pub async fn install_detached(
    paths: &Paths,
    args: &InstallArgs,
    prev: &Manifest,
) -> Result<ExitCode> {
    let exe = std::env::current_exe().context("cannot locate the running enishi binary")?;
    if let Some(p) = &args.prefix
        && std::path::absolute(p).ok().as_deref() != prev.bin.parent()
    {
        bail!(
            "this runs inside the installed daemon ({}); --prefix cannot change from here — run the install outside enishi, or `enishi update --from-file` to upgrade in place",
            prev.name
        );
    }
    let ipaths = instance_paths(prev)?;
    if paths.config_file != ipaths.config_file {
        eprintln!(
            "enishi: note: the install keeps its config {}",
            ipaths.config_file.display()
        );
    }
    println!(
        "running inside the installed daemon {:?}: handing the upgrade to a detached updater (bug #11)",
        prev.name
    );
    let up = UpdateArgs {
        from_file: Some(exe),
        name: Some(prev.name.clone()),
        force: true,
        timeout: 180,
        grace_ms: 2000,
        ..UpdateArgs::default()
    };
    stage1(prev, &ipaths, up, "exec".into()).await
}

/// Daemon hook: a peer asked for an update (already authorized). Start stage 1 as a child
/// and return the id at once.
pub fn spawn_for_peer(paths: &Paths, order: UpdateOrder) -> Result<String, String> {
    let m = own_install()
        .ok_or("this daemon does not run an installed enishi (no install record for its binary)")?;
    let ipaths = instance_paths(&m).map_err(|e| format!("{e:#}"))?;
    if ipaths.config_file != paths.config_file {
        return Err(format!(
            "this daemon runs {} but install {:?} is pinned to {}",
            paths.config_file.display(),
            m.name,
            ipaths.config_file.display()
        ));
    }
    check_not_running(&ipaths, None).map_err(|e| format!("{e:#}"))?;
    let id = new_id();
    let origin = format!("peer:{}", order.peer);
    let mut tr = Tracker::create(
        &ipaths,
        Status {
            id: id.clone(),
            name: m.name.clone(),
            origin: origin.clone(),
            state: State::Running,
            from_version: m.version.clone(),
            to_version: None,
            source: String::new(),
            phases: Vec::new(),
            error: None,
            ..Default::default()
        },
        false,
    )
    .map_err(|e| format!("{e:#}"))?;
    tr.phase(
        "requested",
        format!(
            "by {} ({})",
            order.peer,
            order
                .from_file
                .as_ref()
                .map(|f| format!("file {f}"))
                .or_else(|| order.version.as_ref().map(|v| format!("release {v}")))
                .unwrap_or_else(|| "newest release".into())
        ),
    );
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let mut cmd = std::process::Command::new(exe);
    cmd.arg("--config").arg(&ipaths.config_file).args([
        "update",
        "--no-wait",
        "--name",
        &m.name,
        "--id",
        &id,
        "--origin",
        &origin,
    ]);
    if let Some(v) = &order.version {
        cmd.args(["--version", v]);
    }
    if let Some(f) = &order.from_file {
        cmd.args(["--from-file", f]);
    }
    cmd.stdin(std::process::Stdio::null());
    match std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(ipaths.update_log())
    {
        Ok(f) => {
            let f2 = f.try_clone().map_err(|e| e.to_string())?;
            cmd.stdout(f).stderr(f2);
        }
        Err(_) => {
            cmd.stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null());
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    match cmd.spawn() {
        Ok(mut child) => {
            // Reap it in the background (it exits once stage 2 is detached).
            std::thread::spawn(move || child.wait());
            Ok(id)
        }
        Err(e) => {
            tr.end(
                State::Failed,
                "failed",
                format!("cannot start the updater: {e}"),
            );
            Err(format!("cannot start the updater: {e}"))
        }
    }
}

/// Stage 2: the detached updater.
///
/// Order: back up → stop → swap → start → health check; on a failure after the stop,
/// roll back. Every step is journaled in `update.json` (with this process's pid and the
/// backups) BEFORE it happens, so if this process is killed at any point (Defender, a
/// crash, a logoff) a later [`recover`] / [`after_daemon_start`] can finish or undo it —
/// see design §7 "Update robustness".
async fn stage2(paths: &Paths, args: UpdateArgs) -> Result<ExitCode> {
    platform::redirect_stdio(&paths.update_log());
    let name = args.name.clone().context("--stage2 needs --name")?;
    let id = args.id.clone().context("--stage2 needs --id")?;
    let new_path = args
        .from_file
        .clone()
        .context("--stage2 needs --from-file")?;
    let expect = args
        .expect_version
        .clone()
        .context("--stage2 needs --expect-version")?;
    tokio::time::sleep(Duration::from_millis(args.grace_ms)).await;
    let m = Manifest::load(&name)?.with_context(|| format!("no install record for {name:?}"))?;
    let mut tr = Tracker::resume(
        paths,
        &id,
        || Status {
            id: id.clone(),
            name: name.clone(),
            origin: "local".into(),
            state: State::Running,
            from_version: m.version.clone(),
            to_version: Some(expect.clone()),
            source: format!("file {}", new_path.display()),
            ..Default::default()
        },
        false,
    )?;
    tr.st.updater_pid = Some(std::process::id());
    tr.st.updater_exe = std::env::current_exe().ok();
    let _ = tr.save();
    tr.log(&format!(
        "stage 2: pid {} — {}",
        std::process::id(),
        platform::diagnostics()
    ));
    let stage = staging_dir(&name)?;
    let hang = args.hang_at.as_deref();
    let code = match swap(
        paths,
        &m,
        &new_path,
        &expect,
        &stage,
        args.fail_at.as_deref(),
        hang,
        &mut tr,
    )
    .await
    {
        Ok(r) => {
            tr.end(
                State::Done,
                "done",
                format!("daemon answers: {}", describe(&r)),
            );
            ExitCode::SUCCESS
        }
        Err(Failure::BeforeStop(e)) => {
            tr.end(State::Failed, "failed", format!("{e:#} (daemon untouched)"));
            ExitCode::FAILURE
        }
        Err(Failure::AfterStop(e)) => {
            let e = format!("{e:#}");
            tr.st.error = Some(e.clone());
            tr.phase("rolling_back", e);
            match rollback(paths, &m, &tr.st.backup.clone(), hang, &mut tr).await {
                Ok(r) => tr.end(
                    State::RolledBack,
                    "rolled_back",
                    format!("previous binary restored, daemon answers: {}", describe(&r)),
                ),
                Err(e2) => tr.end(State::RollbackFailed, "rollback_failed", format!("{e2:#}")),
            }
            ExitCode::FAILURE
        }
    };
    // Everything staged goes, this updater included where the OS allows it (Linux). On
    // Windows the running updater image stays locked until this process exits: the
    // restarted daemon deletes it a moment later (`after_daemon_start`).
    let left = cleanup_staging(&name);
    if !left.is_empty() {
        tr.log(&format!(
            "left for the daemon to delete once this updater exits: {}",
            left.iter()
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    if let Some(task) = &args.task {
        platform::delete_task(task);
    }
    Ok(code)
}

enum Failure {
    BeforeStop(anyhow::Error),
    AfterStop(anyhow::Error),
}

fn fail_point(fail_at: Option<&str>, here: &str) -> Result<()> {
    if fail_at == Some(here) {
        bail!("simulated failure at {here} (ENISHI_UPDATE_FAIL_AT, testing only)");
    }
    Ok(())
}

/// Testing only (`ENISHI_UPDATE_HANG_AT`): stop here for an hour so a test can kill the
/// updater at this exact point.
fn hang_point(hang_at: Option<&str>, here: &str, tr: &Tracker) {
    if hang_at == Some(here) {
        tr.log(&format!(
            "testing: hanging after {here} (ENISHI_UPDATE_HANG_AT), pid {}",
            std::process::id()
        ));
        std::thread::sleep(Duration::from_secs(3600));
    }
}

#[allow(clippy::too_many_arguments)]
async fn swap(
    paths: &Paths,
    m: &Manifest,
    new_path: &Path,
    expect: &str,
    stage: &Path,
    fail_at: Option<&str>,
    hang_at: Option<&str>,
    tr: &mut Tracker,
) -> Result<StatusReport, Failure> {
    // Back up what is installed and journal it BEFORE touching the daemon.
    let backup_dir = stage.join("backup");
    let prep = (|| -> Result<Vec<(PathBuf, PathBuf)>> {
        if !new_path.exists() {
            bail!("{} is gone", new_path.display());
        }
        std::fs::create_dir_all(&backup_dir)?;
        let mut backup = Vec::new();
        for f in std::iter::once(&m.bin).chain(m.daemon_bin.as_ref()) {
            let b = backup_dir.join(f.file_name().context("binary has no file name")?);
            std::fs::copy(f, &b)
                .with_context(|| format!("backing up {} to {}", f.display(), b.display()))?;
            backup.push((f.clone(), b));
        }
        fail_point(fail_at, "stop")?;
        Ok(backup)
    })();
    match prep {
        Ok(b) => {
            tr.st.backup = b;
            if let Err(e) = tr.save() {
                return Err(Failure::BeforeStop(e.context("journaling the backup")));
            }
        }
        Err(e) => return Err(Failure::BeforeStop(e)),
    }

    let stopped = platform::stop(m);
    tr.phase(
        "stopped",
        match &stopped {
            Ok(d) => d.clone(),
            Err(e) => format!("{e:#} (continuing)"),
        },
    );
    hang_point(hang_at, "stopped", tr);
    let after = Failure::AfterStop;

    let ctx = Ctx {
        pinned_config: m.config.clone(),
        current_exe: new_path.to_path_buf(),
        listen_port: enishi_core::config::Config::load(&paths.config_file)
            .ok()
            .and_then(|c| c.device.listen_port),
    };
    let iargs = InstallArgs {
        prefix: m.bin.parent().map(Path::to_path_buf),
        name: m.name.clone(),
        no_start: true,
        no_firewall: true,
        firewall: false,
    };
    let mut nm = platform::install(&ctx, &iargs, Some(m)).map_err(after)?;
    nm.version = expect.to_string();
    nm.created_config = m.created_config;
    nm.path_added = nm.path_added || m.path_added;
    nm.save().map_err(after)?;
    tr.phase(
        "swapped",
        format!("{} is enishi {expect}", nm.bin.display()),
    );
    fail_point(fail_at, "swap").map_err(after)?;
    hang_point(hang_at, "swapped", tr);

    let started = platform::start(&nm).map_err(after)?;
    tr.phase("started", started);
    fail_point(fail_at, "start").map_err(after)?;
    hang_point(hang_at, "started", tr);

    let r = wait_healthy(paths, &nm, expect, &m.version)
        .await
        .map_err(after)?;
    fail_point(fail_at, "health").map_err(after)?;
    Ok(r)
}

/// Wait for the daemon to answer as `want`. If it answers as `old` instead, an old
/// instance was started meanwhile (Windows: the logon task's watchdog trigger fired
/// between stop and start): restart it once onto the installed binary.
async fn wait_healthy(paths: &Paths, m: &Manifest, want: &str, old: &str) -> Result<StatusReport> {
    match wait_version(paths, Some(want), Some(old), HEALTH_TIMEOUT).await {
        Err(e) if want != old && format!("{e:#}").contains(STALE_INSTANCE) => {
            platform::restart(m).context("restarting a stale daemon instance")?;
            wait_version(paths, Some(want), None, HEALTH_TIMEOUT).await
        }
        r => r,
    }
}

/// Put the backed-up binaries and the old record back, then start the daemon again and
/// wait for it to answer as the old version.
async fn rollback(
    paths: &Paths,
    m: &Manifest,
    backup: &[(PathBuf, PathBuf)],
    hang_at: Option<&str>,
    tr: &mut Tracker,
) -> Result<StatusReport> {
    let _ = platform::stop(m);
    hang_point(hang_at, "rolling_back", tr);
    restore(backup)?;
    m.save()?;
    platform::start(m)?;
    let to = tr.st.to_version.clone().unwrap_or_default();
    wait_healthy(paths, m, &m.version, &to).await
}

/// Write back every backed-up file whose content differs (a running image is moved aside
/// on Windows).
fn restore(backup: &[(PathBuf, PathBuf)]) -> Result<()> {
    for (dst, b) in backup {
        let bytes = std::fs::read(b).with_context(|| format!("reading backup {}", b.display()))?;
        if std::fs::read(dst).is_ok_and(|cur| cur == bytes) {
            continue;
        }
        platform::put(&bytes, dst)?;
    }
    Ok(())
}

const STALE_INSTANCE: &str = "a stale instance answers";

/// Wait until the local daemon answers (with `want` as its version, if given). An answer
/// as `stale` ends the wait at once with an error containing [`STALE_INSTANCE`].
async fn wait_version(
    paths: &Paths,
    want: Option<&str>,
    stale: Option<&str>,
    timeout: Duration,
) -> Result<StatusReport> {
    let t0 = Instant::now();
    let mut last = None;
    loop {
        if let Ok(IpcResponse::Status(r)) = ipc::request_timeout(
            paths,
            &IpcRequest::Status { device: None },
            Duration::from_secs(2),
        )
        .await
        {
            if want.is_none_or(|w| w == r.version) {
                return Ok(r);
            }
            // Give a just-started instance a moment: the old one may still be exiting.
            if stale == Some(r.version.as_str()) && t0.elapsed() > Duration::from_secs(5) {
                bail!(
                    "{STALE_INSTANCE} (enishi {}), expected {}",
                    r.version,
                    want.unwrap_or("?")
                );
            }
            last = Some(r.version);
        }
        if t0.elapsed() > timeout {
            match last {
                Some(v) => bail!(
                    "the daemon answers as enishi {v}, expected {}",
                    want.unwrap_or("?")
                ),
                None => bail!("the daemon did not answer within {} s", timeout.as_secs()),
            }
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
}

/// Is the updater recorded in `st` still running? Without a recorded pid (an updater
/// older than 0.1.3, or one killed before it recorded itself) it counts as alive until
/// the record goes stale.
fn updater_alive(st: &Status) -> bool {
    match (st.updater_pid, &st.updater_exe) {
        (Some(pid), Some(exe)) => pid != std::process::id() && platform::process_alive(pid, exe),
        _ => now_ms().saturating_sub(st.last_at()) < STALE_MS,
    }
}

/// The transient unit / one-shot task that runs stage 2 of update `id`.
fn updater_unit(name: &str, id: &str) -> String {
    format!("{name}-update-{}", id.split('-').next().unwrap_or("x"))
}

/// The last phase the updater itself reached.
fn last_step(st: &Status) -> String {
    st.phases
        .iter()
        .rev()
        .find(|p| p.phase != "recovering")
        .map(|p| p.phase.clone())
        .unwrap_or_default()
}

/// What a recovery found running.
enum Running {
    /// The daemon answers with this version.
    Version(String),
    /// No daemon answers, even after trying to start it.
    Nothing,
}

/// Finish an update whose updater died, given what runs now. Never stops a daemon that
/// answers: the device keeps whatever works, and the record and the files on disk are made
/// to agree with it.
async fn settle(paths: &Paths, tr: &mut Tracker, running: Running, in_daemon: bool) -> Result<()> {
    let name = tr.st.name.clone();
    let from = tr.st.from_version.clone();
    let to = tr.st.to_version.clone().unwrap_or_default();
    let last = last_step(&tr.st);
    let swapped = tr.st.reached("swapped");
    // A killed updater never deleted its one-shot task (Windows; no-op on Linux).
    platform::delete_task(&updater_unit(&name, &tr.st.id));
    let who = if in_daemon {
        "the restarted daemon"
    } else {
        "the recovery"
    };
    let set_version = |v: &str| -> Result<()> {
        if let Some(mut m) = Manifest::load(&name)? {
            m.version = v.to_string();
            m.save()?;
        }
        Ok(())
    };
    match running {
        Running::Version(v) if swapped && v == to => {
            set_version(&v)?;
            tr.end(
                State::Done,
                "done",
                format!(
                    "completed by {who}: the updater stopped after `{last}`, the new daemon answers as enishi {v}"
                ),
            );
        }
        Running::Version(v) if v == from => {
            restore(&tr.st.backup.clone())?;
            set_version(&v)?;
            let (state, phase) = if swapped {
                (State::RolledBack, "rolled_back")
            } else {
                (State::Failed, "failed")
            };
            tr.end(
                state,
                phase,
                format!(
                    "the updater stopped after `{last}`; {who} kept enishi {v} (previous binaries in place)"
                ),
            );
        }
        Running::Version(v) => {
            tr.end(
                State::Failed,
                "failed",
                format!(
                    "the updater stopped after `{last}`; the daemon answers as enishi {v} (expected {to} or {from})"
                ),
            );
        }
        Running::Nothing => {
            // Only the out-of-daemon recovery gets here: put the old binaries back.
            let m = Manifest::load(&name)?
                .with_context(|| format!("no install record for {name:?}"))?;
            let _ = platform::stop(&m);
            let res = async {
                restore(&tr.st.backup.clone())?;
                set_version(&from)?;
                let mut m = m.clone();
                m.version = from.clone();
                platform::start(&m)?;
                wait_version(paths, Some(&from), None, HEALTH_TIMEOUT).await
            }
            .await;
            match res {
                Ok(r) => tr.end(
                    State::RolledBack,
                    "rolled_back",
                    format!(
                        "the updater stopped after `{last}` and no daemon answered; {who} restored the previous binaries, daemon answers: {}",
                        describe(&r)
                    ),
                ),
                Err(e) => tr.end(State::RollbackFailed, "rollback_failed", format!("{e:#}")),
            }
        }
    }
    Ok(())
}

/// `update --recover` (Linux: the updater unit's ExecStopPost, i.e. right after the
/// updater exits for any reason): finish or roll back an interrupted update, make sure a
/// daemon runs, then clean the staging dir.
async fn recover(paths: &Paths, args: UpdateArgs) -> Result<ExitCode> {
    let name = args.name.clone().context("--recover needs --name")?;
    let Some(st) = read_status(paths) else {
        cleanup_staging(&name);
        return Ok(ExitCode::SUCCESS);
    };
    if st.finished() || args.id.as_ref().is_some_and(|id| *id != st.id) {
        if !st.finished() {
            return Ok(ExitCode::SUCCESS); // another update runs now
        }
        cleanup_staging(&name);
        return Ok(ExitCode::SUCCESS);
    }
    if updater_alive(&st) && st.updater_pid.is_some() {
        return Ok(ExitCode::SUCCESS);
    }
    let mut tr = Tracker {
        file: paths.update_status(),
        log: paths.update_log(),
        st,
        echo: false,
    };
    let last = last_step(&tr.st);
    tr.phase(
        "recovering",
        format!(
            "the updater (pid {}) exited without finishing after `{last}`",
            tr.st.updater_pid.map_or("?".into(), |p| p.to_string())
        ),
    );
    let mut running = running_version(paths).await;
    if running.is_none()
        && let Some(m) = Manifest::load(&name)?
    {
        // Stopped mid-update: start whatever is installed and see what answers.
        match platform::start(&m) {
            Ok(d) => tr.log(&format!("recovery: {d}")),
            Err(e) => tr.log(&format!("recovery: start failed: {e:#}")),
        }
        running = wait_version(paths, None, None, HEALTH_TIMEOUT)
            .await
            .ok()
            .map(|r| r.version);
    }
    let running = running.map_or(Running::Nothing, Running::Version);
    settle(paths, &mut tr, running, false).await?;
    cleanup_staging(&name);
    Ok(result_code(&tr.st))
}

/// Daemon start hook (`enishi up` of an installed daemon): if the last update is still
/// marked running, wait while its updater lives; when it is gone without finishing
/// (killed), complete the record from this daemon's point of view — it runs and answers,
/// so it never needs to be stopped. Then delete the staging dir (on Windows the updater's
/// own image can only go once it has exited).
pub async fn after_daemon_start(paths: Paths) {
    let Some(m) = own_install() else { return };
    let Ok(ip) = instance_paths(&m) else { return };
    if ip.config_file != paths.config_file {
        return;
    }
    let me = env!("CARGO_PKG_VERSION");
    let t0 = Instant::now();
    // Let this daemon bind its IPC endpoint first.
    tokio::time::sleep(Duration::from_secs(2)).await;
    loop {
        let st = read_status(&ip);
        match st {
            Some(st) if !st.finished() => {
                // Leave a fresh record to the updater's own recovery (Linux ExecStopPost).
                let quiet = now_ms().saturating_sub(st.last_at()) > 5_000;
                if quiet && !updater_alive(&st) {
                    let answers = running_version(&ip).await;
                    if answers.as_deref() == Some(me) {
                        let mut tr = Tracker {
                            file: ip.update_status(),
                            log: ip.update_log(),
                            st,
                            echo: false,
                        };
                        tr.phase("recovering", "the updater is gone; this daemon is up");
                        if let Err(e) =
                            settle(&ip, &mut tr, Running::Version(me.into()), true).await
                        {
                            tr.log(&format!("recovery by the daemon failed: {e:#}"));
                        }
                        continue;
                    }
                }
            }
            _ => {
                if cleanup_staging(&m.name).is_empty() {
                    return;
                }
            }
        }
        if t0.elapsed() > Duration::from_secs(20 * 60) {
            return;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

/// `enishi -d <dev> update …`.
async fn remote(paths: &Paths, device: String, args: UpdateArgs) -> Result<ExitCode> {
    let status_req = IpcRequest::UpdateStatus {
        device: Some(device.clone()),
    };
    if args.status || args.check {
        return match ipc::request_timeout(paths, &status_req, Duration::from_secs(20)).await? {
            IpcResponse::UpdateStatus {
                device,
                version,
                status,
            } => {
                if args.check {
                    return check_report(&device, &version, Some(&version)).await;
                }
                println!("{device}: enishi {version}");
                match status.as_deref().map(serde_json::from_str::<Status>) {
                    Some(Ok(s)) => {
                        print_status(&s);
                        Ok(result_code(&s))
                    }
                    Some(Err(e)) => bail!("{device}: unreadable update status: {e}"),
                    None => {
                        println!("  no update recorded");
                        Ok(ExitCode::SUCCESS)
                    }
                }
            }
            IpcResponse::Error { code, message } => {
                eprintln!("enishi: {message}");
                Ok(crate::code(code))
            }
            other => bail!("unexpected reply {other:?}"),
        };
    }
    if args.name.is_some() || args.force {
        bail!("--name/--force apply to local updates only");
    }
    let req = IpcRequest::Update {
        device: Some(device.clone()),
        version: args.version.clone(),
        from_file: args
            .from_file
            .as_ref()
            .map(|f| f.to_string_lossy().into_owned()),
    };
    let t0 = Instant::now();
    let (device, id) = match ipc::request_timeout(paths, &req, Duration::from_secs(30)).await? {
        IpcResponse::UpdateStarted { device, id } => (device, id),
        IpcResponse::Error { code, message } => {
            eprintln!("enishi: {message}");
            return Ok(crate::code(code));
        }
        other => bail!("unexpected reply {other:?}"),
    };
    println!("{device}: updater started (id {id})");
    if args.no_wait {
        println!("follow with `enishi -d {device} update --status`");
        return Ok(ExitCode::SUCCESS);
    }
    let timeout = Duration::from_secs(args.timeout);
    let el = |t0: Instant| format!("[{:>5.1}s]", t0.elapsed().as_secs_f64());
    let mut shown = 0usize;
    let mut online = true;
    loop {
        tokio::time::sleep(Duration::from_millis(1000)).await;
        match ipc::request_timeout(paths, &status_req, Duration::from_secs(10)).await {
            Ok(IpcResponse::UpdateStatus {
                version, status, ..
            }) => {
                if !online {
                    println!("{} {device} is back online (enishi {version})", el(t0));
                    online = true;
                }
                let st = status
                    .as_deref()
                    .and_then(|s| serde_json::from_str::<Status>(s).ok());
                if let Some(s) = st.filter(|s| s.id == id) {
                    // Device-side timestamps: phases logged while the link was down arrive
                    // together but keep their real offsets.
                    let p0 = s.phases.first().map(|p| p.at).unwrap_or(0);
                    for p in &s.phases[shown.min(s.phases.len())..] {
                        println!(
                            "  +{:>6.1}s  {:<13} {}",
                            p.at.saturating_sub(p0) as f64 / 1000.0,
                            p.phase,
                            p.detail
                        );
                    }
                    shown = s.phases.len();
                    if s.finished() {
                        print_result(&s, Some(&version));
                        if s.state == State::Done && s.to_version.as_deref() != Some(&version) {
                            eprintln!("enishi: but {device} reports enishi {version}");
                            return Ok(ExitCode::FAILURE);
                        }
                        return Ok(result_code(&s));
                    }
                }
            }
            Ok(IpcResponse::Error { code, message }) => {
                if online {
                    println!(
                        "{} link down ({message}) — expected while the daemon restarts",
                        el(t0)
                    );
                    online = false;
                }
                if code == exit::USAGE {
                    eprintln!("enishi: {message}");
                    return Ok(crate::code(code));
                }
            }
            Ok(other) => bail!("unexpected reply {other:?}"),
            Err(e) => {
                if online {
                    println!("{} local daemon not answering: {e}", el(t0));
                    online = false;
                }
            }
        }
        if t0.elapsed() > timeout {
            eprintln!(
                "enishi: no result after {} s; check later with `enishi -d {device} update --status`",
                timeout.as_secs()
            );
            return Ok(ExitCode::FAILURE);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("enishi-ff-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn ipaths_in(d: &Path) -> Paths {
        Paths::resolve(Some(&d.join("enishi.toml"))).unwrap()
    }

    /// Write `name` (+ the Windows companion) into `d`, signed or not.
    fn put(d: &Path, name: &str, version: Option<&str>) -> PathBuf {
        use crate::install::sig::tests::sign;
        let mut files = vec![(d.join(name), fetch::asset_name().unwrap())];
        if let Some(g) = fetch::gui_asset_name() {
            files.push((crate::install::gui_companion(&d.join(name)).unwrap(), g));
        }
        for (p, asset) in &files {
            std::fs::write(p, b"binary").unwrap();
            if let Some(v) = version {
                let s = sign(b"binary", &format!("timestamp:1 file:{asset} version:{v}"));
                std::fs::write(crate::install::sig::sig_path(p), s).unwrap();
            }
        }
        files[0].0.clone()
    }

    #[test]
    fn from_file_needs_signature_or_local_consent() {
        let d = scratch("sig");
        let ip = ipaths_in(&d);
        let args = UpdateArgs::default();
        // Signed: accepted, the signed version is reported.
        let f = put(&d, "enishi-new", Some("0.1.3"));
        let src = read_from_file(&f, &args, "local", &ip).unwrap();
        assert_eq!(src.signed.as_deref(), Some("0.1.3"));
        assert_eq!(src.gui.is_some(), cfg!(windows));
        // Tampered after signing: refused.
        std::fs::write(&f, b"binarY").unwrap();
        let e = read_from_file(&f, &args, "local", &ip).err().unwrap();
        assert!(format!("{e:#}").contains("does not match"), "{e:#}");
        // Unsigned: refused without --allow-unsigned.
        let f = put(&d, "enishi-dev", None);
        let e = read_from_file(&f, &args, "local", &ip).err().unwrap();
        assert!(format!("{e:#}").contains("--allow-unsigned"), "{e:#}");
        // --allow-unsigned from a peer/exec caller: refused and audited.
        let allow = UpdateArgs {
            allow_unsigned: true,
            ..UpdateArgs::default()
        };
        let e = read_from_file(&f, &allow, "peer:evil", &ip).err().unwrap();
        assert!(format!("{e:#}").contains("refused for peer:evil"), "{e:#}");
        let audit = std::fs::read_to_string(d.join("audit.jsonl")).unwrap();
        assert!(audit.contains("unsigned-update") && audit.contains("not a local caller"));
        // Local but no terminal (cargo test has none on unix): refused, nothing staged.
        #[cfg(unix)]
        if !std::io::IsTerminal::is_terminal(&std::io::stdin()) {
            let e = read_from_file(&f, &allow, "local", &ip).err().unwrap();
            assert!(format!("{e:#}").contains("interactive terminal"), "{e:#}");
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn status_roundtrip_and_states() {
        let s = Status {
            id: "abc-1".into(),
            name: "enishi".into(),
            origin: "peer:server".into(),
            state: State::RolledBack,
            from_version: "0.1.0".into(),
            to_version: Some("0.1.1".into()),
            source: "file /tmp/x".into(),
            phases: vec![Phase {
                phase: "stopped".into(),
                at: 5,
                detail: String::new(),
            }],
            error: Some("boom".into()),
            ..Default::default()
        };
        let j = serde_json::to_string(&s).unwrap();
        assert!(j.contains("\"rolled_back\""), "{j}");
        assert!(!j.contains("\"detail\""), "empty detail omitted: {j}");
        assert_eq!(serde_json::from_str::<Status>(&j).unwrap(), s);
        assert!(s.finished());
        assert_eq!(result_code(&s), ExitCode::FAILURE);
        assert_eq!(clock(3_723_004), "01:02:03.004Z");
    }

    #[test]
    fn journal_is_compatible_and_tells_a_dead_updater() {
        // An update.json written by ≤ 0.1.3-rc.2 (no journal fields) still parses.
        let old = r#"{"id":"a-1","name":"enishi","origin":"peer:server","state":"running","from_version":"0.1.3-rc.1","to_version":"0.1.3-rc.2","source":"x","phases":[{"phase":"stopped","at":1}],"error":null}"#;
        let mut st: Status = serde_json::from_str(old).unwrap();
        assert!(st.backup.is_empty() && st.updater_pid.is_none());
        // No pid recorded: alive until the record is stale.
        assert!(!updater_alive(&st), "phase at t=1 is long stale");
        st.phases[0].at = now_ms();
        assert!(
            updater_alive(&st),
            "fresh record without a pid counts as alive"
        );
        // A recorded pid that runs another image, or this process itself: not the updater.
        st.updater_pid = Some(std::process::id());
        st.updater_exe = std::env::current_exe().ok();
        assert!(!updater_alive(&st), "a recovery never waits for itself");
        st.updater_pid = Some(u32::MAX - 1);
        assert!(!updater_alive(&st), "dead pid");
        // The journal round-trips; recovering phases are not the updater's last step.
        st.backup = vec![("/i/enishi".into(), "/s/backup/enishi".into())];
        st.phases.push(Phase {
            phase: "recovering".into(),
            at: now_ms(),
            detail: String::new(),
        });
        let j = serde_json::to_string(&st).unwrap();
        assert_eq!(serde_json::from_str::<Status>(&j).unwrap(), st);
        assert_eq!(last_step(&st), "stopped");
        assert!(st.reached("stopped") && !st.reached("swapped"));
        assert_eq!(updater_unit("enishi", "1a2b-99"), "enishi-update-1a2b");
    }

    #[test]
    fn staged_updater_is_the_release_asset() {
        let d = Path::new("/x/update/enishi");
        let new = staged_path(d).unwrap();
        assert_eq!(new.file_name(), Some(fetch::asset_name().unwrap().as_ref()));
        let up = updater_of(&new);
        if cfg!(windows) {
            assert_eq!(
                up.file_name(),
                Some(std::ffi::OsStr::new("enishiw-x86_64-pc-windows-msvc.exe"))
            );
        } else {
            assert_eq!(up, new);
        }
    }

    #[test]
    fn fail_points() {
        assert!(fail_point(Some("swap"), "swap").is_err());
        assert!(fail_point(Some("swap"), "stop").is_ok());
        assert!(fail_point(None, "start").is_ok());
    }

    #[test]
    fn tracker_resume_and_stale_guard() {
        let dir = std::env::temp_dir().join(format!("enishi-upd-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let paths = Paths::resolve(Some(&dir.join("enishi.toml"))).unwrap();
        let fresh = |id: &str| Status {
            id: id.into(),
            name: "t".into(),
            origin: "local".into(),
            state: State::Running,
            from_version: "0.1.0".into(),
            to_version: None,
            source: String::new(),
            phases: vec![],
            error: None,
            ..Default::default()
        };
        let mut t = Tracker::create(&paths, fresh("a"), false).unwrap();
        t.phase("downloaded", "x");
        assert!(check_not_running(&paths, None).is_err(), "running blocks");
        assert!(
            check_not_running(&paths, Some("a")).is_ok(),
            "own id passes"
        );
        let mut t2 = Tracker::resume(&paths, "a", || fresh("zzz"), false).unwrap();
        assert_eq!(t2.st.phases.len(), 1, "resumed the same record");
        t2.end(State::Done, "done", "ok");
        assert!(
            check_not_running(&paths, None).is_ok(),
            "finished does not block"
        );
        t.reload();
        assert_eq!(t.st.state, State::Done);
        let t3 = Tracker::resume(&paths, "b", || fresh("b"), false).unwrap();
        assert!(t3.st.phases.is_empty(), "other id starts fresh");
        assert!(
            std::fs::read_to_string(paths.update_log())
                .unwrap()
                .contains("downloaded: x")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
