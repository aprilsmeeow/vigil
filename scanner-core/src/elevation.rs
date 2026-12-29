//! Opt-in "Always run as admin (no prompt)".
//!
//! After one UAC approval, Vigil copies itself into an admin-only folder under Program Files
//! and registers a Task Scheduler task that starts that copy elevated. Later non-elevated
//! launches run the task and exit. The task never points at a user-writable location.

use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const DIR_NAME: &str = "Vigil Elevated";
pub const EXE_NAME: &str = "Vigil.exe";
const MANIFEST: &str = "elevated.json";
const DISMISSED: &str = "admin_refresh_dismissed";

pub const TASK_OPEN: &str = "\\Vigil\\Vigil (Admin)";
pub const TASK_LOGON: &str = "\\Vigil\\Vigil (Admin, sign-in)";

pub const FLAG_TASK: &str = "--elevated-task";
pub const FLAG_TRAY: &str = "--tray";
pub const FLAG_SETUP: &str = "--admin-setup";
pub const FLAG_REMOVE: &str = "--admin-remove";
const FLAG_WAIT: &str = "--wait-pid=";
const FLAG_USER: &str = "--for-user=";

// ---------------------------------------------------------------- pure logic

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Request {
    Enable,
    Disable,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LaunchArgs {
    pub from_task: bool,
    pub tray: bool,
    pub request: Option<Request>,
    pub wait_pid: Option<u32>,
    pub for_user: Option<String>,
}

impl LaunchArgs {
    pub fn parse<S: AsRef<str>>(args: &[S]) -> Self {
        let mut a = Self::default();
        for arg in args.iter().map(|s| s.as_ref()) {
            match arg {
                FLAG_TASK => a.from_task = true,
                FLAG_TRAY => a.tray = true,
                FLAG_SETUP => a.request = Some(Request::Enable),
                FLAG_REMOVE => a.request = Some(Request::Disable),
                _ => {
                    if let Some(v) = arg.strip_prefix(FLAG_WAIT) {
                        a.wait_pid = v.parse().ok();
                    } else if let Some(v) = arg.strip_prefix(FLAG_USER) {
                        a.for_user = valid_sid(v).then(|| v.to_string());
                    }
                }
            }
        }
        a
    }
}

pub fn request_args(req: Request, pid: u32, sid: &str) -> String {
    let flag = if req == Request::Enable { FLAG_SETUP } else { FLAG_REMOVE };
    format!("{} {}{} {}{}", flag, FLAG_WAIT, pid, FLAG_USER, sid)
}

pub fn valid_sid(s: &str) -> bool {
    s.starts_with("S-1-") && s.len() < 200 && s[4..].chars().all(|c| c.is_ascii_digit() || c == '-')
}

/// Record kept inside the protected folder. Its presence means the feature is on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    pub version: String,
    pub sha256: String,
    pub user_sid: String,
    pub source_exe: String,
    pub logon: bool,
}

fn version_parts(v: &str) -> Option<Vec<u64>> {
    let core = v.trim().trim_start_matches('v').split(['-', '+']).next()?;
    let mut p: Vec<u64> = core.split('.').map(|x| x.parse().ok()).collect::<Option<_>>()?;
    while p.len() < 3 {
        p.push(0);
    }
    Some(p)
}

/// Compares dotted versions numerically. An unreadable version counts as oldest.
pub fn compare_versions(a: &str, b: &str) -> Ordering {
    match (version_parts(a), version_parts(b)) {
        (Some(a), Some(b)) => a.cmp(&b),
        (Some(_), None) => Ordering::Greater,
        (None, Some(_)) => Ordering::Less,
        (None, None) => Ordering::Equal,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Off,
    On,
    NeedsRefresh,
}

/// copy_version is None when the feature is off.
pub fn state_for(copy_version: Option<&str>, current: &str, task_exists: bool) -> State {
    match copy_version {
        None => State::Off,
        Some(v) if !task_exists || compare_versions(v, current) == Ordering::Less => State::NeedsRefresh,
        Some(_) => State::On,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Startup {
    /// Open this process normally.
    Normal,
    /// This is the elevated copy started by the task.
    Elevated { tray: bool },
    /// Carry out a setup or removal request approved through UAC.
    Apply(Request),
    /// Start the task and exit.
    Handoff,
}

pub struct StartupCtx<'a> {
    pub args: &'a LaunchArgs,
    pub elevated: bool,
    pub running_copy: bool,
    pub copy_version: Option<&'a str>,
    pub current: &'a str,
}

pub fn decide_startup(c: &StartupCtx) -> Startup {
    if let (Some(r), true, false) = (c.args.request, c.elevated, c.args.from_task) {
        return Startup::Apply(r);
    }
    // Loop guard: anything started by the task, or the copy itself, never starts the task again.
    if c.args.from_task || c.running_copy {
        return if c.elevated && c.running_copy { Startup::Elevated { tray: c.args.tray } } else { Startup::Normal };
    }
    if c.elevated || c.args.request.is_some() {
        return Startup::Normal;
    }
    match state_for(c.copy_version, c.current, true) {
        State::On => Startup::Handoff,
        _ => Startup::Normal,
    }
}

/// Runs the task; true means this process should exit. Failure falls back to a normal start.
pub fn handoff(run_task: impl FnOnce() -> Result<(), String>) -> bool {
    match run_task() {
        Ok(()) => {
            crate::diag::log("admin mode: handed off to the elevated task");
            true
        }
        Err(e) => {
            crate::diag::log(format!("admin mode: could not start the elevated task, opening normally: {}", e));
            false
        }
    }
}

pub fn wants_logon(start_in_tray: bool, sentry: bool) -> bool {
    start_in_tray || sentry
}

pub fn should_prompt(state: State, current: &str, dismissed: Option<&str>) -> bool {
    state == State::NeedsRefresh && dismissed.map(str::trim) != Some(current)
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&apos;")
}

/// Task Scheduler definition. grant_run lets the same user start the task without elevation.
pub fn task_xml(exe: &str, sid: &str, logon: bool, grant_run: bool) -> String {
    let dir = exe.rsplit_once('\\').map_or("", |(d, _)| d);
    let (exe, dir, sid) = (xml_escape(exe), xml_escape(dir), xml_escape(sid));
    let (uri, desc, triggers, args) = if logon {
        (TASK_LOGON, "Starts Vigil in the tray with admin rights at sign-in.",
         format!("<Triggers><LogonTrigger><Enabled>true</Enabled><UserId>{sid}</UserId></LogonTrigger></Triggers>"),
         format!("{} {}", FLAG_TASK, FLAG_TRAY))
    } else {
        (TASK_OPEN, "Opens Vigil with admin rights when the user starts it.", "<Triggers />".to_string(), FLAG_TASK.to_string())
    };
    let sd = if grant_run {
        format!("<SecurityDescriptor>D:(A;;FA;;;BA)(A;;FA;;;SY)(A;;GRGX;;;{sid})</SecurityDescriptor>")
    } else {
        String::new()
    };
    let uri = xml_escape(uri);
    format!(r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Author>Vigil</Author><Description>{desc}</Description><URI>{uri}</URI>{sd}</RegistrationInfo>
  {triggers}
  <Principals><Principal id="Author"><UserId>{sid}</UserId><LogonType>InteractiveToken</LogonType><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
  <Settings>
    <MultipleInstancesPolicy>Parallel</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>false</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings><StopOnIdleEnd>false</StopOnIdleEnd><RestartOnIdle>false</RestartOnIdle></IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>5</Priority>
  </Settings>
  <Actions Context="Author"><Exec><Command>"{exe}"</Command><Arguments>{args}</Arguments><WorkingDirectory>{dir}</WorkingDirectory></Exec></Actions>
</Task>
"#)
}

pub fn utf16_with_bom(s: &str) -> Vec<u8> {
    let mut out = vec![0xFF, 0xFE];
    out.extend(s.encode_utf16().flat_map(|u| u.to_le_bytes()));
    out
}

/// Copies src to dst and confirms the SHA-256 matches. A locked dst is moved aside.
pub fn install_copy(src: &Path, dst: &Path) -> Result<String, String> {
    let bytes = fs::read(src).map_err(|e| format!("Could not read {}: {}", src.display(), e))?;
    let want = crate::quarantine::sha256_hex(&bytes);
    let tmp = dst.with_extension("new");
    fs::write(&tmp, &bytes).map_err(|e| format!("Could not write the protected copy: {}", e))?;
    let got = fs::read(&tmp).map(|b| crate::quarantine::sha256_hex(&b)).unwrap_or_default();
    if got != want {
        let _ = fs::remove_file(&tmp);
        return Err("The protected copy failed its SHA-256 check.".into());
    }
    if dst.exists() && fs::remove_file(dst).is_err() {
        let aside = dst.with_extension(format!("old-{}", uuid::Uuid::new_v4().simple()));
        fs::rename(dst, &aside).map_err(|e| format!("Could not replace the old protected copy: {}", e))?;
        os::delete_on_reboot(&aside);
    }
    fs::rename(&tmp, dst).map_err(|e| format!("Could not place the protected copy: {}", e))?;
    Ok(want)
}

pub fn read_manifest(dir: &Path) -> Option<Manifest> {
    serde_json::from_slice(&fs::read(dir.join(MANIFEST)).ok()?).ok()
}

pub fn write_manifest(dir: &Path, m: &Manifest) -> Result<(), String> {
    let json = serde_json::to_vec_pretty(m).map_err(|e| e.to_string())?;
    fs::write(dir.join(MANIFEST), json).map_err(|e| format!("Could not save admin mode settings: {}", e))
}

// ---------------------------------------------------------------- runtime

#[derive(Debug, Clone, Serialize)]
pub struct AdminStatus {
    pub supported: bool,
    pub state: State,
    pub elevated: bool,
    pub copy_version: Option<String>,
    pub current_version: String,
    pub prompt_refresh: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Boot {
    Exit,
    Run { tray: bool },
}

static LAST_ERROR: Mutex<Option<String>> = Mutex::new(None);
static LOCK: Mutex<()> = Mutex::new(());

fn set_error(e: String) {
    crate::diag::log(format!("admin mode: {}", e));
    *LAST_ERROR.lock().unwrap_or_else(|p| p.into_inner()) = Some(e);
}

pub fn protected_dir() -> Option<PathBuf> {
    os::program_files().map(|p| p.join(DIR_NAME))
}

pub fn is_protected_path(p: &Path) -> bool {
    protected_dir().is_some_and(|d| crate::selfguard::is_under(p, &d))
}

fn running_copy() -> bool {
    std::env::current_exe().is_ok_and(|e| is_protected_path(&e))
}

/// The manifest, if the feature is on for this user.
fn active() -> Option<Manifest> {
    let m = read_manifest(&protected_dir()?)?;
    (os::user_sid().ok()? == m.user_sid).then_some(m)
}

/// Where non-elevated launchers (Run key, scheduled scans) should point.
pub fn launcher_exe() -> Option<PathBuf> {
    if running_copy() {
        return protected_dir().and_then(|d| read_manifest(&d)).map(|m| PathBuf::from(m.source_exe));
    }
    std::env::current_exe().ok()
}

fn prefs(data_dir: &Path) -> (bool, bool) {
    crate::settings::SettingsStore::new(data_dir)
        .and_then(|s| s.load())
        .map(|s| (s.start_in_tray_at_signin, s.watch_mode_enabled))
        .unwrap_or((false, false))
}

pub fn status(data_dir: &Path) -> AdminStatus {
    let m = active();
    let exists = m.is_some() && (running_copy() || os::task_exists(TASK_OPEN));
    let state = state_for(m.as_ref().map(|m| m.version.as_str()), APP_VERSION, exists);
    let dismissed = fs::read_to_string(data_dir.join(DISMISSED)).ok();
    AdminStatus {
        supported: cfg!(windows),
        state,
        elevated: crate::behavior::is_process_elevated(),
        copy_version: m.map(|m| m.version),
        current_version: APP_VERSION.into(),
        prompt_refresh: should_prompt(state, APP_VERSION, dismissed.as_deref()),
        error: LAST_ERROR.lock().unwrap_or_else(|p| p.into_inner()).take(),
    }
}

pub fn dismiss_refresh(data_dir: &Path) -> Result<(), String> {
    crate::diag::log(format!("admin mode: refresh to {} postponed", APP_VERSION));
    fs::write(data_dir.join(DISMISSED), APP_VERSION).map_err(|e| e.to_string())
}

fn enable(data_dir: &Path) -> Result<(), String> {
    let dir = protected_dir().ok_or("Could not locate Program Files.")?;
    let sid = os::user_sid()?;
    let previous = read_manifest(&dir);
    if previous.as_ref().is_some_and(|m| m.user_sid != sid) {
        return Err("Admin mode is already set up for another Windows account on this PC.".into());
    }
    fs::create_dir_all(&dir).map_err(|e| format!("Could not create {}: {}", dir.display(), e))?;
    let src = std::env::current_exe().map_err(|e| e.to_string())?;
    let dst = dir.join(EXE_NAME);
    let (tray, sentry) = prefs(data_dir);
    let logon = wants_logon(tray, sentry);
    let result = (|| {
        let (sha256, source_exe, version) = match (&previous, running_copy()) {
            (Some(p), true) => (p.sha256.clone(), p.source_exe.clone(), p.version.clone()),
            _ => (install_copy(&src, &dst)?, src.to_string_lossy().into_owned(), APP_VERSION.to_string()),
        };
        crate::diag::log(format!("admin mode: protected copy verified at {} (sha256 {})", dst.display(), sha256));
        let exe = dst.to_string_lossy().into_owned();
        os::create_task(&dir, TASK_OPEN, &exe, &sid, false)?;
        if logon {
            os::create_task(&dir, TASK_LOGON, &exe, &sid, true)?;
        } else {
            os::delete_task(TASK_LOGON)?;
        }
        write_manifest(&dir, &Manifest { version, sha256, user_sid: sid.clone(), source_exe, logon })
    })();
    if let Err(e) = result {
        if previous.is_none() {
            let _ = os::delete_task(TASK_OPEN);
            let _ = os::delete_task(TASK_LOGON);
            let _ = fs::remove_dir_all(&dir);
        }
        return Err(e);
    }
    let _ = crate::watch::set_start_in_tray_at_signin(false);
    crate::diag::log(format!("admin mode: enabled (sign-in task: {})", logon));
    Ok(())
}

/// Removes everything and returns the original executable, if it still exists.
fn disable(data_dir: &Path) -> Result<Option<PathBuf>, String> {
    let dir = protected_dir().ok_or("Could not locate Program Files.")?;
    let source = read_manifest(&dir).map(|m| PathBuf::from(m.source_exe)).filter(|p| p.is_file());
    let in_use = running_copy();
    os::delete_task(TASK_LOGON)?;
    os::delete_task(TASK_OPEN)?;
    let _ = fs::remove_file(dir.join(MANIFEST));
    if in_use {
        os::remove_dir_later(&dir);
    } else if dir.exists() {
        if let Err(e) = fs::remove_dir_all(&dir) {
            crate::diag::log(format!("admin mode: cleanup deferred: {}", e));
            os::remove_dir_later(&dir);
        }
    }
    if prefs(data_dir).0 {
        let target = if in_use { source.clone() } else { std::env::current_exe().ok() };
        if let Some(t) = target {
            crate::watch::set_tray_autostart_for(&t)?;
        }
    }
    crate::diag::log("admin mode: disabled");
    Ok(source)
}

/// Keeps the sign-in task in step with the tray and Sentry settings.
/// Returns true when admin mode owns autostart, so no Run key should be written.
pub fn sync_autostart(start_in_tray: bool, sentry: bool) -> Result<bool, String> {
    let _g = LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let (Some(mut m), Some(dir)) = (active(), protected_dir()) else { return Ok(false) };
    let want = wants_logon(start_in_tray, sentry);
    if want != m.logon {
        if !crate::behavior::is_process_elevated() {
            return Err("Open Vigil as admin to change sign-in startup while admin mode is on.".into());
        }
        if want {
            os::create_task(&dir, TASK_LOGON, &dir.join(EXE_NAME).to_string_lossy(), &m.user_sid, true)?;
        } else {
            os::delete_task(TASK_LOGON)?;
        }
        m.logon = want;
        write_manifest(&dir, &m)?;
        crate::diag::log(format!("admin mode: sign-in task {}", if want { "added" } else { "removed" }));
    }
    Ok(true)
}

pub fn reconcile(data_dir: &Path) {
    let (tray, sentry) = prefs(data_dir);
    if let Err(e) = sync_autostart(tray, sentry) {
        crate::diag::log(format!("admin mode: {}", e));
    }
}

/// Handles the toggle. Returns true when this process should exit because another takes over.
pub fn toggle(data_dir: &Path, on: bool) -> Result<bool, String> {
    let req = if on { Request::Enable } else { Request::Disable };
    crate::diag::log(format!("admin mode: user requested {:?}", req));
    if !crate::behavior::is_process_elevated() {
        let args = request_args(req, std::process::id(), &os::user_sid()?);
        return crate::behavior::relaunch_as_admin_with(&args).map(|_| true).map_err(|e| {
            crate::diag::log(format!("admin mode: {}", e));
            e
        });
    }
    let _g = LOCK.lock().unwrap_or_else(|p| p.into_inner());
    apply(data_dir, req).map_err(|e| {
        crate::diag::log(format!("admin mode: {}", e));
        e
    })
}

fn apply(data_dir: &Path, req: Request) -> Result<bool, String> {
    match req {
        Request::Enable => {
            enable(data_dir)?;
            Ok(!running_copy() && handoff(|| os::run_task(TASK_OPEN)))
        }
        Request::Disable => {
            let in_use = running_copy();
            let source = disable(data_dir)?;
            if !in_use {
                return Ok(false);
            }
            match source {
                Some(s) => Ok(os::open_unelevated(&s).is_ok()),
                None => Ok(false),
            }
        }
    }
}

/// Decides, before any window exists, whether this process continues.
pub fn boot(data_dir: &Path) -> Boot {
    if !cfg!(windows) {
        return Boot::Run { tray: false };
    }
    let raw: Vec<String> = std::env::args_os().skip(1).map(|a| a.to_string_lossy().into_owned()).collect();
    let args = LaunchArgs::parse(&raw);
    let manifest = active();
    if manifest.is_none() && args == LaunchArgs::default() {
        return Boot::Run { tray: false };
    }
    crate::diag::init(data_dir);
    let elevated = crate::behavior::is_process_elevated();
    let decision = decide_startup(&StartupCtx {
        args: &args,
        elevated,
        running_copy: running_copy(),
        copy_version: manifest.as_ref().map(|m| m.version.as_str()),
        current: APP_VERSION,
    });
    match decision {
        Startup::Normal => {
            if let Some(m) = manifest.filter(|m| compare_versions(&m.version, APP_VERSION) == Ordering::Less) {
                crate::diag::log(format!("admin mode: protected copy {} is older than {}, opening normally", m.version, APP_VERSION));
            }
        }
        Startup::Handoff => {
            if handoff(|| os::run_task(TASK_OPEN)) {
                return Boot::Exit;
            }
        }
        Startup::Elevated { tray } => {
            os::harden();
            if !os::claim_instance(!tray) {
                crate::diag::log("admin mode: already running");
                return Boot::Exit;
            }
            crate::diag::log(format!("admin mode: started elevated (tray: {})", tray));
            reconcile(data_dir);
            return Boot::Run { tray };
        }
        Startup::Apply(req) => {
            if let Some(pid) = args.wait_pid {
                os::wait_for_exit(pid);
            }
            let same_user = os::user_sid().is_ok_and(|s| args.for_user.as_deref() == Some(s.as_str()));
            if !same_user {
                set_error("Admin mode needs your own Windows account to be an administrator.".into());
            } else {
                match apply(data_dir, req) {
                    Ok(true) => return Boot::Exit,
                    Ok(false) => {}
                    Err(e) => set_error(e),
                }
            }
        }
    }
    Boot::Run { tray: false }
}

/// Calls f whenever another launch asks the running elevated instance to show itself.
pub fn on_activate(f: impl Fn() + Send + 'static) {
    os::on_activate(f);
}

#[cfg(windows)]
#[path = "elevation_win.rs"]
mod os;

#[cfg(not(windows))]
mod os {
    use std::path::{Path, PathBuf};
    fn no<T>() -> Result<T, String> {
        Err("Admin mode is only available on Windows.".into())
    }
    pub fn program_files() -> Option<PathBuf> { None }
    pub fn user_sid() -> Result<String, String> { no() }
    pub fn task_exists(_: &str) -> bool { false }
    pub fn create_task(_: &Path, _: &str, _: &str, _: &str, _: bool) -> Result<(), String> { no() }
    pub fn delete_task(_: &str) -> Result<(), String> { no() }
    pub fn run_task(_: &str) -> Result<(), String> { no() }
    pub fn delete_on_reboot(_: &Path) {}
    pub fn remove_dir_later(_: &Path) {}
    pub fn open_unelevated(_: &Path) -> Result<(), String> { no() }
    pub fn wait_for_exit(_: u32) {}
    pub fn harden() {}
    pub fn claim_instance(_: bool) -> bool { true }
    pub fn on_activate(_: impl Fn() + Send + 'static) {}
}
