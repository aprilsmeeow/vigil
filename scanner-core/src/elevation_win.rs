use super::{task_xml, utf16_with_bom, APP_VERSION, MANIFEST};
use crate::proc::{hidden_command, output_timeout, system_dirs};
use crate::startup::registry::{Key, HKEY_LOCAL_MACHINE};
use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::ptr::{null, null_mut};
use std::sync::OnceLock;
use std::time::Duration;
use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, LocalFree, ERROR_ALREADY_EXISTS, HANDLE};

fn wide(s: impl AsRef<OsStr>) -> Vec<u16> {
    s.as_ref().encode_wide().chain(Some(0)).collect()
}

/// Read from HKLM, which only administrators can change.
pub fn program_files() -> Option<PathBuf> {
    static P: OnceLock<Option<PathBuf>> = OnceLock::new();
    P.get_or_init(|| {
        let v = Key::open(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Windows\\CurrentVersion")?.string_value("ProgramFilesDir")?;
        let p = PathBuf::from(v.trim());
        p.is_absolute().then_some(p)
    })
    .clone()
}

pub fn user_sid() -> Result<String, String> {
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows_sys::Win32::Security::{GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER};
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    let err = || "Could not identify the current Windows user.".to_string();
    unsafe {
        let mut token: HANDLE = null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return Err(err());
        }
        let mut buf = [0u64; 64];
        let mut len = 0u32;
        let ok = GetTokenInformation(token, TokenUser, buf.as_mut_ptr() as *mut _, std::mem::size_of_val(&buf) as u32, &mut len);
        CloseHandle(token);
        if ok == 0 {
            return Err(err());
        }
        let user = &*(buf.as_ptr() as *const TOKEN_USER);
        let mut s: *mut u16 = null_mut();
        if ConvertSidToStringSidW(user.User.Sid, &mut s) == 0 {
            return Err(err());
        }
        let mut n = 0;
        while *s.add(n) != 0 {
            n += 1;
        }
        let sid = String::from_utf16_lossy(std::slice::from_raw_parts(s, n));
        LocalFree(s as _);
        Ok(sid)
    }
}

fn schtasks(args: &[&OsStr]) -> Result<(), String> {
    let out = output_timeout(hidden_command("schtasks").args(args), Duration::from_secs(15)).map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(())
    } else {
        let msg = String::from_utf8_lossy(if out.stderr.is_empty() { &out.stdout } else { &out.stderr }).trim().to_string();
        Err(if msg.is_empty() { format!("schtasks failed ({})", out.status) } else { msg })
    }
}

fn simple(verb: &str, name: &str, extra: &[&str]) -> Result<(), String> {
    let mut a: Vec<&OsStr> = vec![verb.as_ref(), "/TN".as_ref(), name.as_ref()];
    a.extend(extra.iter().map(OsStr::new));
    schtasks(&a)
}

pub fn task_exists(name: &str) -> bool {
    simple("/Query", name, &[]).is_ok()
}

pub fn run_task(name: &str) -> Result<(), String> {
    use windows_sys::Win32::UI::WindowsAndMessaging::{AllowSetForegroundWindow, ASFW_ANY};
    unsafe { AllowSetForegroundWindow(ASFW_ANY) };
    simple("/Run", name, &[])
}

pub fn delete_task(name: &str) -> Result<(), String> {
    if !task_exists(name) {
        return Ok(());
    }
    simple("/Delete", name, &["/F"])?;
    crate::diag::log(format!("admin mode: removed task {}", name));
    Ok(())
}

pub fn create_task(dir: &Path, name: &str, exe: &str, sid: &str, logon: bool) -> Result<(), String> {
    // The definition is staged inside the protected folder so nothing can swap it.
    let file = dir.join("task.xml");
    let attempt = |grant: bool| -> Result<(), String> {
        std::fs::write(&file, utf16_with_bom(&task_xml(exe, sid, logon, grant))).map_err(|e| e.to_string())?;
        schtasks(&["/Create".as_ref(), "/TN".as_ref(), name.as_ref(), "/XML".as_ref(), file.as_os_str(), "/F".as_ref()])
    };
    let r = attempt(true).or_else(|e| {
        crate::diag::log(format!("admin mode: retrying task {} with default permissions: {}", name, e));
        attempt(false)
    });
    let _ = std::fs::remove_file(&file);
    r.map_err(|e| format!("Could not create the scheduled task: {}", e))?;
    crate::diag::log(format!("admin mode: created task {}", name));
    Ok(())
}

pub fn delete_on_reboot(p: &Path) {
    use windows_sys::Win32::Storage::FileSystem::{MoveFileExW, MOVEFILE_DELAY_UNTIL_REBOOT};
    unsafe { MoveFileExW(wide(p).as_ptr(), null(), MOVEFILE_DELAY_UNTIL_REBOOT) };
}

/// A running exe can't delete itself, so a hidden helper removes the folder once Vigil exits.
pub fn remove_dir_later(dir: &Path) {
    let d = dir.to_string_lossy();
    if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd.flatten() {
            let p = e.path();
            if std::fs::remove_file(&p).is_err() {
                // Unique name, so a pending reboot deletion can never hit a later copy.
                let aside = dir.join(format!("removed-{}.tmp", uuid::Uuid::new_v4().simple()));
                if std::fs::rename(&p, &aside).is_ok() {
                    delete_on_reboot(&aside);
                }
            }
        }
    }
    if d.contains(['"', '%', '&', '^']) {
        return;
    }
    let script = format!(
        "/D /C \"ping -n 8 127.0.0.1 >nul & if not exist \"{d}\\{MANIFEST}\" rd /s /q \"{d}\"\""
    );
    let r = hidden_command("cmd").raw_arg(script).stdout(Stdio::null()).stderr(Stdio::null()).spawn();
    crate::diag::log(format!("admin mode: scheduled removal of {} ({})", d, if r.is_ok() { "ok" } else { "deferred to restart" }));
}

/// Explorer starts the program with the signed-in user's normal rights.
pub fn open_unelevated(exe: &Path) -> Result<(), String> {
    let (win, _) = system_dirs().ok_or("Windows folder not found")?;
    hidden_command(win.join("explorer.exe")).arg(exe).spawn().map(|_| ()).map_err(|e| e.to_string())
}

pub fn wait_for_exit(pid: u32) {
    use windows_sys::Win32::System::Threading::{OpenProcess, WaitForSingleObject, PROCESS_SYNCHRONIZE};
    unsafe {
        let h = OpenProcess(PROCESS_SYNCHRONIZE, 0, pid);
        if !h.is_null() {
            WaitForSingleObject(h, 15_000);
            CloseHandle(h);
        }
    }
}

/// Drops user-controlled overrides before the elevated copy loads anything else.
pub fn harden() {
    for (k, _) in std::env::vars_os() {
        let up = k.to_string_lossy().to_ascii_uppercase();
        if up.starts_with("WEBVIEW2_") || up.starts_with("COR_") || up.starts_with("CORECLR_") || up.starts_with("COMPLUS_") {
            std::env::remove_var(k);
        }
    }
    if let Some((win, sys)) = system_dirs() {
        std::env::set_var("SystemRoot", win);
        std::env::set_var("windir", win);
        std::env::set_var("ComSpec", sys.join("cmd.exe"));
        let _ = std::env::set_current_dir(sys);
    }
}

static EVENT: OnceLock<usize> = OnceLock::new();

/// False when another elevated instance is already running in this session.
pub fn claim_instance(activate: bool) -> bool {
    use windows_sys::Win32::System::Threading::{CreateEventW, SetEvent};
    let name = wide(format!("Local\\VigilElevated-{}", APP_VERSION));
    unsafe {
        let h = CreateEventW(null(), 0, 0, name.as_ptr());
        if h.is_null() {
            return true;
        }
        if GetLastError() == ERROR_ALREADY_EXISTS {
            if activate {
                SetEvent(h);
            }
            CloseHandle(h);
            return false;
        }
        let _ = EVENT.set(h as usize);
    }
    true
}

pub fn on_activate(f: impl Fn() + Send + 'static) {
    use windows_sys::Win32::System::Threading::{WaitForSingleObject, INFINITE};
    let Some(&h) = EVENT.get() else { return };
    std::thread::spawn(move || {
        while unsafe { WaitForSingleObject(h as HANDLE, INFINITE) } == 0 {
            f();
        }
    });
}
