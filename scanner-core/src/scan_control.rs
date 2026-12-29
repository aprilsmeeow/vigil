//! Scan lifecycle shared by the desktop app's commands and the tests.
//!
//! start() returns immediately; preparation and scanning happen on a dedicated
//! thread. The store write lock is only taken briefly to save the finished record.

use crate::allowlist::AllowlistStore;
use crate::diag;
use crate::history::ScanHistoryStore;
use crate::models::{ScanProgress, ScanRecord, ScanStatus};
use crate::scanner::{default_full_scan_targets, default_quick_scan_targets, run_bounded, run_scan_with, Bounded, ScanLimits, ScanOptions};
use crate::settings::SettingsStore;
use crate::yara::YaraEngine;
use serde::Serialize;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, TryLockError};
use std::time::{Duration, Instant};

static WRITE_LOCK: Mutex<()> = Mutex::new(());

/// Serializes short modifications of Vigil's on-disk stores.
pub fn write_lock(who: &str) -> MutexGuard<'static, ()> {
    match WRITE_LOCK.try_lock() {
        Ok(g) => return g,
        Err(TryLockError::Poisoned(e)) => return e.into_inner(),
        Err(TryLockError::WouldBlock) => {}
    }
    let t = Instant::now();
    let g = WRITE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    if t.elapsed() >= Duration::from_millis(250) {
        diag::log(format!("lock wait: {} waited {} ms for the store lock", who, t.elapsed().as_millis()));
    }
    g
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

#[derive(Debug, Clone, Default)]
pub struct ScanRequest {
    pub mode: String,
    pub custom_path: Option<String>,
    pub include_memory_scan: Option<bool>,
    pub include_driver_audit: Option<bool>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct ScanSnapshot {
    pub running: bool,
    pub scan_id: Option<String>,
    pub progress: Option<ScanProgress>,
    pub last_completed_id: Option<String>,
    pub error: Option<String>,
}

pub enum ScanEvent {
    Progress(ScanProgress),
    Complete(Box<ScanRecord>),
    Failed(String),
}

pub type EventSink = Arc<dyn Fn(ScanEvent) + Send + Sync>;

struct Active {
    id: String,
    cancel: Arc<AtomicBool>,
}

#[derive(Default)]
struct Inner {
    active: Option<Active>,
    snap: ScanSnapshot,
}

#[derive(Clone)]
pub struct ScanController {
    data_dir: PathBuf,
    vault_dir: PathBuf,
    inner: Arc<Mutex<Inner>>,
    limits: ScanLimits,
}

impl ScanController {
    pub fn new(data_dir: &Path, vault_dir: &Path) -> Self {
        Self::with_limits(data_dir, vault_dir, ScanLimits::default())
    }

    pub fn with_limits(data_dir: &Path, vault_dir: &Path, limits: ScanLimits) -> Self {
        Self { data_dir: data_dir.into(), vault_dir: vault_dir.into(), inner: Arc::default(), limits }
    }

    pub fn snapshot(&self) -> ScanSnapshot {
        lock(&self.inner).snap.clone()
    }

    /// Signal cancellation. Never waits on the store lock or on the scan itself.
    pub fn cancel(&self) -> bool {
        let id = {
            let g = lock(&self.inner);
            g.active.as_ref().map(|a| {
                a.cancel.store(true, Ordering::Relaxed);
                a.id.clone()
            })
        };
        if let Some(id) = &id {
            diag::log(format!("scan {} cancel requested", id));
        }
        id.is_some()
    }

    /// Validate the request, start the scan on its own thread and return its id.
    pub fn start(&self, req: ScanRequest, sink: EventSink) -> Result<String, String> {
        let mut custom = None;
        if req.mode == "custom" {
            let s = req.custom_path.clone().filter(|s| !s.trim().is_empty())
                .ok_or_else(|| "Custom scan requires a folder path".to_string())?;
            let p = PathBuf::from(s.trim());
            if !p.exists() {
                return Err(format!("Selected path does not exist: {}", s));
            }
            custom = Some(p);
        }
        let id = uuid::Uuid::new_v4().to_string();
        let cancel = Arc::new(AtomicBool::new(false));
        let first = ScanProgress {
            scan_id: id.clone(),
            target_path: req.mode.clone(),
            files_scanned: 0,
            total_files: None,
            threats_found: 0,
            current_file: String::new(),
            elapsed_ms: 0,
            percent: 0.0,
            phase: "Preparing scan".into(),
            files_discovered: 0,
        };
        {
            let mut g = lock(&self.inner);
            if g.active.is_some() {
                return Err("A scan is already running".to_string());
            }
            g.active = Some(Active { id: id.clone(), cancel: cancel.clone() });
            g.snap.running = true;
            g.snap.scan_id = Some(id.clone());
            g.snap.progress = Some(first.clone());
            g.snap.error = None;
        }
        let (me, tid) = (self.clone(), id.clone());
        let spawned = std::thread::Builder::new().name("vigil-scan".into()).spawn(move || {
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                me.run(&tid, req, custom, cancel, first, &sink)
            }))
            .unwrap_or_else(|_| Err("The scan stopped because of an internal error.".to_string()));
            {
                let mut g = lock(&me.inner);
                g.active = None;
                g.snap.running = false;
                match &outcome {
                    Ok(r) => g.snap.last_completed_id = Some(r.id.clone()),
                    Err(e) => g.snap.error = Some(e.clone()),
                }
            }
            match outcome {
                Ok(r) => sink(ScanEvent::Complete(Box::new(r))),
                Err(e) => {
                    diag::log(format!("scan {} failed: {}", tid, e));
                    sink(ScanEvent::Failed(e));
                }
            }
        });
        if let Err(e) = spawned {
            let mut g = lock(&self.inner);
            g.active = None;
            g.snap.running = false;
            return Err(format!("Could not start scan thread: {}", e));
        }
        Ok(id)
    }

    fn publish(&self, p: ScanProgress, sink: &EventSink) {
        lock(&self.inner).snap.progress = Some(p.clone());
        sink(ScanEvent::Progress(p));
    }

    fn run(&self, id: &str, req: ScanRequest, custom: Option<PathBuf>, cancel: Arc<AtomicBool>, first: ScanProgress, sink: &EventSink) -> Result<ScanRecord, String> {
        let t0 = Instant::now();
        diag::log(format!("scan {} requested mode={}", id, req.mode));
        self.publish(first.clone(), sink);

        let (dd, vd, r2) = (self.data_dir.clone(), self.vault_dir.clone(), req.clone());
        let mut last = Instant::now();
        let prepared = run_bounded(&cancel, Duration::from_secs(120), || {
            if last.elapsed() >= Duration::from_millis(200) {
                last = Instant::now();
                let mut p = first.clone();
                p.elapsed_ms = t0.elapsed().as_millis() as u64;
                self.publish(p, sink);
            }
        }, move || build_options(&dd, &vd, &r2, custom));

        let options = match prepared {
            Bounded::Done(o) => o,
            Bounded::Cancelled => {
                let mut o = ScanOptions::for_folder("", vec![]);
                o.target_paths.clear();
                o.label = req.custom_path.clone().unwrap_or_else(|| format!("{} scan", req.mode));
                o.scan_mode = req.mode.clone();
                o
            }
            Bounded::TimedOut => return Err("Preparing the scan timed out.".into()),
            Bounded::Failed => return Err("Preparing the scan failed.".into()),
        };
        if options.target_paths.is_empty() && !cancel.load(Ordering::Relaxed) {
            return Err("No scan locations were found on this PC.".into());
        }
        diag::log(format!("scan {} prepared in {} ms", id, t0.elapsed().as_millis()));

        let mut last_emit: Option<Instant> = None;
        let mut last_phase = String::new();
        let record = run_scan_with(id, &options, cancel, &self.limits, |mut p| {
            p.elapsed_ms = t0.elapsed().as_millis() as u64;
            let due = last_emit.map(|t| t.elapsed() >= Duration::from_millis(100)).unwrap_or(true);
            if due || p.phase != last_phase || p.percent >= 100.0 {
                last_emit = Some(Instant::now());
                last_phase = p.phase.clone();
                self.publish(p, sink);
            }
        });

        {
            let _w = write_lock("save scan history");
            if let Err(e) = ScanHistoryStore::new(&self.data_dir).and_then(|s| s.save_record(record.clone())) {
                diag::log(format!("error saving scan history: {}", e));
            }
        }
        diag::log(format!(
            "scan {} {} after {} ms",
            id,
            if record.status == ScanStatus::Cancelled { "cancelled" } else { "completed" },
            t0.elapsed().as_millis()
        ));
        Ok(record)
    }
}

fn build_options(data_dir: &Path, vault_dir: &Path, req: &ScanRequest, custom: Option<PathBuf>) -> ScanOptions {
    let settings = SettingsStore::new(data_dir).and_then(|s| s.load()).unwrap_or_default();
    let mut o = ScanOptions::for_folder("", vec![vault_dir.to_path_buf()]);
    if cfg!(windows) {
        o.exclude_dirs.push(data_dir.to_path_buf());
    }
    o.yara_engine = Some(YaraEngine::shared(&settings.yara_rule_folders));
    o.allowlist = AllowlistStore::new(data_dir).and_then(|s| s.list()).unwrap_or_default();
    o.include_startup_audit = true;
    o.include_memory_scan = req.include_memory_scan.unwrap_or(true);
    o.include_driver_audit = req.include_driver_audit.unwrap_or(true);
    o.skip_anticheat_processes = settings.skip_anticheat_processes;
    o.data_dir = Some(data_dir.to_path_buf());
    match (req.mode.as_str(), custom) {
        ("custom", Some(p)) => {
            o.label = p.to_string_lossy().to_string();
            o.target_paths = vec![p];
            o.scan_mode = "custom".into();
        }
        ("quick", _) => {
            o.target_paths = default_quick_scan_targets(None);
            o.label = "Quick Scan (Downloads, Desktop, Temp, AppData, Startup & Processes)".into();
            o.scan_mode = "quick".into();
            o.include_memory_scan = false;
            o.include_driver_audit = false;
        }
        _ => {
            o.target_paths = default_full_scan_targets();
            let names: Vec<String> = o.target_paths.iter().map(|p| p.to_string_lossy().to_string()).collect();
            o.label = format!("Full System Scan (all fixed drives: {})", names.join(", "));
            let skip = crate::scanner::full_scan_exclusions(&o.target_paths);
            o.exclude_dirs.extend(skip);
            o.scan_mode = "full".into();
        }
    }
    o
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    fn setup(n: usize) -> (tempfile::TempDir, PathBuf, PathBuf) {
        let d = tempfile::tempdir().unwrap();
        let (data, files) = (d.path().join("data"), d.path().join("files"));
        std::fs::create_dir_all(&data).unwrap();
        std::fs::create_dir_all(&files).unwrap();
        for i in 0..n {
            std::fs::write(files.join(format!("f{:04}.txt", i)), format!("hello {}", i)).unwrap();
        }
        (d, data, files)
    }

    fn req(files: &Path) -> ScanRequest {
        ScanRequest {
            mode: "custom".into(),
            custom_path: Some(files.to_string_lossy().into()),
            include_memory_scan: Some(false),
            include_driver_audit: Some(false),
        }
    }

    fn sink() -> (EventSink, mpsc::Receiver<ScanEvent>) {
        let (tx, rx) = mpsc::channel();
        let tx = Mutex::new(tx);
        (Arc::new(move |e| { let _ = lock(&tx).send(e); }), rx)
    }

    fn wait_done(rx: &mpsc::Receiver<ScanEvent>) -> ScanRecord {
        loop {
            match rx.recv_timeout(Duration::from_secs(30)).expect("scan event") {
                ScanEvent::Complete(r) => return *r,
                ScanEvent::Failed(e) => panic!("{}", e),
                ScanEvent::Progress(_) => {}
            }
        }
    }

    #[test]
    fn commands_and_cancel_stay_responsive_during_scan() {
        let (_d, data, files) = setup(400);
        let limits = ScanLimits { before_file: Some(Arc::new(|_| std::thread::sleep(Duration::from_millis(20)))), ..Default::default() };
        let c = ScanController::with_limits(&data, &data.join("vault"), limits);
        let (s, rx) = sink();
        let t = Instant::now();
        let id = c.start(req(&files), s.clone()).unwrap();
        assert!(t.elapsed() < Duration::from_millis(500), "start blocked");
        assert!(c.start(req(&files), s).is_err());

        let mut events = 0;
        loop {
            match rx.recv_timeout(Duration::from_secs(30)).unwrap() {
                ScanEvent::Progress(p) => {
                    assert_eq!(p.scan_id, id);
                    events += 1;
                    if p.files_scanned > 20 && events > 3 { break; }
                }
                _ => panic!("scan ended early"),
            }
        }
        assert!(c.snapshot().running);

        let t = Instant::now();
        {
            let _w = write_lock("test");
            SettingsStore::new(&data).unwrap().update(|s| s.watch_paused = true).unwrap();
            AllowlistStore::new(&data).unwrap().add("ab".repeat(32), None, "x.exe".into(), "test".into()).unwrap();
        }
        assert!(t.elapsed() < Duration::from_secs(1), "writes blocked during scan");

        let t = Instant::now();
        assert!(c.cancel());
        let rec = wait_done(&rx);
        assert!(t.elapsed() < Duration::from_secs(2), "cancel was slow");
        assert_eq!(rec.status, ScanStatus::Cancelled);
        assert_eq!(rec.id, id);
        assert!(rec.files_scanned > 0 && rec.files_scanned < 400);
        assert!(!c.snapshot().running);
        assert_eq!(ScanHistoryStore::new(&data).unwrap().list().unwrap().len(), 1);
    }

    #[test]
    fn cancel_works_while_a_file_hangs_and_the_store_lock_is_held() {
        let (_d, data, files) = setup(3);
        let limits = ScanLimits { before_file: Some(Arc::new(|_| std::thread::sleep(Duration::from_secs(20)))), ..Default::default() };
        let c = ScanController::with_limits(&data, &data.join("vault"), limits);
        let (s, rx) = sink();
        c.start(req(&files), s).unwrap();
        loop {
            if let ScanEvent::Progress(p) = rx.recv_timeout(Duration::from_secs(30)).unwrap() {
                if !p.current_file.is_empty() { break; }
            }
        }
        let guard = write_lock("test");
        let t = Instant::now();
        assert!(c.cancel());
        assert!(c.snapshot().running);
        assert!(t.elapsed() < Duration::from_millis(500));
        drop(guard);
        assert_eq!(wait_done(&rx).status, ScanStatus::Cancelled);
        assert!(t.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn hung_and_panicking_files_are_skipped() {
        let (_d, _data, files) = setup(6);
        let limits = ScanLimits {
            file_timeout: Duration::from_millis(300),
            workers: 1,
            before_file: Some(Arc::new(|p: &Path| {
                let n = p.file_name().unwrap().to_string_lossy();
                if n == "f0001.txt" { std::thread::sleep(Duration::from_secs(10)); }
                if n == "f0003.txt" { panic!("boom"); }
            })),
            ..Default::default()
        };
        let mut o = ScanOptions::for_folder(&files, vec![]);
        o.target_paths.push(files.join("f0000.txt")); // overlapping root is not rescanned
        let t = Instant::now();
        let rec = run_scan_with("t", &o, Arc::new(AtomicBool::new(false)), &limits, |_| {});
        assert!(t.elapsed() < Duration::from_secs(5));
        assert_eq!(rec.status, ScanStatus::Completed);
        assert_eq!(rec.files_scanned, 6);
    }

    #[test]
    fn bundled_rules_scan_a_megabyte_quickly() {
        let e = YaraEngine::shared(&[]);
        let data: Vec<u8> = b"ordinary file contents 12345 ".iter().cycle().take(1 << 20).cloned().collect();
        let t = Instant::now();
        e.scan_bytes(&data);
        assert!(t.elapsed() < Duration::from_secs(2), "took {:?}", t.elapsed());
    }
}
