use scanner_core::deletion;
use scanner_core::elevation;
use chrono::Utc;
use directories::ProjectDirs;
use scanner_core::allowlist::AllowlistStore;
use scanner_core::behavior::{
    is_process_elevated, relaunch_as_admin, should_emit_toast, ToastHistoryStore,
};
use scanner_core::drivers::{update_loldrivers_from_network, LolDriversDb};
use scanner_core::hashes::{update_malware_hashes, MalwareHashDb};
use scanner_core::models::MalwareHashStatus;
use scanner_core::etw::EtwConsumerController;
use scanner_core::forensics::{collect_detection_history, DetectionHistory};
use scanner_core::integrity::{
    assess_rootkit_indicators, mark_clean_shutdown, run_defender_offline_scan as core_run_defender_offline,
    run_live_process_cross_view, run_startup_integrity_check, RootkitAssessment, StartupIntegrityStatus,
};
use scanner_core::remediation::{
    find_running_processes_for_file, stop_and_quarantine_file, PendingRebootEntry,
    PendingRebootStore, RunningProcessInfo, StopAndQuarantineResult,
};
use scanner_core::watch::{
    default_watch_folders, handle_watched_file_event, set_start_in_tray_at_signin,
    EventDebouncer, WatchActivityStore,
};
use scanner_core::history::ScanHistoryStore;
use scanner_core::models::{
    AllowlistEntry, AppSettings, BehaviorProfile, LolDriversStatus, QuarantineEntry,
    ReputationLookupResponse, ResourceAccessReport, RestoreResult, ScanRecord,
    ScanSchedule, ScheduleFrequency, SeverityLevel, StartupItem, ToastRecord, WatchStatus,
    YaraStatusReport,
};
use scanner_core::quarantine::QuarantineVault;
use scanner_core::report::{generate_html_report, generate_pdf_report};
use scanner_core::reputation::lookup_hash_reputation;
use scanner_core::resources::analyze_resource_access;
use scanner_core::rules::analyze_bytes;
use scanner_core::diag;
use scanner_core::scan_control::{write_lock, EventSink, ScanController, ScanEvent, ScanRequest, ScanSnapshot};
use scanner_core::scanner::default_full_scan_targets;
use scanner_core::schedule::ScheduleStore;
use scanner_core::settings::SettingsStore;
use scanner_core::startup::run_startup_audit;
use scanner_core::yara::YaraEngine;
use serde::Serialize;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tauri::menu::{Menu, MenuItem};
use tauri::tray::TrayIconBuilder;
use tauri::{AppHandle, Emitter, Manager, RunEvent, WebviewUrl, WebviewWindowBuilder, WindowEvent};
use tauri_plugin_notification::NotificationExt;

use scanner_core::cache::{TtlCache, TtlMap};
use std::time::Duration;

static STARTUP_CACHE: TtlCache<Vec<StartupItem>> = TtlCache::new(Duration::from_secs(60));
static CROSS_VIEW_CACHE: TtlCache<Vec<scanner_core::integrity::HiddenProcessFinding>> =
    TtlCache::new(Duration::from_secs(30));
static HISTORY_CACHE: TtlMap<DetectionHistory> = TtlMap::new(Duration::from_secs(60), 64);


fn cached_startup_audit() -> Vec<StartupItem> {
    STARTUP_CACHE.get_or_load(|| run_startup_audit(None))
}

/// Run command work on a blocking worker thread so the UI thread never waits on
/// disk, registry, process or network I/O. No lock is held across the await.
async fn run_blocking<T, F>(app: AppHandle, writes: bool, work: F) -> Result<T, String>
where
    T: Send + 'static,
    F: FnOnce(&AppState, AppHandle) -> Result<T, String> + Send + 'static,
{
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<AppState>();
        if writes {
            let _guard = write_lock("command");
            let out = work(&state, app.clone());
            STARTUP_CACHE.invalidate();
            HISTORY_CACHE.clear();
            out
        } else {
            work(&state, app.clone())
        }
    })
    .await
    .map_err(|e| format!("Background task failed: {}", e))?
}

pub struct AppState {
    pub data_dir: PathBuf,
    pub vault_dir: PathBuf,
    pub scans: ScanController,
    pub explicit_quit: AtomicBool,
    pub etw: Arc<EtwConsumerController>,
    pub startup_integrity: Arc<std::sync::OnceLock<StartupIntegrityStatus>>,
}

impl AppState {
    /// Waits for the one-time startup integrity check. Call only from worker threads.
    fn integrity(&self) -> StartupIntegrityStatus {
        self.startup_integrity
            .get_or_init(|| run_startup_integrity_check(&self.data_dir, env!("CARGO_PKG_VERSION")))
            .clone()
    }

    fn new() -> Self {
        let base_dir = ProjectDirs::from("com", "vigil", "Vigil")
            .map(|p| p.data_local_dir().to_path_buf())
            .unwrap_or_else(|| std::env::temp_dir().join("vigil-scanner"));
        let vault_dir = base_dir.join("quarantine-vault");
        let _ = fs::create_dir_all(&base_dir);
        let _ = fs::create_dir_all(&vault_dir);

        // Finalize any pending reboot quarantines moved by Windows on startup
        if let Ok(vault) = QuarantineVault::new(&vault_dir) {
            let pending = PendingRebootStore::new(&vault_dir);
            let report = pending.finalize_moved(&vault);
            if !report.finalized.is_empty() {
                if let Ok(store) = ScanHistoryStore::new(&base_dir) {
                    for e in &report.finalized {
                        let _ = store.mark_quarantined(&e.original_path, Some(e.id.clone()));
                    }
                }
            }
        }

        diag::init(&base_dir);
        match AllowlistStore::migrate_app_data(&base_dir) {
            Ok(0) => {}
            Ok(n) => diag::log(format!("migrated {} safe-file entries to watched Mark safe entries", n)),
            Err(e) => diag::log(format!("safe-file migration failed: {}", e)),
        }
        // Remove installers left in %TEMP%\vigil-update by an earlier update.
        scanner_core::updater::cleanup_update_dir();
        diag::log(format!("Vigil {} started", env!("CARGO_PKG_VERSION")));
        let prev_hook = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            if let Some(loc) = info.location() {
                diag::log(format!("panic at {}:{}", loc.file(), loc.line()));
            }
            prev_hook(info);
        }));

        Self {
            scans: ScanController::new(&base_dir, &vault_dir),
            data_dir: base_dir,
            vault_dir,
            explicit_quit: AtomicBool::new(false),
            etw: Arc::new(EtwConsumerController::new()),
            // Computed off the main thread: it hashes the exe and queries Defender via PowerShell.
            startup_integrity: Arc::new(std::sync::OnceLock::new()),
        }
    }
}

#[derive(Debug, Serialize)]
pub struct DefaultTargetsResponse {
    pub full_scan_paths: Vec<String>,
    pub quick_scan_paths: Vec<String>,
    pub vault_dir: String,
    pub data_dir: String,
}

#[tauri::command]
async fn get_default_scan_targets(app: AppHandle) -> Result<DefaultTargetsResponse, String> {
    run_blocking(app, false, move |state, _app| Ok(get_default_scan_targets_impl(state))).await
}

fn get_default_scan_targets_impl(state: &AppState) -> DefaultTargetsResponse {
    let full = default_full_scan_targets()
        .into_iter()
        .map(|p| p.to_string_lossy().to_string())
        .collect();
    let quick = Vec::new();
    DefaultTargetsResponse {
        full_scan_paths: full,
        quick_scan_paths: quick,
        vault_dir: state.vault_dir.to_string_lossy().to_string(),
        data_dir: state.data_dir.to_string_lossy().to_string(),
    }
}

#[tauri::command]
async fn start_scan(
    app: AppHandle,
    mode: String,
    custom_path: Option<String>,
    include_memory_scan: Option<bool>,
    include_driver_audit: Option<bool>,
) -> Result<String, String> {
    run_blocking(app, false, move |state, app| {
        let req = ScanRequest { mode, custom_path, include_memory_scan, include_driver_audit };
        let sink: EventSink = Arc::new(move |ev| {
            let sent = match ev {
                ScanEvent::Progress(p) => app.emit("scan-progress", &p),
                ScanEvent::Complete(record) => {
                    if !record.startup_audit.is_empty() {
                        STARTUP_CACHE.put(record.startup_audit.clone());
                    }
                    app.emit("scan-complete", &*record)
                }
                ScanEvent::Failed(msg) => app.emit("scan-failed", &msg),
            };
            if let Err(e) = sent {
                diag::log(format!("error emitting scan event: {}", e));
            }
        });
        state.scans.start(req, sink).inspect_err(|e| diag::log(format!("start_scan rejected: {}", e)))
    })
    .await
}

/// Only flips an atomic flag, so it is safe to answer directly.
#[tauri::command]
fn cancel_scan(state: tauri::State<'_, AppState>) -> bool {
    state.scans.cancel()
}

/// Polled by the UI as a fallback in case an event is missed.
#[tauri::command]
fn get_scan_status(state: tauri::State<'_, AppState>) -> ScanSnapshot {
    state.scans.snapshot()
}

#[tauri::command]
async fn get_scan_history(app: AppHandle) -> Result<Vec<ScanRecord>, String> {
    run_blocking(app, false, move |state, _app| get_scan_history_impl(state)).await
}

fn get_scan_history_impl(state: &AppState) -> Result<Vec<ScanRecord>, String> {
    let store = ScanHistoryStore::new(&state.data_dir).map_err(|e| e.to_string())?;
    let mut list = store.list().map_err(|e| e.to_string())?;
    // Only the newest scan is shown up front; older ones load on demand via get_scan_by_id.
    for r in list.iter_mut().skip(1) {
        if r.detections.len() > 50 {
            r.detections = Vec::new();
        }
        r.driver_audit = Vec::new();
        r.archive_notices = Vec::new();
        r.startup_audit.retain(|s| s.suspicious);
    }
    Ok(list)
}

#[tauri::command]
async fn get_scan_by_id(app: AppHandle, scan_id: String) -> Result<Option<ScanRecord>, String> {
    run_blocking(app, false, move |state, _app| get_scan_by_id_impl(state, scan_id)).await
}

fn get_scan_by_id_impl(state: &AppState, scan_id: String) -> Result<Option<ScanRecord>, String> {
    let store = ScanHistoryStore::new(&state.data_dir).map_err(|e| e.to_string())?;
    store.get(&scan_id).map_err(|e| e.to_string())
}

#[tauri::command]
async fn get_startup_audit(app: AppHandle, force: Option<bool>) -> Result<Vec<StartupItem>, String> {
    run_blocking(app, false, move |_state, _app| Ok(get_startup_audit_impl(force))).await
}

fn get_startup_audit_impl(force: Option<bool>) -> Vec<StartupItem> {
    if force.unwrap_or(false) {
        STARTUP_CACHE.refresh(|| run_startup_audit(None))
    } else {
        cached_startup_audit()
    }
}

#[tauri::command]
async fn quarantine_threat(app: AppHandle, file_path: String, classification_label: String, severity: SeverityLevel, description: String) -> Result<QuarantineEntry, String> {
    run_blocking(app, true, move |state, _app| quarantine_threat_impl(state, file_path, classification_label, severity, description)).await
}

fn quarantine_threat_impl(state: &AppState, file_path: String, classification_label: String, severity: SeverityLevel, description: String) -> Result<QuarantineEntry, String> {
    let vault = QuarantineVault::new(&state.vault_dir).map_err(|e| e.to_string())?;
    let entry = vault
        .quarantine_file(
            &PathBuf::from(&file_path),
            classification_label,
            severity,
            description,
        )
        .map_err(|e| e.to_string())?;

    if let Ok(store) = ScanHistoryStore::new(&state.data_dir) {
        let _ = store.mark_quarantined(&file_path, Some(entry.id.clone()));
    }
    Ok(entry)
}

#[tauri::command]
async fn check_delete_protection(app: AppHandle, paths: Vec<String>) -> Result<Vec<Option<String>>, String> {
    run_blocking(app, false, move |st, _| Ok(deletion::check_paths(&paths, &st.data_dir))).await
}

#[tauri::command]
async fn plan_permanent_delete(app: AppHandle, scan_id: String, detection_id: String) -> Result<deletion::DeletePlan, String> {
    run_blocking(app, false, move |st, _| deletion::plan(&st.data_dir, &st.vault_dir, &scan_id, &detection_id)).await
}

/// Only called from the confirmation dialog.
#[tauri::command]
async fn delete_permanently(app: AppHandle, scan_id: String, detection_id: String, include_family: bool, on_reboot: bool) -> Result<deletion::DeleteResult, String> {
    run_blocking(app, true, move |st, _| deletion::delete_detection(&st.data_dir, &st.vault_dir, &scan_id, &detection_id, include_family, on_reboot)).await
}

/// Only called from the confirmation dialog.
#[tauri::command]
async fn delete_quarantined_permanently(app: AppHandle, id: String, include_family: bool) -> Result<deletion::DeleteResult, String> {
    run_blocking(app, true, move |st, _| deletion::delete_vault_entry(&st.data_dir, &st.vault_dir, &id, include_family)).await
}

#[tauri::command]
async fn list_quarantined(app: AppHandle) -> Result<Vec<QuarantineEntry>, String> {
    run_blocking(app, false, move |state, _app| list_quarantined_impl(state)).await
}

fn list_quarantined_impl(state: &AppState) -> Result<Vec<QuarantineEntry>, String> {
    let vault = QuarantineVault::new(&state.vault_dir).map_err(|e| e.to_string())?;
    vault.list().map_err(|e| e.to_string())
}

#[tauri::command]
async fn restore_quarantined(app: AppHandle, id: String) -> Result<RestoreResult, String> {
    run_blocking(app, true, move |state, _app| restore_quarantined_impl(state, id)).await
}

fn restore_quarantined_impl(state: &AppState, id: String) -> Result<RestoreResult, String> {
    let vault = QuarantineVault::new(&state.vault_dir).map_err(|e| e.to_string())?;
    let restored = vault.restore(&id).map_err(|e| e.to_string())?;

    if let Ok(store) = ScanHistoryStore::new(&state.data_dir) {
        let _ = store.mark_quarantined(&restored.restored_path, None);
    }
    Ok(restored)
}

#[tauri::command]
async fn inspect_resource_access(app: AppHandle, file_path: String) -> Result<ResourceAccessReport, String> {
    run_blocking(app, false, move |_state, _app| inspect_resource_access_impl(file_path)).await
}

fn inspect_resource_access_impl(file_path: String) -> Result<ResourceAccessReport, String> {
    let path = PathBuf::from(&file_path);
    if !path.exists() {
        return Err(format!("File no longer exists at {}", file_path));
    }
    let data = fs::read(&path).map_err(|e| e.to_string())?;
    if let Some(hit) = analyze_bytes(&path, &data) {
        Ok(analyze_resource_access(
            &path,
            hit.pe_info.as_ref(),
            &hit.extracted_strings,
        ))
    } else {
        Ok(analyze_resource_access(&path, None, &[]))
    }
}


#[tauri::command]
async fn dismiss_defender_disabled_notice(app: AppHandle) -> Result<(), String> {
    run_blocking(app, false, move |state, _app| {
        SettingsStore::new(&state.data_dir)
            .and_then(|s| s.update(|st| st.defender_disabled_notice_dismissed = true))
            .map(|_| ())
            .map_err(|e| e.to_string())
    })
    .await
}

#[tauri::command]
async fn defender_disabled_notice_dismissed(app: AppHandle) -> Result<bool, String> {
    run_blocking(app, false, move |state, _app| {
        Ok(SettingsStore::new(&state.data_dir)
            .and_then(|s| s.load())
            .map(|s| s.defender_disabled_notice_dismissed)
            .unwrap_or(false))
    })
    .await
}

#[tauri::command]
async fn get_settings(app: AppHandle) -> Result<AppSettings, String> {
    run_blocking(app, false, move |state, _app| get_settings_impl(state)).await
}

fn get_settings_impl(state: &AppState) -> Result<AppSettings, String> {
    SettingsStore::new(&state.data_dir)
        .and_then(|s| s.load_for_ui())
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn save_settings(app: AppHandle, settings: AppSettings) -> Result<AppSettings, String> {
    run_blocking(app, false, move |state, _app| save_settings_impl(state, settings)).await
}

fn save_settings_impl(state: &AppState, settings: AppSettings) -> Result<AppSettings, String> {
    let saved = SettingsStore::new(&state.data_dir)
        .and_then(|s| s.save_preferences(settings))
        .map_err(|e| e.to_string())?;
    state.etw.reconcile(&saved, &state.data_dir, &state.vault_dir);
    Ok(saved)
}

#[tauri::command]
async fn get_yara_status(app: AppHandle) -> Result<YaraStatusReport, String> {
    run_blocking(app, false, move |state, _app| get_yara_status_impl(state)).await
}

fn get_yara_status_impl(state: &AppState) -> Result<YaraStatusReport, String> {
    let settings = SettingsStore::new(&state.data_dir)
        .and_then(|s| s.load())
        .unwrap_or_default();
    let engine = YaraEngine::shared(&settings.yara_rule_folders);
    Ok(engine.status_report())
}

#[tauri::command]
async fn list_allowlist(app: AppHandle) -> Result<Vec<AllowlistEntry>, String> {
    run_blocking(app, false, move |state, _app| list_allowlist_impl(state)).await
}

fn list_allowlist_impl(state: &AppState) -> Result<Vec<AllowlistEntry>, String> {
    AllowlistStore::new(&state.data_dir)
        .and_then(|s| s.list())
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn remove_allowlist(app: AppHandle, id: String) -> Result<bool, String> {
    run_blocking(app, true, move |state, _app| remove_allowlist_impl(state, id)).await
}

fn remove_allowlist_impl(state: &AppState, id: String) -> Result<bool, String> {
    let sha = AllowlistStore::new(&state.data_dir)
        .and_then(|s| s.list())
        .ok()
        .and_then(|list| list.into_iter().find(|e| e.id == id).map(|e| e.sha256));
    let removed = AllowlistStore::new(&state.data_dir)
        .and_then(|s| s.remove(&id))
        .map_err(|e| e.to_string())?;
    if let Some(s) = sha {
        if let Ok(hist) = ScanHistoryStore::new(&state.data_dir) {
            let _ = hist.mark_allowlisted(&s, false);
            let _ = hist.clear_safe_file_marks(&id, &s);
        }
    }
    Ok(removed)
}

#[tauri::command]
async fn lookup_reputation(app: AppHandle, sha256: String) -> Result<ReputationLookupResponse, String> {
    run_blocking(app, false, move |state, _app| lookup_reputation_impl(state, sha256)).await
}

fn lookup_reputation_impl(state: &AppState, sha256: String) -> Result<ReputationLookupResponse, String> {
    let mut settings = SettingsStore::new(&state.data_dir)
        .and_then(|s| s.load())
        .unwrap_or_default();
    if let Ok(store) = SettingsStore::new(&state.data_dir) {
        if let Some(k) = store.api_key(scanner_core::secrets::ApiKeyKind::VirusTotal) {
            settings.virustotal_api_key = k;
        }
        if let Some(k) = store.api_key(scanner_core::secrets::ApiKeyKind::MalwareBazaar) {
            settings.malwarebazaar_auth_key = k;
        }
    }
    Ok(lookup_hash_reputation(&sha256, &settings))
}

#[tauri::command]
async fn export_report_file(app: AppHandle, scan_id: String, format: String, dest_path: String) -> Result<String, String> {
    run_blocking(app, false, move |state, _app| export_report_file_impl(state, scan_id, format, dest_path)).await
}

fn export_report_file_impl(state: &AppState, scan_id: String, format: String, dest_path: String) -> Result<String, String> {
    let rec = ScanHistoryStore::new(&state.data_dir)
        .and_then(|s| s.get(&scan_id))
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "Scan record not found".to_string())?;

    match format.as_str() {
        "html" => {
            let html = generate_html_report(&rec);
            fs::write(&dest_path, html).map_err(|e| e.to_string())?;
        }
        "pdf" => {
            let pdf = generate_pdf_report(&rec);
            fs::write(&dest_path, pdf).map_err(|e| e.to_string())?;
        }
        _ => return Err("Unsupported report format".to_string()),
    }
    Ok(dest_path)
}

#[tauri::command]
async fn list_schedules(app: AppHandle) -> Result<Vec<ScanSchedule>, String> {
    run_blocking(app, false, move |state, _app| list_schedules_impl(state)).await
}

fn list_schedules_impl(state: &AppState) -> Result<Vec<ScanSchedule>, String> {
    ScheduleStore::new(&state.data_dir)
        .and_then(|s| s.list())
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn get_due_schedules(app: AppHandle) -> Result<Vec<ScanSchedule>, String> {
    run_blocking(app, false, move |state, _app| get_due_schedules_impl(state)).await
}

fn get_due_schedules_impl(state: &AppState) -> Result<Vec<ScanSchedule>, String> {
    ScheduleStore::new(&state.data_dir)
        .and_then(|s| s.due_schedules(Utc::now()))
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn create_schedule(app: AppHandle, name: String, frequency: ScheduleFrequency, time_hhmm: String, day_of_week: Option<u8>, day_of_month: Option<u8>, scan_mode: String, custom_path: Option<String>, launch_at_scheduled_time: bool) -> Result<ScanSchedule, String> {
    run_blocking(app, true, move |state, _app| create_schedule_impl(state, name, frequency, time_hhmm, day_of_week, day_of_month, scan_mode, custom_path, launch_at_scheduled_time)).await
}

fn create_schedule_impl(state: &AppState, name: String, frequency: ScheduleFrequency, time_hhmm: String, day_of_week: Option<u8>, day_of_month: Option<u8>, scan_mode: String, custom_path: Option<String>, launch_at_scheduled_time: bool) -> Result<ScanSchedule, String> {
    ScheduleStore::new(&state.data_dir)
        .and_then(|s| {
            s.create(
                name,
                frequency,
                time_hhmm,
                day_of_week,
                day_of_month,
                scan_mode,
                custom_path,
                launch_at_scheduled_time,
            )
        })
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn toggle_schedule_task(app: AppHandle, id: String, enable: bool) -> Result<ScanSchedule, String> {
    run_blocking(app, true, move |state, _app| toggle_schedule_task_impl(state, id, enable)).await
}

fn toggle_schedule_task_impl(state: &AppState, id: String, enable: bool) -> Result<ScanSchedule, String> {
    ScheduleStore::new(&state.data_dir)
        .and_then(|s| s.toggle_launch_task(&id, enable))
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn delete_schedule(app: AppHandle, id: String) -> Result<bool, String> {
    run_blocking(app, true, move |state, _app| delete_schedule_impl(state, id)).await
}

fn delete_schedule_impl(state: &AppState, id: String) -> Result<bool, String> {
    ScheduleStore::new(&state.data_dir)
        .and_then(|s| s.delete(&id))
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn record_schedule_run(app: AppHandle, id: String, result_summary: String) -> Result<ScanSchedule, String> {
    run_blocking(app, true, move |state, _app| record_schedule_run_impl(state, id, result_summary)).await
}

fn record_schedule_run_impl(state: &AppState, id: String, result_summary: String) -> Result<ScanSchedule, String> {
    ScheduleStore::new(&state.data_dir)
        .and_then(|s| s.record_run(&id, result_summary))
        .map_err(|e| e.to_string())
}


#[tauri::command]
async fn get_loldrivers_status(app: AppHandle) -> Result<LolDriversStatus, String> {
    run_blocking(app, false, move |state, _app| Ok(get_loldrivers_status_impl(state))).await
}

fn get_loldrivers_status_impl(state: &AppState) -> LolDriversStatus {
    LolDriversDb::shared(Some(&state.data_dir)).status()
}

#[tauri::command]
async fn update_loldrivers(app: AppHandle) -> Result<LolDriversStatus, String> {
    run_blocking(app, false, move |state, _app| update_loldrivers_impl(state)).await
}

fn update_loldrivers_impl(state: &AppState) -> Result<LolDriversStatus, String> {
    update_loldrivers_from_network(&state.data_dir)
}

#[tauri::command]
async fn get_malware_hashes_status(app: AppHandle) -> Result<MalwareHashStatus, String> {
    run_blocking(app, false, move |state, _app| Ok(get_malware_hashes_status_impl(state))).await
}

fn get_malware_hashes_status_impl(state: &AppState) -> MalwareHashStatus {
    MalwareHashDb::shared(Some(&state.data_dir)).status()
}

#[tauri::command]
async fn update_malware_hashes_feed(app: AppHandle) -> Result<MalwareHashStatus, String> {
    run_blocking(app, false, move |state, _app| update_malware_hashes_feed_impl(state)).await
}

fn update_malware_hashes_feed_impl(state: &AppState) -> Result<MalwareHashStatus, String> {
    let settings = SettingsStore::new(&state.data_dir)
        .and_then(|s| s.load())
        .unwrap_or_default();
    let key_trimmed = settings.malwarebazaar_auth_key.trim();
    let key = if key_trimmed.is_empty() { None } else { Some(key_trimmed) };
    update_malware_hashes(&state.data_dir, key)
}

#[tauri::command]
async fn mark_safe(app: AppHandle, sha256: String, path: Option<String>, file_name: String, reason: Option<String>) -> Result<AllowlistEntry, String> {
    run_blocking(app, false, move |state, _app| mark_safe_impl(state, sha256, path, file_name, reason)).await
}

fn mark_safe_impl(state: &AppState, sha256: String, path: Option<String>, file_name: String, reason: Option<String>) -> Result<AllowlistEntry, String> {
    let settings = SettingsStore::new(&state.data_dir)
        .and_then(|s| s.load())
        .unwrap_or_default();
    let yara = YaraEngine::shared(&settings.yara_rule_folders);
    let startup = cached_startup_audit();
    let entry = {
        let _w = write_lock("allowlist");
        let store = AllowlistStore::new(&state.data_dir).map_err(|e| e.to_string())?;
        let entry = store
            .mark_safe(
                &sha256,
                path.as_deref(),
                &file_name,
                reason.as_deref().unwrap_or("Marked safe by user"),
                Some(&*yara),
                &startup,
                None,
                15,
            )
            .map_err(|e| e.to_string())?;
        if let Ok(hist) = ScanHistoryStore::new(&state.data_dir) {
            let _ = hist.mark_allowlisted(&sha256, true);
        }
        entry
    };
    // Marking a file safe turns on Sentry, as the previous one-click action did.
    if let Ok(s_store) = SettingsStore::new(&state.data_dir) {
        s_store
            .update(|s| {
                s.watch_mode_enabled = true;
            })
            .map_err(|e| format!("File was marked safe, but Sentry could not be turned on: {}", e))?;
        elevation::reconcile(&state.data_dir);
    }
    Ok(entry)
}

#[tauri::command]
async fn keep_safe_update_baseline(app: AppHandle, id: String) -> Result<AllowlistEntry, String> {
    run_blocking(app, false, move |state, _app| keep_safe_update_baseline_impl(state, id)).await
}

fn keep_safe_update_baseline_impl(state: &AppState, id: String) -> Result<AllowlistEntry, String> {
    let settings = SettingsStore::new(&state.data_dir)
        .and_then(|s| s.load())
        .unwrap_or_default();
    let yara = YaraEngine::shared(&settings.yara_rule_folders);
    let startup = cached_startup_audit();
    let _w = write_lock("allowlist");
    let entry = AllowlistStore::new(&state.data_dir)
        .and_then(|s| s.update_baseline(&id, Some(&*yara), &startup))
        .map_err(|e| e.to_string())?;
    ScanHistoryStore::new(&state.data_dir)
        .and_then(|h| h.resolve_safe_file_drift(&entry.id, entry.path.as_deref()))
        .map_err(|e| format!("Baseline updated, but the saved scan could not be updated: {}", e))?;
    Ok(entry)
}

#[tauri::command]
async fn update_allowlist_behavior_profile(app: AppHandle, id: String, profile: BehaviorProfile) -> Result<AllowlistEntry, String> {
    run_blocking(app, true, move |state, _app| update_allowlist_behavior_profile_impl(state, id, profile)).await
}

fn update_allowlist_behavior_profile_impl(state: &AppState, id: String, profile: BehaviorProfile) -> Result<AllowlistEntry, String> {
    AllowlistStore::new(&state.data_dir)
        .and_then(|s| s.update_behavior_profile(&id, profile))
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn start_allowlist_learning_mode(app: AppHandle, id: String, minutes: u32) -> Result<AllowlistEntry, String> {
    run_blocking(app, true, move |state, _app| start_allowlist_learning_mode_impl(state, id, minutes)).await
}

fn start_allowlist_learning_mode_impl(state: &AppState, id: String, minutes: u32) -> Result<AllowlistEntry, String> {
    AllowlistStore::new(&state.data_dir)
        .and_then(|s| s.start_learning_mode(&id, minutes))
        .map_err(|e| e.to_string())
}

fn build_watch_status(data_dir: &PathBuf, etw: &EtwConsumerController) -> WatchStatus {
    let settings = SettingsStore::new(data_dir)
        .and_then(|s| s.load())
        .unwrap_or_default();
    let watched_folders = if settings.watch_folders.is_empty() {
        default_watch_folders(None)
    } else {
        settings.watch_folders.clone()
    };
    let recent_activity = WatchActivityStore::new(data_dir)
        .map(|s| s.list())
        .unwrap_or_default();
    let recent_toasts = ToastHistoryStore::new(data_dir)
        .map(|s| s.list())
        .unwrap_or_default();
    WatchStatus {
        enabled: settings.watch_mode_enabled,
        paused: settings.watch_paused,
        watched_folders,
        active_watcher: settings.watch_mode_enabled && !settings.watch_paused,
        process_check_enabled: settings.watch_process_check_enabled,
        start_in_tray_at_signin: settings.start_in_tray_at_signin,
        recent_activity,
        toast_min_severity: settings.watch_toast_min_severity,
        behavior_monitoring_enabled: settings.watch_behavior_monitoring_enabled,
        is_elevated: is_process_elevated(),
        default_response_action: settings.watch_default_response_action,
        default_also_stop_process: settings.watch_default_also_stop_process,
        default_grace_threshold: settings.watch_default_grace_threshold,
        recent_toasts,
        etw_status: etw.status(),
    }
}


#[tauri::command]
async fn quarantine_family(app: AppHandle, file_path: String, classification_label: String, severity: SeverityLevel, description: String, related_paths: Vec<String>) -> Result<scanner_core::lineage::FamilyQuarantineResult, String> {
    run_blocking(app, true, move |state, _app| quarantine_family_impl(state, file_path, classification_label, severity, description, related_paths)).await
}

fn quarantine_family_impl(state: &AppState, file_path: String, classification_label: String, severity: SeverityLevel, description: String, related_paths: Vec<String>) -> Result<scanner_core::lineage::FamilyQuarantineResult, String> {
    let vault = QuarantineVault::new(&state.vault_dir).map_err(|e| e.to_string())?;
    let res = scanner_core::lineage::quarantine_family(
        &vault,
        &file_path,
        &classification_label,
        severity,
        &description,
        &related_paths,
    )?;
    if let Ok(store) = ScanHistoryStore::new(&state.data_dir) {
        for e in &res.entries {
            let _ = store.mark_quarantined(&e.original_path, Some(e.id.clone()));
        }
    }
    Ok(res)
}

#[tauri::command]
async fn restore_family(app: AppHandle, family_group_id: String) -> Result<scanner_core::lineage::FamilyRestoreResult, String> {
    run_blocking(app, true, move |state, _app| restore_family_impl(state, family_group_id)).await
}

fn restore_family_impl(state: &AppState, family_group_id: String) -> Result<scanner_core::lineage::FamilyRestoreResult, String> {
    let vault = QuarantineVault::new(&state.vault_dir).map_err(|e| e.to_string())?;
    let res = scanner_core::lineage::restore_family(&vault, &family_group_id)?;
    if let Ok(store) = ScanHistoryStore::new(&state.data_dir) {
        for r in &res.restored {
            let _ = store.mark_quarantined(&r.restored_path, None);
        }
    }
    Ok(res)
}

#[tauri::command]
async fn get_watch_status(app: AppHandle) -> Result<WatchStatus, String> {
    run_blocking(app, false, move |state, _app| Ok(get_watch_status_impl(state))).await
}

fn get_watch_status_impl(state: &AppState) -> WatchStatus {
    build_watch_status(&state.data_dir, &state.etw)
}

#[tauri::command]
async fn set_watch_mode(app: AppHandle, enabled: bool) -> Result<WatchStatus, String> {
    run_blocking(app, false, move |state, _app| set_watch_mode_impl(state, enabled)).await
}

fn set_watch_mode_impl(state: &AppState, enabled: bool) -> Result<WatchStatus, String> {
    let store = SettingsStore::new(&state.data_dir).map_err(|e| e.to_string())?;
    let s = store
        .set_watch_mode(Some(enabled))
        .map_err(|e| e.to_string())?;
    state.etw.reconcile(&s, &state.data_dir, &state.vault_dir);
    let _ = elevation::sync_autostart(s.start_in_tray_at_signin, s.watch_mode_enabled);
    Ok(build_watch_status(&state.data_dir, &state.etw))
}

#[tauri::command]
async fn set_watch_paused(app: AppHandle, paused: bool) -> Result<WatchStatus, String> {
    run_blocking(app, false, move |state, _app| set_watch_paused_impl(state, paused)).await
}

fn set_watch_paused_impl(state: &AppState, paused: bool) -> Result<WatchStatus, String> {
    let store = SettingsStore::new(&state.data_dir).map_err(|e| e.to_string())?;
    let s = store
        .update(|s| s.watch_paused = paused)
        .map_err(|e| e.to_string())?;
    state.etw.reconcile(&s, &state.data_dir, &state.vault_dir);
    Ok(build_watch_status(&state.data_dir, &state.etw))
}

#[tauri::command]
async fn set_start_in_tray(app: AppHandle, enabled: bool) -> Result<WatchStatus, String> {
    run_blocking(app, true, move |state, _app| set_start_in_tray_impl(state, enabled)).await
}

fn set_start_in_tray_impl(state: &AppState, enabled: bool) -> Result<WatchStatus, String> {
    let store = SettingsStore::new(&state.data_dir).map_err(|e| e.to_string())?;
    let sentry = store.load().map(|s| s.watch_mode_enabled).unwrap_or(false);
    if !elevation::sync_autostart(enabled, sentry)? {
        set_start_in_tray_at_signin(enabled)?;
    }
    store
        .update(|s| s.start_in_tray_at_signin = enabled)
        .map_err(|e| e.to_string())?;
    Ok(build_watch_status(&state.data_dir, &state.etw))
}

#[tauri::command]
async fn check_for_updates(app: AppHandle) -> Result<scanner_core::updater::UpdateCheck, scanner_core::updater::UpdateError> {
    let _ = app;
    tauri::async_runtime::spawn_blocking(scanner_core::updater::check)
        .await
        .map_err(|e| scanner_core::updater::UpdateError::internal(format!("Background task failed: {}", e)))?
}

#[tauri::command]
async fn download_update(app: AppHandle) -> Result<scanner_core::updater::DownloadResult, scanner_core::updater::UpdateError> {
    tauri::async_runtime::spawn_blocking(move || {
        let mut last = std::time::Instant::now() - Duration::from_secs(1);
        scanner_core::updater::download(&mut |p| {
            if last.elapsed() >= Duration::from_millis(120) || p.phase != "download" {
                last = std::time::Instant::now();
                let _ = app.emit("update-progress", p);
            }
        })
    })
    .await
    .map_err(|e| scanner_core::updater::UpdateError::internal(format!("Background task failed: {}", e)))?
}

#[tauri::command]
fn cancel_update_download() {
    scanner_core::updater::cancel();
}

#[tauri::command]
async fn discard_update(app: AppHandle) -> Result<(), String> {
    run_blocking(app, false, |_, _| {
        scanner_core::updater::discard();
        Ok(())
    })
    .await
}

/// Starts the verified installer, then exits Vigil so its files can be replaced.
#[tauri::command]
async fn install_update(app: AppHandle) -> Result<(), scanner_core::updater::UpdateError> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<AppState>();
        scanner_core::updater::launch_installer()?;
        mark_clean_shutdown(&state.data_dir);
        state.explicit_quit.store(true, Ordering::SeqCst);
        state.etw.shutdown();
        let handle = app.clone();
        std::thread::spawn(move || {
            // Give Explorer a moment to start the installer before this process exits.
            std::thread::sleep(Duration::from_millis(1500));
            handle.exit(0);
        });
        Ok(())
    })
    .await
    .map_err(|e| scanner_core::updater::UpdateError::internal(format!("Background task failed: {}", e)))?
}

#[tauri::command]
async fn open_issues_page(app: AppHandle) -> Result<(), String> {
    run_blocking(app, false, move |_, _| scanner_core::updater::open_issues_page()).await
}

#[tauri::command]
async fn open_release_page(app: AppHandle, url: String) -> Result<(), String> {
    run_blocking(app, false, move |_, _| scanner_core::updater::open_release_page(&url)).await
}

#[tauri::command]
async fn get_admin_mode(app: AppHandle) -> Result<elevation::AdminStatus, String> {
    run_blocking(app, false, |state, _| Ok(elevation::status(&state.data_dir))).await
}

#[tauri::command]
async fn set_admin_mode(app: AppHandle, enabled: bool) -> Result<bool, String> {
    run_blocking(app, false, move |state, app| {
        let exiting = elevation::toggle(&state.data_dir, enabled)?;
        if exiting {
            mark_clean_shutdown(&state.data_dir);
            state.explicit_quit.store(true, Ordering::SeqCst);
            app.exit(0);
        }
        Ok(exiting)
    })
    .await
}

#[tauri::command]
async fn dismiss_admin_refresh(app: AppHandle) -> Result<(), String> {
    run_blocking(app, false, |state, _| elevation::dismiss_refresh(&state.data_dir)).await
}

#[tauri::command]
fn relaunch_vigil_as_admin(app: AppHandle) -> Result<(), String> {
    relaunch_as_admin()?;
    mark_clean_shutdown(&app.state::<AppState>().data_dir);
    app.state::<AppState>().explicit_quit.store(true, Ordering::SeqCst);
    app.exit(0);
    Ok(())
}

/// Recreates the main WebView2 window on demand if it was destroyed when closing to the tray.
fn ensure_main_window(app: &AppHandle, focus_threat_id: Option<&str>) {
    if let Some(win) = app.get_webview_window("main") {
        let _ = win.unminimize();
        let _ = win.show();
        let _ = win.set_focus();
        if let Some(tid) = focus_threat_id {
            let _ = win.emit("open-threat", tid);
        }
        return;
    }
    if let Ok(win) = WebviewWindowBuilder::new(app, "main", WebviewUrl::App("index.html".into()))
        .title("Vigil")
        .inner_size(1280.0, 820.0)
        .min_inner_size(960.0, 640.0)
        .build()
    {
        let _ = win.set_focus();
        if let Some(tid) = focus_threat_id {
            let _ = win.emit("open-threat", tid);
        }
    }
}

/// Passive OS-native file watcher (ReadDirectoryChangesW via notify crate) with 2s debounce.
/// Zero polling, ~0% idle CPU, hashes only on change, alerts silently only on real findings.
fn spawn_passive_watch_loop(app: AppHandle, data_dir: PathBuf, vault_dir: PathBuf, etw: Arc<EtwConsumerController>) {
    std::thread::spawn(move || {
        use notify::{Config, RecommendedWatcher, RecursiveMode, Watcher};
        use std::sync::mpsc::channel;
        use std::time::{Duration, Instant};

        let (tx, rx) = channel();
        let mut watcher = match RecommendedWatcher::new(tx, Config::default()) {
            Ok(w) => w,
            Err(_) => return,
        };
        let mut currently_watched: Vec<PathBuf> = Vec::new();
        let mut debouncer = EventDebouncer::new(Duration::from_secs(2));
        let app_for_toast = app.clone();
        etw.set_toast_callback(Arc::new(move |toast: ToastRecord| {
            let _ = app_for_toast
                .notification()
                .builder()
                .title(&toast.title)
                .body(&toast.body)
                .show();
        }));

        let mut cached_settings: Option<(Instant, AppSettings)> = None;
        loop {
            // Re-read settings at most every 2 s; the loop itself wakes every 500 ms
            // only to flush debounced folder events.
            let refresh = cached_settings
                .as_ref()
                .map(|(at, _)| at.elapsed() >= Duration::from_secs(2))
                .unwrap_or(true);
            if refresh {
                let loaded = SettingsStore::new(&data_dir)
                    .and_then(|s| s.load())
                    .unwrap_or_default();
                cached_settings = Some((Instant::now(), loaded));
                let settings = &cached_settings.as_ref().unwrap().1;
                etw.reconcile(settings, &data_dir, &vault_dir);
            }
            let settings = &cached_settings.as_ref().unwrap().1;

            if settings.watch_mode_enabled && !settings.watch_paused {
                let desired: Vec<PathBuf> = if settings.watch_folders.is_empty() {
                    default_watch_folders(None).into_iter().map(PathBuf::from).collect()
                } else {
                    settings.watch_folders.iter().map(PathBuf::from).collect()
                };
                if desired != currently_watched {
                    for old in &currently_watched {
                        let _ = watcher.unwatch(old);
                    }
                    currently_watched.clear();
                    for p in desired {
                        if p.exists() && watcher.watch(&p, RecursiveMode::NonRecursive).is_ok() {
                            currently_watched.push(p);
                        }
                    }
                }

                // Drain notify events with a short timeout to flush debounced items
                while let Ok(Ok(ev)) = rx.recv_timeout(Duration::from_millis(500)) {
                    for path in ev.paths {
                        debouncer.record(path, Instant::now());
                    }
                }

                let ready = debouncer.drain_ready(Instant::now());
                if !ready.is_empty() {
                    let yara = YaraEngine::shared(&settings.yara_rule_folders);
                    for p in ready {
                        let dets = handle_watched_file_event(&p, &data_dir, Some(&*yara));
                        for det in dets {
                            if should_emit_toast(det.severity, settings.watch_toast_min_severity) {
                                let toast = ToastRecord {
                                    id: uuid::Uuid::new_v4().to_string(),
                                    timestamp: Utc::now().to_rfc3339(),
                                    severity: det.severity,
                                    title: format!("Vigil: {} - {}", det.classification.confidence_band, det.file_name),
                                    body: det.description.clone(),
                                    threat_id: Some(det.id.clone()),
                                    quarantine_id: det.quarantine_id.clone(),
                                    actions: vec!["Open".to_string()],
                                };
                                if let Ok(ts) = ToastHistoryStore::new(&data_dir) {
                                    let _ = ts.record(toast.clone());
                                }
                                // Silent native Windows toast (no sound, no nag)
                                let _ = app
                                    .notification()
                                    .builder()
                                    .title(&toast.title)
                                    .body(&toast.body)
                                    .show();
                            }
                        }
                    }
                }
            } else {
                // Sentry OFF or paused: unwatch everything so CPU stays at 0%
                for old in currently_watched.drain(..) {
                    let _ = watcher.unwatch(&old);
                }
                std::thread::sleep(Duration::from_secs(2));
            }
        }
    });
}


#[tauri::command]
async fn get_detection_history(app: AppHandle, file_path: String, sha256: String, force: Option<bool>) -> Result<DetectionHistory, String> {
    run_blocking(app, false, move |state, _app| get_detection_history_impl(state, file_path, sha256, force)).await
}

fn get_detection_history_impl(state: &AppState, file_path: String, sha256: String, force: Option<bool>) -> Result<DetectionHistory, String> {
    let cache_key = format!("{}|{}", file_path, sha256);
    if !force.unwrap_or(false) {
        if let Some(hit) = HISTORY_CACHE.get(&cache_key) {
            return Ok(hit);
        }
    }
    let known: Vec<(String, String)> = ScanHistoryStore::new(&state.data_dir)
        .and_then(|s| s.list())
        .ok()
        .and_then(|mut list| list.drain(..).next())
        .map(|rec| {
            rec.detections
                .into_iter()
                .map(|d| (d.file_path, d.sha256))
                .collect()
        })
        .unwrap_or_default();
    let history = collect_detection_history(&file_path, &sha256, &known);
    HISTORY_CACHE.put(cache_key, history.clone());
    Ok(history)
}

#[tauri::command]
async fn get_running_processes_for_file(app: AppHandle, file_path: String) -> Result<Vec<RunningProcessInfo>, String> {
    run_blocking(app, false, move |_state, _app| Ok(get_running_processes_for_file_impl(file_path))).await
}

fn get_running_processes_for_file_impl(file_path: String) -> Vec<RunningProcessInfo> {
    find_running_processes_for_file(&file_path)
}

#[tauri::command]
async fn stop_and_quarantine(app: AppHandle, file_path: String, classification_label: String, severity: SeverityLevel, description: String) -> Result<StopAndQuarantineResult, String> {
    run_blocking(app, true, move |state, _app| stop_and_quarantine_impl(state, file_path, classification_label, severity, description)).await
}

fn stop_and_quarantine_impl(state: &AppState, file_path: String, classification_label: String, severity: SeverityLevel, description: String) -> Result<StopAndQuarantineResult, String> {
    let vault = QuarantineVault::new(&state.vault_dir).map_err(|e| e.to_string())?;
    let res = stop_and_quarantine_file(
        &vault,
        std::path::Path::new(&file_path),
        &classification_label,
        severity,
        &description,
    );
    if let Some(ref entry) = res.quarantined_entry {
        if let Ok(store) = ScanHistoryStore::new(&state.data_dir) {
            let _ = store.mark_quarantined(&entry.original_path, Some(entry.id.clone()));
        }
    }
    Ok(res)
}

#[tauri::command]
async fn schedule_quarantine_on_reboot(app: AppHandle, file_path: String, classification_label: String, severity: SeverityLevel, description: String) -> Result<PendingRebootEntry, String> {
    run_blocking(app, true, move |state, _app| schedule_quarantine_on_reboot_impl(state, file_path, classification_label, severity, description)).await
}

fn schedule_quarantine_on_reboot_impl(state: &AppState, file_path: String, classification_label: String, severity: SeverityLevel, description: String) -> Result<PendingRebootEntry, String> {
    let store = PendingRebootStore::new(&state.vault_dir);
    store.schedule(
        std::path::Path::new(&file_path),
        &classification_label,
        severity,
        &description,
    )
}

#[tauri::command]
async fn list_pending_reboot_quarantines(app: AppHandle) -> Result<Vec<PendingRebootEntry>, String> {
    run_blocking(app, false, move |state, _app| Ok(list_pending_reboot_quarantines_impl(state))).await
}

fn list_pending_reboot_quarantines_impl(state: &AppState) -> Vec<PendingRebootEntry> {
    PendingRebootStore::new(&state.vault_dir).list()
}

#[tauri::command]
async fn cancel_pending_reboot_quarantine(app: AppHandle, id: String) -> Result<bool, String> {
    run_blocking(app, true, move |state, _app| cancel_pending_reboot_quarantine_impl(state, id)).await
}

fn cancel_pending_reboot_quarantine_impl(state: &AppState, id: String) -> Result<bool, String> {
    PendingRebootStore::new(&state.vault_dir).cancel(&id)
}

#[tauri::command]
async fn get_startup_integrity(app: AppHandle) -> Result<StartupIntegrityStatus, String> {
    run_blocking(app, false, move |state, _app| Ok(get_startup_integrity_impl(state))).await
}

fn get_startup_integrity_impl(state: &AppState) -> StartupIntegrityStatus {
    state.integrity()
}

#[tauri::command]
async fn get_rootkit_assessment(app: AppHandle, vulnerable_drivers: Vec<String>) -> Result<RootkitAssessment, String> {
    run_blocking(app, false, move |state, _app| Ok(get_rootkit_assessment_impl(state, vulnerable_drivers))).await
}

fn get_rootkit_assessment_impl(state: &AppState, vulnerable_drivers: Vec<String>) -> RootkitAssessment {
    let hidden_procs = CROSS_VIEW_CACHE.get_stale_while_revalidate(|| run_live_process_cross_view(&[]));
    let integrity = state.integrity();
    assess_rootkit_indicators(&hidden_procs, &[], &vulnerable_drivers, Some(&integrity))
}

#[tauri::command]
async fn run_defender_offline_scan(app: AppHandle) -> Result<String, String> {
    run_blocking(app, false, move |_state, _app| run_defender_offline_scan_impl()).await
}

fn run_defender_offline_scan_impl() -> Result<String, String> {
    core_run_defender_offline()
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let base_dir = ProjectDirs::from("com", "vigil", "Vigil")
        .map(|p| p.data_local_dir().to_path_buf())
        .unwrap_or_else(|| std::env::temp_dir().join("vigil-scanner"));
    let start_in_tray = match elevation::boot(&base_dir) {
        elevation::Boot::Exit => return,
        elevation::Boot::Run { tray } => tray,
    };
    let mut context = tauri::generate_context!();
    if start_in_tray {
        context.config_mut().app.windows.clear();
    }
    let app = tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_notification::init())
        .manage(AppState::new())
        .setup(|app| {
            {
                let st = app.state::<AppState>();
                scanner_core::integrity::start_session_watchers(st.data_dir.clone());
            }
            let handle = app.handle().clone();
            elevation::on_activate(move || {
                let h = handle.clone();
                let _ = handle.run_on_main_thread(move || ensure_main_window(&h, None));
            });
            let open_item = MenuItem::with_id(app, "open", "Open Vigil", true, None::<&str>)?;
            let pause_item =
                MenuItem::with_id(app, "pause", "Pause / Resume Sentry", true, None::<&str>)?;
            let quit_item = MenuItem::with_id(app, "quit", "Quit Vigil", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&open_item, &pause_item, &quit_item])?;

            let _tray = TrayIconBuilder::new()
                .menu(&menu)
                .tooltip("Vigil")
                .on_menu_event(|app, event| match event.id.as_ref() {
                    "open" => ensure_main_window(app, None),
                    "pause" => {
                        let st = app.state::<AppState>();
                        if let Ok(store) = SettingsStore::new(&st.data_dir) {
                            let _ = store.update(|s| s.watch_paused = !s.watch_paused);
                        }
                    }
                    "quit" => {
                        let st = app.state::<AppState>();
                        st.etw.shutdown();
                        st.integrity();
                        mark_clean_shutdown(&st.data_dir);
                        st.explicit_quit.store(true, Ordering::SeqCst);
                        app.exit(0);
                    }
                    _ => {}
                })
                .build(app)?;

            let st = app.state::<AppState>();
            let data_dir = st.data_dir.clone();
            let vault_dir = st.vault_dir.clone();
            let etw = Arc::clone(&st.etw);
            // Warm the shared caches in the background so the window appears immediately.
            let warm = app.handle().clone();
            std::thread::spawn(move || {
                let st = warm.state::<AppState>();
                st.integrity();
                let settings = SettingsStore::new(&st.data_dir)
                    .and_then(|s| s.load())
                    .unwrap_or_default();
                let _ = YaraEngine::shared(&settings.yara_rule_folders);
                let _ = MalwareHashDb::shared(Some(&st.data_dir));
                let _ = LolDriversDb::shared(Some(&st.data_dir));
            });
            spawn_passive_watch_loop(app.handle().clone(), data_dir, vault_dir, etw);
            Ok(())
        })
        .on_window_event(|_window, event| {
            // Do NOT prevent_close: when Sentry is ON, let the main WebView2 window
            // destroy completely to release WebView2 RAM (~15-40 MB background footprint).
            // RunEvent::ExitRequested below keeps the tray process alive until explicit Quit.
            if let WindowEvent::CloseRequested { .. } = event {}
        })
        .invoke_handler(tauri::generate_handler![
            get_default_scan_targets,
            start_scan,
            cancel_scan,
            get_scan_status,
            get_scan_history,
            get_scan_by_id,
            get_startup_audit,
            quarantine_threat,
            list_quarantined,
            restore_quarantined,
            quarantine_family,
            restore_family,
            inspect_resource_access,
            get_settings,
            save_settings,
            get_yara_status,
            list_allowlist,
            remove_allowlist,
            keep_safe_update_baseline,
            update_allowlist_behavior_profile,
            start_allowlist_learning_mode,
            lookup_reputation,
            export_report_file,
            list_schedules,
            get_due_schedules,
            create_schedule,
            toggle_schedule_task,
            delete_schedule,
            record_schedule_run,
            get_loldrivers_status,
            update_loldrivers,
            get_malware_hashes_status,
            update_malware_hashes_feed,
            mark_safe,
            get_watch_status,
            dismiss_defender_disabled_notice,
            defender_disabled_notice_dismissed,
            set_watch_mode,
            set_watch_paused,
            set_start_in_tray,
            relaunch_vigil_as_admin,
            get_admin_mode,
            check_delete_protection,
            plan_permanent_delete,
            delete_permanently,
            delete_quarantined_permanently,
            set_admin_mode,
            dismiss_admin_refresh,
            check_for_updates,
            download_update,
            cancel_update_download,
            discard_update,
            install_update,
            open_release_page,
            open_issues_page,
            get_detection_history,
            get_running_processes_for_file,
            stop_and_quarantine,
            schedule_quarantine_on_reboot,
            list_pending_reboot_quarantines,
            cancel_pending_reboot_quarantine,
            get_startup_integrity,
            get_rootkit_assessment,
            run_defender_offline_scan,
        ])
        .build(context)
        .expect("error while building Vigil Tauri application");

    app.run(move |app_handle, event| {
        if let RunEvent::ExitRequested { api, .. } = event {
            let st = app_handle.state::<AppState>();
            if !st.explicit_quit.load(Ordering::SeqCst) {
                let watch_on = SettingsStore::new(&st.data_dir)
                    .and_then(|s| s.load())
                    .map(|s| s.watch_mode_enabled)
                    .unwrap_or(false);
                if watch_on || start_in_tray {
                    // Window is already destroyed (WebView2 memory freed); keep tray alive.
                    api.prevent_exit();
                    return;
                }
            }
            st.etw.shutdown();
        } else if let RunEvent::Exit = event {
            let st = app_handle.state::<AppState>();
            st.etw.shutdown();
            st.integrity();
            mark_clean_shutdown(&st.data_dir);
        }
    });
}
