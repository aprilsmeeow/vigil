import { invoke as tauriInvoke, type InvokeArgs } from "@tauri-apps/api/core";
import { createRequestCache } from "./requestCache";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import { open, save } from "@tauri-apps/plugin-dialog";
import type {
  AllowlistEntry,
  AppSettings,
  DefaultTargetsResponse,
  QuarantineEntry,
  ReputationLookupResponse,
  ResourceAccessReport,
  RestoreResult,
  ScanMode,
  ScanProgress,
  ScanSnapshot,
  ScanRecord,
  ScanSchedule,
  ScheduleFrequency,
  SeverityLevel,
  StartupItem,
  BehaviorProfile,
  Detection,
  FamilyQuarantineResult,
  FamilyRestoreResult,
  LolDriversStatus,
  MalwareHashStatus,
  ToastRecord,
  WatchStatus,
  YaraStatusReport,
  DetectionHistory,
  RunningProcessInfo,
  StopAndQuarantineResult,
  PendingRebootEntry,
  StartupIntegrityStatus,
  RootkitAssessment,
} from "./types";

const requests = createRequestCache();

const READ_COMMANDS = new Set([
  "get_default_scan_targets",
  "get_admin_mode",
  "get_scan_history",
  "get_scan_status",
  "get_startup_audit",
  "list_quarantined",
  "get_settings",
  "get_yara_status",
  "list_allowlist",
  "list_schedules",
  "get_due_schedules",
  "get_loldrivers_status",
  "get_malware_hashes_status",
  "get_watch_status",
  "get_detection_history",
  "get_running_processes_for_file",
  "list_pending_reboot_quarantines",
  "get_startup_integrity",
  "get_rootkit_assessment",
]);

const requestKey = (cmd: string, args?: InvokeArgs) => (args ? cmd + JSON.stringify(args) : cmd);

function invoke<T>(cmd: string, args?: InvokeArgs): Promise<T> {
  if (READ_COMMANDS.has(cmd)) return requests.read(requestKey(cmd, args), () => tauriInvoke<T>(cmd, args));
  requests.invalidate();
  return tauriInvoke<T>(cmd, args).finally(() => requests.invalidate());
}

/** Last known result of an argument-less read, used to paint a tab instantly on revisit. */
export function peekCached<T>(cmd: string): T | undefined {
  return requests.peek<T>(cmd);
}

export function isTauriRuntime(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

interface PreviewScanStatus {
  running: boolean;
  progress: ScanProgress | null;
  last_completed: ScanRecord | null;
}

const previewProgressHandlers = new Set<(progress: ScanProgress) => void>();
const previewCompleteHandlers = new Set<(record: ScanRecord) => void>();
let previewPollTimer: number | null = null;
let previewBaselineCompletedId: string | null = null;
let previewSawRunning = false;
let previewLastProgressKey = "";
let previewAwaitingCompletion = false;

function previewFetch<T>(path: string, init?: RequestInit): Promise<T> {
  if (!init && path !== "/api/scan/status") return requests.read(path, () => rawPreviewFetch<T>(path));
  if (init) {
    requests.invalidate();
    return rawPreviewFetch<T>(path, init).finally(() => requests.invalidate());
  }
  return rawPreviewFetch<T>(path);
}

async function rawPreviewFetch<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(path, init);
  const text = await res.text();
  if (!res.ok) {
    let message = text || `Request failed (${res.status})`;
    try {
      const parsed = JSON.parse(text) as { error?: string };
      if (parsed && typeof parsed.error === "string") message = parsed.error;
    } catch {
      // keep raw text
    }
    throw new Error(message);
  }
  return (text ? JSON.parse(text) : null) as T;
}

function previewJson(body: unknown): RequestInit {
  return {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  };
}

function stopPreviewPolling() {
  if (previewPollTimer !== null) {
    window.clearInterval(previewPollTimer);
    previewPollTimer = null;
  }
}

async function pollPreviewStatus() {
  const status = await previewFetch<PreviewScanStatus>("/api/scan/status");
  if (status.progress) {
    const key = [
      status.progress.scan_id,
      status.progress.files_scanned,
      status.progress.percent,
      status.progress.current_file,
    ].join(":");
    if (key !== previewLastProgressKey) {
      previewLastProgressKey = key;
      for (const handler of previewProgressHandlers) handler(status.progress);
    }
  }

  if (status.running) {
    previewSawRunning = true;
    return;
  }

  if (!previewAwaitingCompletion) return;

  const done = status.last_completed;
  if (done && (previewSawRunning || done.id !== previewBaselineCompletedId)) {
    previewAwaitingCompletion = false;
    stopPreviewPolling();
    for (const handler of previewCompleteHandlers) handler(done);
  }
}

function startPreviewPolling() {
  if (previewPollTimer !== null) return;
  previewPollTimer = window.setInterval(() => {
    pollPreviewStatus().catch(() => {});
  }, 150);
  void pollPreviewStatus().catch(() => {});
}

export async function getDefaultScanTargets(): Promise<DefaultTargetsResponse> {
  if (!isTauriRuntime()) return previewFetch<DefaultTargetsResponse>("/api/targets");
  return invoke<DefaultTargetsResponse>("get_default_scan_targets");
}

export async function pickScanFolder(): Promise<string | null> {
  if (!isTauriRuntime()) return null;
  const selected = await open({
    directory: true,
    multiple: false,
    title: "Select folder for Vigil",
  });
  return typeof selected === "string" ? selected : null;
}

export async function startScan(
  mode: ScanMode,
  customPath?: string,
  includeMemoryScan?: boolean,
  includeDriverAudit?: boolean
): Promise<string> {
  if (!isTauriRuntime()) {
    const cur = await previewFetch<PreviewScanStatus>("/api/scan/status");
    previewBaselineCompletedId = cur.last_completed?.id ?? null;
    previewSawRunning = false;
    previewLastProgressKey = "";
    previewAwaitingCompletion = true;
    await previewFetch("/api/scan/start", previewJson({ mode, customPath: customPath ?? null }));
    startPreviewPolling();
    return "started";
  }
  return invoke<string>("start_scan", {
    mode,
    customPath: customPath ?? null,
    includeMemoryScan: includeMemoryScan ?? null,
    includeDriverAudit: includeDriverAudit ?? null,
  });
}

export async function cancelScan(): Promise<boolean> {
  if (!isTauriRuntime()) {
    const res = await previewFetch<{ cancelled: boolean }>("/api/scan/cancel", { method: "POST" });
    return res.cancelled;
  }
  return invoke<boolean>("cancel_scan");
}

export async function getScanHistory(): Promise<ScanRecord[]> {
  if (!isTauriRuntime()) return previewFetch<ScanRecord[]>("/api/history");
  return invoke<ScanRecord[]>("get_scan_history");
}

export async function getStartupAudit(force = false): Promise<StartupItem[]> {
  if (!isTauriRuntime()) return previewFetch<StartupItem[]>("/api/startup");
  return invoke<StartupItem[]>("get_startup_audit", { force });
}

export async function quarantineThreat(params: {
  filePath: string;
  classificationLabel: string;
  severity: SeverityLevel;
  description: string;
}): Promise<QuarantineEntry> {
  if (!isTauriRuntime()) return previewFetch<QuarantineEntry>("/api/quarantine", previewJson(params));
  return invoke<QuarantineEntry>("quarantine_threat", params);
}

export async function listQuarantined(): Promise<QuarantineEntry[]> {
  if (!isTauriRuntime()) return previewFetch<QuarantineEntry[]>("/api/quarantine");
  return invoke<QuarantineEntry[]>("list_quarantined");
}

export async function restoreQuarantined(id: string): Promise<RestoreResult> {
  if (!isTauriRuntime()) {
    return previewFetch<RestoreResult>("/api/quarantine/restore", previewJson({ id }));
  }
  return invoke<RestoreResult>("restore_quarantined", { id });
}

export async function inspectResourceAccess(filePath: string): Promise<ResourceAccessReport> {
  if (!isTauriRuntime()) {
    return previewFetch<ResourceAccessReport>("/api/resources", previewJson({ filePath }));
  }
  return invoke<ResourceAccessReport>("inspect_resource_access", { filePath });
}

export async function getSettings(): Promise<AppSettings> {
  if (!isTauriRuntime()) return previewFetch<AppSettings>("/api/settings");
  return invoke<AppSettings>("get_settings");
}

export async function saveSettings(settings: AppSettings): Promise<AppSettings> {
  if (!isTauriRuntime()) return previewFetch<AppSettings>("/api/settings", previewJson(settings));
  return invoke<AppSettings>("save_settings", { settings });
}

export async function getYaraStatus(): Promise<YaraStatusReport> {
  if (!isTauriRuntime()) return previewFetch<YaraStatusReport>("/api/yara/status");
  return invoke<YaraStatusReport>("get_yara_status");
}

export async function listAllowlist(): Promise<AllowlistEntry[]> {
  if (!isTauriRuntime()) return previewFetch<AllowlistEntry[]>("/api/allowlist");
  return invoke<AllowlistEntry[]>("list_allowlist");
}

export async function markSafe(params: {
  sha256: string;
  path: string | null;
  fileName: string;
  reason: string;
}): Promise<AllowlistEntry> {
  if (!isTauriRuntime()) return previewFetch<AllowlistEntry>("/api/allowlist", previewJson(params));
  return invoke<AllowlistEntry>("mark_safe", params);
}

export async function removeAllowlist(id: string): Promise<boolean> {
  if (!isTauriRuntime()) {
    const res = await previewFetch<{ removed: boolean }>("/api/allowlist/remove", previewJson({ id }));
    return res.removed;
  }
  return invoke<boolean>("remove_allowlist", { id });
}

export async function lookupReputation(sha256: string): Promise<ReputationLookupResponse> {
  if (!isTauriRuntime()) {
    return previewFetch<ReputationLookupResponse>("/api/reputation", previewJson({ sha256 }));
  }
  return invoke<ReputationLookupResponse>("lookup_reputation", { sha256 });
}

export async function exportReport(scanId: string, format: "html" | "pdf"): Promise<string> {
  if (!isTauriRuntime()) {
    const url = `/api/reports/${encodeURIComponent(scanId)}/${format}`;
    const a = document.createElement("a");
    a.href = url;
    a.download = `vigil-report-${scanId.slice(0, 8)}.${format}`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    return `Downloaded vigil-report-${scanId.slice(0, 8)}.${format}`;
  }
  const dest = await save({
    title: `Save Vigil ${format.toUpperCase()} Report`,
    defaultPath: `vigil-report-${scanId.slice(0, 8)}.${format}`,
    filters: [{ name: format.toUpperCase(), extensions: [format] }],
  });
  if (!dest) return "Cancelled";
  return invoke<string>("export_report_file", { scanId, format, destPath: dest });
}

export async function listSchedules(): Promise<ScanSchedule[]> {
  if (!isTauriRuntime()) return previewFetch<ScanSchedule[]>("/api/schedules");
  return invoke<ScanSchedule[]>("list_schedules");
}

export async function getDueSchedules(): Promise<ScanSchedule[]> {
  if (!isTauriRuntime()) return previewFetch<ScanSchedule[]>("/api/schedules/due");
  return invoke<ScanSchedule[]>("get_due_schedules");
}

export async function createSchedule(params: {
  name: string;
  frequency: ScheduleFrequency;
  time_hhmm: string;
  day_of_week: number | null;
  day_of_month: number | null;
  scan_mode: ScanMode;
  custom_path: string | null;
  launch_at_scheduled_time: boolean;
}): Promise<ScanSchedule> {
  if (!isTauriRuntime()) return previewFetch<ScanSchedule>("/api/schedules", previewJson(params));
  return invoke<ScanSchedule>("create_schedule", {
    name: params.name,
    frequency: params.frequency,
    timeHhmm: params.time_hhmm,
    dayOfWeek: params.day_of_week,
    dayOfMonth: params.day_of_month,
    scanMode: params.scan_mode,
    customPath: params.custom_path,
    launchAtScheduledTime: params.launch_at_scheduled_time,
  });
}

export async function toggleScheduleTask(id: string, enable: boolean): Promise<ScanSchedule> {
  if (!isTauriRuntime()) {
    return previewFetch<ScanSchedule>("/api/schedules/toggle", previewJson({ id, enable }));
  }
  return invoke<ScanSchedule>("toggle_schedule_task", { id, enable });
}

export async function deleteSchedule(id: string): Promise<boolean> {
  if (!isTauriRuntime()) {
    const res = await previewFetch<{ deleted: boolean }>("/api/schedules/delete", previewJson({ id }));
    return res.deleted;
  }
  return invoke<boolean>("delete_schedule", { id });
}

export async function recordScheduleRun(id: string, resultSummary: string): Promise<ScanSchedule> {
  if (!isTauriRuntime()) {
    return previewFetch<ScanSchedule>(
      "/api/schedules/record-run",
      previewJson({ id, result_summary: resultSummary })
    );
  }
  return invoke<ScanSchedule>("record_schedule_run", { id, resultSummary });
}

export async function onScanProgress(
  handler: (progress: ScanProgress) => void
): Promise<UnlistenFn> {
  if (!isTauriRuntime()) {
    previewProgressHandlers.add(handler);
    return () => {
      previewProgressHandlers.delete(handler);
    };
  }
  return listen<ScanProgress>("scan-progress", (e) => handler(e.payload));
}

export async function onScanComplete(
  handler: (record: ScanRecord) => void
): Promise<UnlistenFn> {
  if (!isTauriRuntime()) {
    previewCompleteHandlers.add(handler);
    return () => {
      previewCompleteHandlers.delete(handler);
    };
  }
  return listen<ScanRecord>("scan-complete", (e) => handler(e.payload));
}

export async function onScanFailed(handler: (message: string) => void): Promise<UnlistenFn> {
  if (!isTauriRuntime()) return () => {};
  return listen<string>("scan-failed", (e) => handler(e.payload));
}

/** Desktop-only status snapshot, used alongside events. */
export async function getScanStatus(): Promise<ScanSnapshot | null> {
  if (!isTauriRuntime()) return null;
  return invoke<ScanSnapshot>("get_scan_status");
}

export async function getScanById(scanId: string): Promise<ScanRecord | null> {
  return invoke<ScanRecord | null>("get_scan_by_id", { scanId });
}

// ---- Drivers / LOLDrivers ----
export async function getLolDriversStatus(): Promise<LolDriversStatus> {
  if (!isTauriRuntime()) {
    return previewFetch<LolDriversStatus>("/api/drivers/loldrivers-status");
  }
  return invoke<LolDriversStatus>("get_loldrivers_status");
}

export async function updateLolDrivers(): Promise<LolDriversStatus> {
  if (!isTauriRuntime()) {
    return previewFetch<LolDriversStatus>("/api/drivers/update-loldrivers", previewJson({}));
  }
  return invoke<LolDriversStatus>("update_loldrivers");
}

// ---- Safe-File Baseline & Behavior Profiles ----
export async function keepSafeUpdateBaseline(id: string): Promise<AllowlistEntry> {
  if (!isTauriRuntime()) {
    return previewFetch<AllowlistEntry>("/api/allowlist/keep-safe", previewJson({ id }));
  }
  return invoke<AllowlistEntry>("keep_safe_update_baseline", { id });
}

export async function updateBehaviorProfile(
  id: string,
  profile: BehaviorProfile
): Promise<AllowlistEntry> {
  if (!isTauriRuntime()) {
    return previewFetch<AllowlistEntry>("/api/allowlist/profile", previewJson({ id, profile }));
  }
  return invoke<AllowlistEntry>("update_allowlist_behavior_profile", { id, profile });
}

export async function startLearningMode(id: string, minutes: number): Promise<AllowlistEntry> {
  if (!isTauriRuntime()) {
    return previewFetch<AllowlistEntry>("/api/allowlist/learn", previewJson({ id, minutes }));
  }
  return invoke<AllowlistEntry>("start_allowlist_learning_mode", { id, minutes });
}

// ---- Sentry & Behavior Monitoring ----
export async function getWatchStatus(): Promise<WatchStatus> {
  if (!isTauriRuntime()) {
    return previewFetch<WatchStatus>("/api/watch/status");
  }
  return invoke<WatchStatus>("get_watch_status");
}

export async function setWatchMode(enabled: boolean): Promise<WatchStatus> {
  if (!isTauriRuntime()) {
    return previewFetch<WatchStatus>("/api/watch/toggle", previewJson({ enabled }));
  }
  return invoke<WatchStatus>("set_watch_mode", { enabled });
}

export async function setWatchPaused(paused: boolean): Promise<WatchStatus> {
  if (!isTauriRuntime()) {
    return previewFetch<WatchStatus>("/api/watch/pause", previewJson({ paused }));
  }
  return invoke<WatchStatus>("set_watch_paused", { paused });
}

export async function setStartInTray(enabled: boolean): Promise<WatchStatus> {
  if (!isTauriRuntime()) {
    return previewFetch<WatchStatus>("/api/watch/autostart", previewJson({ enabled }));
  }
  return invoke<WatchStatus>("set_start_in_tray", { enabled });
}

export async function relaunchAsAdmin(): Promise<{ ok: boolean; note?: string }> {
  if (!isTauriRuntime()) {
    return previewFetch<{ ok: boolean; note?: string }>("/api/watch/relaunch-admin", previewJson({}));
  }
  await invoke<void>("relaunch_vigil_as_admin");
  return { ok: true };
}

export async function simulateWatchDrift(): Promise<{
  detections: Detection[];
  toast: ToastRecord | null;
  watch_status: WatchStatus;
}> {
  return previewFetch("/api/watch/simulate-drift", previewJson({}));
}

export async function simulateWatchEtw(): Promise<{
  detection: Detection | null;
  toast: ToastRecord | null;
  process_stopped: boolean;
  watch_status: WatchStatus;
}> {
  return previewFetch("/api/watch/simulate-etw", previewJson({}));
}

export async function quarantineFamily(params: {
  filePath: string;
  classificationLabel: string;
  severity: SeverityLevel;
  description: string;
  relatedPaths: string[];
}): Promise<FamilyQuarantineResult> {
  if (!isTauriRuntime()) {
    return previewFetch<FamilyQuarantineResult>(
      "/api/quarantine/family",
      previewJson({
        file_path: params.filePath,
        classification_label: params.classificationLabel,
        severity: params.severity,
        description: params.description,
        related_paths: params.relatedPaths,
      })
    );
  }
  return invoke<FamilyQuarantineResult>("quarantine_family", params);
}

export async function restoreFamily(familyGroupId: string): Promise<FamilyRestoreResult> {
  if (!isTauriRuntime()) {
    return previewFetch<FamilyRestoreResult>(
      "/api/quarantine/restore-family",
      previewJson({ family_group_id: familyGroupId })
    );
  }
  return invoke<FamilyRestoreResult>("restore_family", { familyGroupId });
}

export async function simulateWatchSpawn(): Promise<{
  detection: Detection | null;
  toast: ToastRecord | null;
  process_stopped: boolean;
  watch_status: WatchStatus;
}> {
  return previewFetch("/api/watch/simulate-spawn", previewJson({}));
}

export async function simulateSentryGuard(): Promise<{
  findings: unknown[];
  detections: Detection[];
  toasts: ToastRecord[];
  watch_status: WatchStatus;
}> {
  return previewFetch("/api/sentry/simulate-guard", previewJson({}));
}

export async function getDetectionHistory(
  filePath: string,
  sha256: string,
  force = false
): Promise<DetectionHistory> {
  if (!isTauriRuntime()) {
    return previewFetch<DetectionHistory>(
      "/api/forensics/history",
      previewJson({ file_path: filePath, sha256 })
    );
  }
  return invoke<DetectionHistory>("get_detection_history", { filePath, sha256, force });
}

export async function getRunningProcessesForFile(
  filePath: string
): Promise<RunningProcessInfo[]> {
  if (!isTauriRuntime()) {
    return previewFetch<RunningProcessInfo[]>(
      "/api/remediation/processes",
      previewJson({ file_path: filePath })
    );
  }
  return invoke<RunningProcessInfo[]>("get_running_processes_for_file", { filePath });
}

export async function stopAndQuarantine(params: {
  filePath: string;
  classificationLabel: string;
  severity: SeverityLevel;
  description: string;
}): Promise<StopAndQuarantineResult> {
  if (!isTauriRuntime()) {
    return previewFetch<StopAndQuarantineResult>(
      "/api/remediation/stop-quarantine",
      previewJson({
        file_path: params.filePath,
        classification_label: params.classificationLabel,
        severity: params.severity,
        description: params.description,
      })
    );
  }
  return invoke<StopAndQuarantineResult>("stop_and_quarantine", params);
}

export async function scheduleQuarantineOnReboot(params: {
  filePath: string;
  classificationLabel: string;
  severity: SeverityLevel;
  description: string;
}): Promise<PendingRebootEntry> {
  if (!isTauriRuntime()) {
    return previewFetch<PendingRebootEntry>(
      "/api/remediation/schedule-reboot",
      previewJson({
        file_path: params.filePath,
        classification_label: params.classificationLabel,
        severity: params.severity,
        description: params.description,
      })
    );
  }
  return invoke<PendingRebootEntry>("schedule_quarantine_on_reboot", params);
}

export async function listPendingRebootQuarantines(): Promise<PendingRebootEntry[]> {
  if (!isTauriRuntime()) {
    return previewFetch<PendingRebootEntry[]>("/api/remediation/pending-reboot");
  }
  return invoke<PendingRebootEntry[]>("list_pending_reboot_quarantines");
}

export async function cancelPendingRebootQuarantine(id: string): Promise<boolean> {
  if (!isTauriRuntime()) {
    const res = await previewFetch<{ cancelled: boolean }>(
      "/api/remediation/cancel-reboot",
      previewJson({ id })
    );
    return res.cancelled;
  }
  return invoke<boolean>("cancel_pending_reboot_quarantine", { id });
}

export async function getStartupIntegrity(): Promise<StartupIntegrityStatus> {
  if (!isTauriRuntime()) {
    return previewFetch<StartupIntegrityStatus>("/api/integrity/status");
  }
  return invoke<StartupIntegrityStatus>("get_startup_integrity");
}

export async function getRootkitAssessment(
  vulnerableDrivers: string[]
): Promise<RootkitAssessment> {
  if (!isTauriRuntime()) {
    return previewFetch<RootkitAssessment>(
      "/api/integrity/rootkit-assessment",
      previewJson({ vulnerable_drivers: vulnerableDrivers })
    );
  }
  return invoke<RootkitAssessment>("get_rootkit_assessment", { vulnerableDrivers });
}

export async function runDefenderOfflineScan(): Promise<string> {
  if (!isTauriRuntime()) {
    const res = await previewFetch<{ message: string }>(
      "/api/integrity/defender-offline",
      previewJson({})
    );
    return res.message;
  }
  return invoke<string>("run_defender_offline_scan");
}

export async function getMalwareHashesStatus(): Promise<MalwareHashStatus> {
  if (!isTauriRuntime()) {
    return previewFetch<MalwareHashStatus>("/api/malware-hashes/status");
  }
  return invoke<MalwareHashStatus>("get_malware_hashes_status");
}

export async function updateMalwareHashesFeed(): Promise<MalwareHashStatus> {
  if (!isTauriRuntime()) {
    return previewFetch<MalwareHashStatus>("/api/malware-hashes/update", previewJson({}));
  }
  return invoke<MalwareHashStatus>("update_malware_hashes_feed");
}

// Browser preview keeps a simulated admin mode in memory.
const previewAdmin: import("./types").AdminModeStatus = {
  supported: true, state: "off", elevated: false, copy_version: null,
  current_version: "1.2.9", prompt_refresh: false, error: null,
};

export async function getAdminMode(): Promise<import("./types").AdminModeStatus> {
  if (!isTauriRuntime()) return { ...previewAdmin };
  return invoke("get_admin_mode");
}

/** Resolves true when Vigil is restarting to apply the change. */
export async function setAdminMode(enabled: boolean): Promise<boolean> {
  if (!isTauriRuntime()) {
    previewAdmin.state = enabled ? "on" : "off";
    previewAdmin.copy_version = enabled ? previewAdmin.current_version : null;
    return false;
  }
  return invoke<boolean>("set_admin_mode", { enabled });
}

export async function dismissAdminRefresh(): Promise<void> {
  if (!isTauriRuntime()) return;
  return invoke<void>("dismiss_admin_refresh");
}

type DeletePlanT = import("./types").DeletePlan;
type DeleteResultT = import("./types").DeleteResult;
const PREVIEW_NO_DELETE = "Permanent delete is only available in the Windows app.";

export async function checkDeleteProtection(paths: string[]): Promise<(string | null)[]> {
  if (!isTauriRuntime()) return paths.map(() => null);
  return requests.read("del:" + paths.join("|"), () => tauriInvoke<(string | null)[]>("check_delete_protection", { paths }));
}

export async function planPermanentDelete(scanId: string, detectionId: string, path: string): Promise<DeletePlanT> {
  if (!isTauriRuntime()) return { path, blocked_reason: null, running: [], family: [] };
  return tauriInvoke<DeletePlanT>("plan_permanent_delete", { scanId, detectionId });
}

export async function deletePermanently(scanId: string, detectionId: string, includeFamily: boolean, onReboot: boolean): Promise<DeleteResultT> {
  if (!isTauriRuntime()) throw PREVIEW_NO_DELETE;
  return invoke<DeleteResultT>("delete_permanently", { scanId, detectionId, includeFamily, onReboot });
}

export async function deleteQuarantinedPermanently(id: string, includeFamily: boolean): Promise<DeleteResultT> {
  if (!isTauriRuntime()) throw PREVIEW_NO_DELETE;
  return invoke<DeleteResultT>("delete_quarantined_permanently", { id, includeFamily });
}

export async function checkForUpdates(): Promise<import("./types").UpdateCheck> {
  if (!isTauriRuntime()) {
    return { current_version: "1.2.9", latest_version: "1.2.9", update_available: false, release_url: "", notes_excerpt: "", checksum_available: false, setup_name: null };
  }
  return tauriInvoke("check_for_updates");
}

export async function downloadUpdate(): Promise<import("./types").UpdateDownload> {
  if (!isTauriRuntime()) throw "Updates are only available in the Windows app.";
  return tauriInvoke("download_update");
}

export async function cancelUpdateDownload(): Promise<void> {
  if (!isTauriRuntime()) return;
  return tauriInvoke("cancel_update_download");
}

export async function discardUpdate(): Promise<void> {
  if (!isTauriRuntime()) return;
  return tauriInvoke("discard_update");
}

export async function installUpdate(): Promise<void> {
  if (!isTauriRuntime()) throw "Updates are only available in the Windows app.";
  return tauriInvoke("install_update");
}

export async function openReleasePage(url: string): Promise<void> {
  if (!isTauriRuntime()) return;
  return tauriInvoke("open_release_page", { url });
}

export async function dismissDefenderDisabledNotice(): Promise<void> {
  if (!isTauriRuntime()) {
    try { localStorage.setItem("vigil.defenderNoticeDismissed", "1"); } catch { /* ignore */ }
    return;
  }
  return invoke<void>("dismiss_defender_disabled_notice");
}

export async function defenderDisabledNoticeDismissed(): Promise<boolean> {
  if (!isTauriRuntime()) {
    try { return localStorage.getItem("vigil.defenderNoticeDismissed") === "1"; } catch { return false; }
  }
  return invoke<boolean>("defender_disabled_notice_dismissed");
}
