export type ClassificationKind = "malicious" | "cheat_loader" | "obfuscated_packed";
export type SeverityLevel = "low" | "medium" | "high" | "critical";

export type ThreatVerdict = "clean_cheat" | "informational" | "suspicious" | "harmful";

export interface CheatHarmReason {
  category: string;
  summary: string;
  evidence: string;
  severity: "harmful" | "suspicious" | string;
}
export type ScanStatus = "completed" | "cancelled";
export type ScanMode = "quick" | "full" | "custom";
export type SignatureStatus = "trusted" | "signed_unverified" | "unsigned" | "invalid" | "not_applicable";
export type ScheduleFrequency = "daily" | "weekly" | "monthly";

export interface AuthenticodeInfo {
  status: SignatureStatus;
  signer: string | null;
  detail: string;
  severity_modifier: number;
}

export interface ClassificationDetail {
  kind: ClassificationKind;
  family: string | null;
  confidence: number;
  confidence_band: string;
  matched_indicators: string[];
  yara_rules?: string[];
}

export interface SeverityFactor {
  factor: string;
  score: number;
  weight_pct: number;
  explanation: string;
}

export interface SeverityReasoning {
  composite_score: number;
  signature_confidence: SeverityFactor;
  behavior_risk: SeverityFactor;
  file_location_risk: SeverityFactor;
  authenticode_modifier?: number;
  authenticode_note?: string;
  summary: string;
}

export interface ResourceCapability {
  category: string;
  resource: string;
  access_level: string;
  evidence: string;
}

export interface ObservedResourceAccess {
  category: string;
  resource: string;
  observed_at: string | null;
  source: string;
  detail: string;
}

export interface ResourceAccessReport {
  file_path: string;
  is_currently_running: boolean;
  can_access: ResourceCapability[];
  has_accessed: ObservedResourceAccess[];
  observation_note: string;
}

export interface Detection {
  id: string;
  file_path: string;
  file_name: string;
  file_size: number;
  sha256: string;
  description: string;
  classification: ClassificationDetail;
  severity: SeverityLevel;
  severity_reasoning: SeverityReasoning;
  resource_access: ResourceAccessReport;
  quarantined: boolean;
  quarantine_id: string | null;
  signature?: AuthenticodeInfo;
  archive_path?: string | null;
  allowlisted?: boolean;
  memory_info?: MemoryDetectionInfo | null;
  driver_info?: DriverDetectionInfo | null;
  previously_marked_safe?: boolean;
  allowlist_entry_id?: string | null;
  safe_file_diffs?: SafeFileFieldDiff[];
  behavior_info?: BehaviorViolationInfo | null;
  lineage?: LineageGraph | null;
  verdict?: ThreatVerdict;
  verdict_label?: string;
  harm_reasons?: CheatHarmReason[];
  deletion?: { status: string; at: string; on_reboot: boolean; related: string[] } | null;
}

export interface LineageNode {
  id: string;
  kind: "file" | "process" | "persistence" | "embedded" | string;
  label: string;
  path?: string | null;
  pid?: number | null;
  command_line?: string | null;
  started_at?: string | null;
  detection_id?: string | null;
  role: string;
  exists?: boolean;
  quarantined?: boolean;
  quarantine_id?: string | null;
}

export interface LineageEdge {
  from: string;
  to: string;
  relation: "spawned" | "dropped" | "copied_self" | "persists_via" | "embedded" | string;
  source: "static" | "snapshot" | "etw" | string;
  confidence: number;
  timestamp?: string | null;
  reason: string;
}

export interface LineageGraph {
  self_id: string;
  nodes: LineageNode[];
  edges: LineageEdge[];
  spawned_count: number;
  dropped_count: number;
  copies_count: number;
  embedded_count: number;
  persistence_count: number;
  likely_dropped_by_count: number;
  is_dropper: boolean;
  is_self_replicating: boolean;
  can_deploy: boolean;
  dropper_indicators: string[];
  summary: string;
}

export interface FamilyQuarantineResult {
  family_group_id: string;
  entries: QuarantineEntry[];
  skipped: string[];
}

export interface FamilyRestoreResult {
  family_group_id: string;
  restored: RestoreResult[];
  errors: string[];
}

export interface ScanProgress {
  scan_id: string;
  target_path: string;
  files_scanned: number;
  total_files: number | null;
  threats_found: number;
  current_file: string;
  elapsed_ms: number;
  percent: number;
  phase?: string;
  files_discovered?: number;
}

export interface ScanSnapshot {
  running: boolean;
  scan_id: string | null;
  progress: ScanProgress | null;
  last_completed_id: string | null;
  error: string | null;
}

export interface StartupItem {
  id: string;
  name: string;
  source: string;
  command: string;
  target_path: string | null;
  target_exists: boolean;
  signature: AuthenticodeInfo;
  suspicious: boolean;
  flags: string[];
  detection_summary: string | null;
}

export interface ArchiveNotice {
  archive_path: string;
  format: string;
  status: string;
  note: string;
  entries: string[];
}

export interface ScanRecord {
  id: string;
  started_at: string;
  completed_at: string;
  target_path: string;
  scan_mode?: string;
  files_scanned: number;
  threats_found: number;
  suppressed_count?: number;
  duration_ms: number;
  status: ScanStatus;
  detections: Detection[];
  startup_audit?: StartupItem[];
  archive_notices?: ArchiveNotice[];
  memory_summary?: MemoryScanSummary | null;
  driver_audit?: DriverAuditItem[];
  safe_files_changed?: number;
}

export interface QuarantineEntry {
  id: string;
  original_path: string;
  file_name: string;
  original_sha256: string;
  file_size: number;
  quarantined_at: string;
  vault_file_name: string;
  classification_label: string;
  severity: SeverityLevel;
  description: string;
  triggering_events?: BehaviorEvent[];
  family_group_id?: string | null;
}

export interface RestoreResult {
  id: string;
  restored_path: string;
  sha256_verified: boolean;
  bytes_restored: number;
}

export interface DefaultTargetsResponse {
  full_scan_paths: string[];
  quick_scan_paths?: string[];
  vault_dir: string;
  data_dir: string;
  rules_dir?: string;
}

export type BehaviorResponseAction = "alert_only" | "auto_quarantine_on_violation";

export type PrivateDataCategory =
  | "browser_credentials"
  | "discord_tokens"
  | "crypto_wallets"
  | "ssh_keys"
  | "windows_credentials"
  | "telegram_data"
  | "steam_session"
  | "keylogging_indicator"
  | "screen_or_clipboard_capture"
  | "exfil_log_write";

export interface AppSettings {
  virustotal_api_key: string;
  malwarebazaar_auth_key: string;
  yara_rule_folders: string[];
  skip_anticheat_processes?: boolean;
  watch_mode_enabled?: boolean;
  watch_paused?: boolean;
  watch_folders?: string[];
  watch_process_check_enabled?: boolean;
  start_in_tray_at_signin?: boolean;
  watch_toast_min_severity?: SeverityLevel;
  watch_behavior_monitoring_enabled?: boolean;
  watch_default_response_action?: BehaviorResponseAction;
  watch_default_also_stop_process?: boolean;
  watch_default_grace_threshold?: number;
  watch_quarantine_dropped_with_parent?: boolean;
  sentry_guard_enabled?: boolean;
  sentry_guard_sensitive_data?: boolean;
  sentry_guard_remote_access?: boolean;
  sentry_guard_keylog_capture?: boolean;
  sentry_guard_exclusions?: string[];
}

export interface SafeFileFieldDiff {
  field: string;
  baseline_value: string;
  current_value: string;
}

export interface SafeFileBaseline {
  sha256: string;
  file_size: number;
  mtime: string | null;
  last_accessed: string | null;
  zone_identifier: string | null;
  capabilities: string[];
  signature_status: SignatureStatus;
  signer: string | null;
  yara_rules: string[];
  in_startup: boolean;
  startup_sources: string[];
  prefetch_run_count: number | null;
  prefetch_last_run: string | null;
  captured_at: string;
}

export interface SafeFileSnapshot {
  checked_at: string;
  changed: boolean;
  summary: string;
  diffs: SafeFileFieldDiff[];
}

export interface BehaviorProfile {
  allowed_paths: string[];
  allowed_resource_classes: string[];
  grace_threshold: number;
  response_action?: BehaviorResponseAction | null;
  also_stop_process?: boolean | null;
  learning_until?: string | null;
  learned_paths: string[];
}

export interface AllowlistEntry {
  id: string;
  sha256: string;
  path: string | null;
  file_name: string;
  reason: string;
  added_at: string;
  baseline?: SafeFileBaseline | null;
  last_checked_at?: string | null;
  changed_since_baseline?: boolean;
  last_diffs?: SafeFileFieldDiff[];
  timeline?: SafeFileSnapshot[];
  behavior_profile?: BehaviorProfile | null;
}

export interface ReputationProviderResult {
  provider: string;
  status: "found" | "not_found" | "no_key" | "rate_limited" | "error" | string;
  detection_ratio: string | null;
  malicious_count: number | null;
  total_engines: number | null;
  family_names: string[];
  first_seen: string | null;
  permalink: string | null;
  message: string;
}

export interface ReputationLookupResponse {
  sha256: string;
  checked_at: string;
  providers: ReputationProviderResult[];
}

export interface YaraRuleSummary {
  name: string;
  file_path: string;
  description: string | null;
  classification_hint: string | null;
  string_count: number;
}

export interface YaraLoadError {
  file_path: string;
  error: string;
}

export interface YaraStatusReport {
  folders: string[];
  loaded_rules: YaraRuleSummary[];
  errors: YaraLoadError[];
  supported_subset: string;
  bundled_rule_count?: number;
  user_rule_count?: number;
  skipped_bundled_count?: number;
}

export interface ScanSchedule {
  id: string;
  name: string;
  frequency: ScheduleFrequency;
  time_hhmm: string;
  day_of_week: number | null;
  day_of_month: number | null;
  scan_mode: ScanMode | string;
  custom_path: string | null;
  enabled: boolean;
  launch_at_scheduled_time: boolean;
  task_registered: boolean;
  task_name: string;
  next_run_at: string;
  last_run_at: string | null;
  last_result: string | null;
}

export interface MemoryDetectionInfo {
  pid: number;
  process_name: string;
  base_address: string;
  region_size: number;
  protection: string;
  is_rwx: boolean;
  is_unbacked: boolean;
  is_hollowed: boolean;
  backing_path: string | null;
}

export interface SkippedProcess {
  pid: number;
  name: string;
  reason: string;
}

export interface MemoryScanSummary {
  processes_scanned: number;
  regions_inspected: number;
  detections_found: number;
  limited_coverage: boolean;
  elevation_note: string;
  skipped_processes: SkippedProcess[];
}

export interface DriverDetectionInfo {
  driver_name: string;
  service_name: string | null;
  file_path: string | null;
  is_loaded: boolean;
  is_loldriver: boolean;
  loldriver_cve: string | null;
  flags: string[];
  unload_guidance: string;
}

export interface DriverAuditItem {
  id: string;
  name: string;
  service_name: string | null;
  file_path: string | null;
  sha256: string | null;
  is_loaded: boolean;
  signature: AuthenticodeInfo;
  is_loldriver: boolean;
  loldriver_category: string | null;
  loldriver_cve: string | null;
  suspicious: boolean;
  flags: string[];
}

export interface LolDriversStatus {
  source: string;
  entry_count: number;
  last_updated: string | null;
}

export interface BehaviorEvent {
  timestamp: string;
  pid: number;
  process_name: string;
  image_path: string;
  operation: string;
  target_path: string;
  outside_scope: boolean;
  private_data_category?: PrivateDataCategory | null;
  detail: string;
  related_pid?: number | null;
  command_line?: string | null;
}

export interface BehaviorViolationInfo {
  pid: number;
  process_name: string;
  image_path: string;
  allowlist_entry_id?: string | null;
  events: BehaviorEvent[];
  outside_scope_count: number;
  private_data_categories: PrivateDataCategory[];
  response_taken: string;
  quarantine_id?: string | null;
}

export interface ToastRecord {
  id: string;
  timestamp: string;
  severity: SeverityLevel;
  title: string;
  body: string;
  threat_id?: string | null;
  quarantine_id?: string | null;
  actions: string[];
}

export interface WatchActivityEntry {
  id: string;
  timestamp: string;
  kind: string;
  file_path: string;
  summary: string;
  detection_id?: string | null;
}

export interface WatchStatus {
  enabled: boolean;
  paused: boolean;
  watched_folders: string[];
  active_watcher: boolean;
  process_check_enabled: boolean;
  start_in_tray_at_signin: boolean;
  recent_activity: WatchActivityEntry[];
  toast_min_severity: SeverityLevel;
  behavior_monitoring_enabled: boolean;
  is_elevated: boolean;
  default_response_action: BehaviorResponseAction;
  default_also_stop_process: boolean;
  default_grace_threshold: number;
  recent_toasts: ToastRecord[];
  etw_status?: EtwStatus;
}

export interface EtwStatus {
  running: boolean;
  state: "running" | "stopped" | "needs_elevation" | "unsupported_os" | "error" | string;
  session_name: string;
  events_per_minute: number;
  last_event_at?: string | null;
  last_error?: string | null;
  dropped_events?: number;
}

export interface TimelineEntry {
  timestamp?: string | null;
  title: string;
  detail: string;
  source: string;
  confidence: "high" | "medium" | "low" | "correlation" | string;
  category: string;
  note?: string | null;
}

export interface ForensicSourceStatus {
  source: string;
  status: "ok" | "admin_required" | "not_found" | "not_available" | "error" | string;
  count: number;
  note: string;
}

export interface DownloadOrigin {
  zone_id?: number | null;
  zone_label: string;
  host_url?: string | null;
  referrer_url?: string | null;
}

export interface PathStep {
  kind: string;
  timestamp?: string | null;
  path: string;
  detail: string;
  source: string;
}

export interface ShadowCopyMatch {
  shadow_path: string;
  volume_label: string;
  created_at?: string | null;
  file_size: number;
  sha256_match?: boolean | null;
}

export interface SameFileMatch {
  path: string;
  match_kind: string;
  detail: string;
}

export interface PathHistory {
  steps: PathStep[];
  download_origin?: DownloadOrigin | null;
  shadow_copies: ShadowCopyMatch[];
  same_file_matches: SameFileMatch[];
  journal_window_note: string;
}

export interface SrumNetworkSummary {
  bytes_sent: number;
  bytes_received: number;
  window_days: number;
  note: string;
}

export interface DetectionHistory {
  file_path: string;
  file_name: string;
  sha256: string;
  collected_at: string;
  is_elevated: boolean;
  entries: TimelineEntry[];
  sources: ForensicSourceStatus[];
  path_history: PathHistory;
  srum_network?: SrumNetworkSummary | null;
  admin_required_note?: string | null;
}

export interface RunningProcessInfo {
  pid: number;
  name: string;
  exe_path: string;
  protected_reason?: string | null;
}

export interface StopAndQuarantineResult {
  terminated_pids: number[];
  quarantined_entry?: QuarantineEntry | null;
  still_locked: boolean;
  blocked_reason?: string | null;
  message: string;
}

export interface PendingRebootEntry {
  id: string;
  original_path: string;
  file_name: string;
  staged_path: string;
  original_sha256: string;
  file_size: number;
  classification_label: string;
  severity: SeverityLevel;
  description: string;
  scheduled_at: string;
  status: string;
  note?: string | null;
}

export interface DefenderStatus {
  available: boolean;
  antivirus_enabled?: boolean | null;
  realtime_enabled?: boolean | null;
  service_enabled?: boolean | null;
  disabled_warning?: string | null;
  not_installed_note?: string | null;
}

export interface TamperFinding {
  file: string;
  detail: string;
}

export interface StartupIntegrityStatus {
  checked_at: string;
  integrity_ok: boolean;
  tamper_findings: TamperFinding[];
  unexpected_shutdown: boolean;
  unexpected_shutdown_message?: string | null;
  defender: DefenderStatus;
}

export interface RootkitIndicator {
  kind: string;
  summary: string;
  detail: string;
}

export interface RescueScannerOption {
  name: string;
  url: string;
  note: string;
}

export interface RootkitAssessment {
  should_show_guidance: boolean;
  indicators: RootkitIndicator[];
  summary: string;
  manual_steps: string[];
  defender_available?: boolean;
  rescue_scanners?: RescueScannerOption[];
}

export interface MalwareHashStatus {
  source: string;
  updated_at: string;
  entry_count: number;
}

export interface AdminModeStatus {
  supported: boolean;
  state: "off" | "on" | "needs_refresh";
  elevated: boolean;
  copy_version: string | null;
  current_version: string;
  prompt_refresh: boolean;
  error: string | null;
}

export interface DeletePlan {
  path: string;
  blocked_reason: string | null;
  running: string[];
  family: string[];
}

export interface DeleteResult {
  deleted: boolean;
  scheduled: boolean;
  locked: boolean;
  stopped: number;
  related_deleted: string[];
  skipped: string[];
  message: string;
}

export interface UpdateCheck {
  current_version: string;
  latest_version: string;
  update_available: boolean;
  release_url: string;
  notes_excerpt: string;
  /** Change bullets from the release notes, plain text. Empty if the notes have no changes section. */
  notes_changes?: string[];
  /** Change bullets not included in notes_changes. */
  notes_more?: number;
  checksum_available: boolean;
  setup_name: string | null;
}

export interface UpdateDownload {
  version: string;
  setup_path: string;
  sha256: string;
  checksum_source: string;
}

export interface UpdateProgress {
  downloaded: number;
  total: number;
  phase: "checksum" | "download" | "verify";
}

export interface UpdateError {
  message: string;
  offer_release_page: boolean;
  release_url: string;
  cancelled: boolean;
}
