import { useEffect, useState } from "react";
import { Skeleton } from "./Skeleton";
import { peekCached } from "../api";
import {
  Eye,
  Plus,
  Trash2,
  CheckCircle2,
  AlertTriangle,
  Play,
  Pause,
  ShieldAlert,
  ChevronDown,
  FolderSearch,
  Activity,
  SlidersHorizontal,
  FlaskConical,
  GitBranch,
  Radar,
  Globe,
  KeyRound,
  Eye as EyeIcon,
} from "lucide-react";
import {
  getSettings,
  getWatchStatus,
  isTauriRuntime,
  keepSafeUpdateBaseline,
  listAllowlist,
  relaunchAsAdmin,
  removeAllowlist,
  saveSettings,
  setStartInTray,
  setWatchPaused,
  simulateWatchDrift,
  simulateWatchEtw,
  simulateWatchSpawn,
  simulateSentryGuard,
  startLearningMode,
  updateBehaviorProfile,
} from "../api";
import type {
  AllowlistEntry,
  AppSettings,
  BehaviorResponseAction,
  SeverityLevel,
  ToastRecord,
  WatchStatus,
} from "../types";
import { Collapse } from "../motion";
import { HelpLink, type HelpSectionId } from "./HelpView";
import { sentryController, useSentry } from "../sentry";

interface WatchViewProps {
  onOpenHelp?: (section: HelpSectionId) => void;
  onChanged?: () => void;
  onWatchToast?: (toast: ToastRecord) => void;
}

const DEFAULT_SETTINGS: AppSettings = {
  virustotal_api_key: "",
  malwarebazaar_auth_key: "",
  yara_rule_folders: [],
  skip_anticheat_processes: true,
  watch_mode_enabled: false,
  watch_paused: false,
  watch_folders: [],
  watch_process_check_enabled: false,
  start_in_tray_at_signin: false,
  watch_toast_min_severity: "high",
  watch_behavior_monitoring_enabled: false,
  watch_default_response_action: "alert_only",
  watch_default_also_stop_process: false,
  watch_default_grace_threshold: 3,
};

const PRIVATE_DATA_CATEGORIES = [
  "Browser saved passwords & cookies",
  "Discord tokens",
  "Crypto wallets",
  "SSH keys",
  "Telegram / Steam sessions",
  "Keylogging",
  "Screen capture",
  "Clipboard grabbing",
];

function SectionHead({
  icon,
  title,
  hint,
  open,
  onToggle,
  right,
}: {
  icon: React.ReactNode;
  title: string;
  hint?: string;
  open?: boolean;
  onToggle?: () => void;
  right?: React.ReactNode;
}) {
  const inner = (
    <>
      <span className="watch-section-icon">{icon}</span>
      <span className="watch-section-title">{title}</span>
      {hint && <span className="card-hint">{hint}</span>}
    </>
  );
  return (
    <div className="watch-section-head">
      {onToggle ? (
        <button className="watch-section-toggle" onClick={onToggle} aria-expanded={open}>
          {inner}
          <ChevronDown size={16} className={open ? "chev chev-open" : "chev"} />
        </button>
      ) : (
        <div className="watch-section-toggle static">{inner}</div>
      )}
      {right}
    </div>
  );
}

export function WatchView({ onChanged, onWatchToast, onOpenHelp }: WatchViewProps) {
  // Paint instantly from the last known values on revisit, then revalidate.
  const [settings, setSettings] = useState<AppSettings>(() => peekCached<AppSettings>("get_settings") ?? DEFAULT_SETTINGS);
  const [watchStatus, setWatchStatus] = useState<WatchStatus | null>(() => peekCached<WatchStatus>("get_watch_status") ?? null);
  const sentry = useSentry();
  const [allowlist, setAllowlist] = useState<AllowlistEntry[]>(() => peekCached<AllowlistEntry[]>("list_allowlist") ?? []);
  const [loading, setLoading] = useState(() => peekCached("get_watch_status") === undefined);
  const [newWatchFolder, setNewWatchFolder] = useState("");
  const [expandedProfile, setExpandedProfile] = useState<Record<string, boolean>>({});
  const [profilePathDraft, setProfilePathDraft] = useState<Record<string, string>>({});
  const [notice, setNotice] = useState<string | null>(null);
  const [noticeError, setNoticeError] = useState(false);
  const [saving, setSaving] = useState(false);
  const [foldersOpen, setFoldersOpen] = useState(false);
  const [activityOpen, setActivityOpen] = useState(true);
  const [simOpen, setSimOpen] = useState(true);
  const [guardOpen, setGuardOpen] = useState(false);
  const [newExclusion, setNewExclusion] = useState("");

  const loadAll = async () => {
    try {
      const [s, a, w] = await Promise.all([getSettings(), listAllowlist(), getWatchStatus()]);
      setSettings(s);
      setAllowlist(a);
      setWatchStatus(w);
    } catch (e) {
      setNoticeError(false); setNotice("Failed to load Sentry settings: " + String(e));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadAll();
  }, []);

  const handleSaveSettings = async (next: AppSettings, msg = "Settings saved.") => {
    setSaving(true);
    setNoticeError(false); setNotice(null);
    try {
      const saved = await saveSettings(next);
      setSettings(saved);
      setWatchStatus(await getWatchStatus());
      await sentryController.refresh();
      setNoticeError(false); setNotice(msg);
      onChanged?.();
    } catch (e) {
      setNoticeError(false); setNotice("Save failed: " + String(e));
    } finally {
      setSaving(false);
    }
  };

  const addExclusion = async () => {
    const trimmed = newExclusion.trim();
    if (!trimmed) return;
    const list = settings.sentry_guard_exclusions ?? [];
    if (list.some((x) => x.toLowerCase() === trimmed.toLowerCase())) {
      setNoticeError(false); setNotice("Exclusion already added.");
      return;
    }
    setNewExclusion("");
    await handleSaveSettings({ ...settings, sentry_guard_exclusions: [...list, trimmed] }, "Exclusion added.");
  };

  const watchedFoldersList =
    settings.watch_folders && settings.watch_folders.length > 0
      ? settings.watch_folders
      : watchStatus?.watched_folders ?? [];

  const handleAddWatchFolder = async (folder: string) => {
    const trimmed = folder.trim();
    if (!trimmed) return;
    if (watchedFoldersList.includes(trimmed)) {
      setNoticeError(false); setNotice("Folder already added.");
      return;
    }
    setNewWatchFolder("");
    await handleSaveSettings(
      { ...settings, watch_folders: [...watchedFoldersList, trimmed] },
      "Folder added."
    );
  };

  const handleRemoveWatchFolder = async (folder: string) => {
    await handleSaveSettings(
      { ...settings, watch_folders: watchedFoldersList.filter((f) => f !== folder) },
      "Folder removed."
    );
  };

  const enabled = sentry.enabled;
  const guardOn = Boolean(settings.sentry_guard_enabled);
  const isAutoQuarantine =
    (settings.watch_default_response_action ?? "alert_only") === "auto_quarantine_on_violation";
  const activity = watchStatus?.recent_activity ?? [];

  return (
    <div className="view-stack watch-view">
      <div className="view-header">
        <div>
          <h1 className="view-title">Sentry <HelpLink section="sentry" onOpenHelp={onOpenHelp} label="Help: Sentry" /></h1>
          <p className="view-subtitle">
            Optional, quiet background monitoring of safe files and Downloads. No kernel driver, no Windows service, no network interception.
          </p>
        </div>
        <span className={enabled ? "guarantee-pill watch-pill-on" : "guarantee-pill sentry-pill-off"}>
          <Eye size={14} />
          <span>{enabled ? (sentry.paused ? "Sentry paused" : "Sentry on") : "Sentry off"}</span>
        </span>
      </div>

      {notice && (
        <div className={(noticeError ? "error-banner" : "info-banner") + " notice-anim"} key={notice}>
          {noticeError ? <AlertTriangle size={15} /> : <CheckCircle2 size={15} />}
          <span>{notice}</span>
        </div>
      )}

      {loading ? (
        <section className="card">
          <Skeleton rows={5} label="Loading Sentry settings" />
        </section>
      ) : (
      <>
      {(() => {
        const etw = watchStatus?.etw_status;
        const st = sentry.active ? etw?.state ?? "stopped" : "stopped";
        const label =
          st === "running"
            ? "Running"
            : st === "needs_elevation"
            ? "Stopped (Admin required)"
            : st === "unsupported_os"
            ? "Stopped (Windows 11 ETW)"
            : st === "error"
            ? "Error"
            : "Stopped";
        const dotClass =
          st === "running"
            ? "etw-dot etw-dot-on"
            : st === "needs_elevation"
            ? "etw-dot etw-dot-warn"
            : st === "error"
            ? "etw-dot etw-dot-err"
            : "etw-dot";
        const lastEvt = etw?.last_event_at
          ? new Date(etw.last_event_at).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" })
          : "—";
        return (
          <div className="etw-status-line" role="status" aria-live="polite">
            <span className={dotClass} />
            <span className="etw-status-label">
              ETW Listener ({etw?.session_name || "VigilSentry"}): <strong>{label}</strong>
            </span>
            <span className="etw-sep">·</span>
            <span>{etw?.events_per_minute ?? 0} events/min</span>
            <span className="etw-sep">·</span>
            <span>Last event: {lastEvt}</span>
            {etw?.last_error && (
              <>
                <span className="etw-sep">·</span>
                <span className="etw-err-text" title={etw.last_error}>
                  {etw.last_error}
                </span>
              </>
            )}
          </div>
        );
      })()}

      <div className="watch-grid">
        {/* General */}
        <section className="card watch-card">
          <SectionHead
            icon={<Eye size={16} />}
            title="General"
            right={
              <div style={{ display: "flex", gap: 6 }}>
                <button
                  className={enabled ? "switch-btn on" : "switch-btn"}
                  role="switch"
                  aria-checked={enabled}
                  aria-label="Sentry"
                  disabled={sentry.pending}
                  onClick={async () => {
                    const next = !enabled;
                    try {
                      const w = await sentryController.setEnabled(next);
                      if (!w) return;
                      setWatchStatus(w);
                      setSettings((prev) => ({ ...prev, watch_mode_enabled: w.enabled, watch_paused: w.paused }));
                      setNoticeError(false); setNotice(w.enabled ? "Sentry enabled." : "Sentry turned off.");
                    } catch (e) {
                      const current = sentryController.getSnapshot();
                      setSettings((prev) => ({ ...prev, watch_mode_enabled: current.enabled, watch_paused: current.paused }));
                      setNoticeError(false); setNotice("Could not save Sentry change: " + (e instanceof Error ? e.message : String(e)));
                      try {
                        setWatchStatus(await getWatchStatus());
                      } catch {
                        // The shared state already reflects the saved or previous setting.
                      }
                    }
                    onChanged?.();
                  }}
                >
                  <span className="switch-knob" />
                  <span className="switch-label">{enabled ? "ON" : "OFF"}</span>
                </button>
                {enabled && (
                  <button
                    className="btn btn-secondary btn-sm pop-in"
                    onClick={async () => {
                      const w = await setWatchPaused(!sentry.paused);
                      setWatchStatus(w);
                      await sentryController.refresh();
                      setNoticeError(false); setNotice(w.paused ? "Sentry paused." : "Sentry resumed.");
                    }}
                  >
                    {watchStatus?.paused ? <Play size={13} /> : <Pause size={13} />}
                    <span>{watchStatus?.paused ? "Resume" : "Pause"}</span>
                  </button>
                )}
              </div>
            }
          />
          <p className="watch-desc">
            Off by default. When on, Vigil sits quietly in the system tray and only notifies you about real findings. Closing the window unloads it to free memory.
          </p>
          <div className="watch-rows">
            <label className="watch-row">
              <span>Minimum severity for silent toast (no sounds, no clean-file toasts)</span>
              <select
                className="path-input watch-select"
                value={settings.watch_toast_min_severity ?? "high"}
                onChange={(e) =>
                  void handleSaveSettings(
                    { ...settings, watch_toast_min_severity: e.target.value as SeverityLevel },
                    "Toast severity updated."
                  )
                }
              >
                <option value="critical">Critical only</option>
                <option value="high">High &amp; Critical (default)</option>
                <option value="medium">Medium+</option>
                <option value="low">All findings</option>
              </select>
            </label>
            <label className="watch-row">
              <span>Optional 5-min read-only process check for safe files</span>
              <input
                type="checkbox"
                checked={Boolean(settings.watch_process_check_enabled)}
                onChange={(e) =>
                  void handleSaveSettings(
                    { ...settings, watch_process_check_enabled: e.target.checked },
                    "Process check updated."
                  )
                }
              />
            </label>
            <label className="watch-row">
              <span>Start Vigil in tray at sign-in (off by default)</span>
              <input
                type="checkbox"
                checked={Boolean(watchStatus?.start_in_tray_at_signin)}
                onChange={async (e) => {
                  // Read the checkbox before awaiting: React restores the controlled value afterwards.
                  const on = e.target.checked;
                  try {
                    const w = await setStartInTray(on);
                    setWatchStatus(w);
                    setNoticeError(false); setNotice(w.start_in_tray_at_signin ? "Added sign-in autostart entry." : "Removed sign-in autostart entry.");
                  } catch (err) {
                    setNoticeError(true);
                    setNotice("Could not " + (on ? "add" : "remove") + " the sign-in autostart entry: " + String(err).replace(/^Error:\s*/, ""));
                    try {
                      setWatchStatus(await getWatchStatus());
                    } catch {
                      // Keep the previous status.
                    }
                  }
                }}
              />
            </label>
          </div>

          <div className="watch-sub">
            <SectionHead
              icon={<FolderSearch size={15} />}
              title="Sentry Folders"
              hint={`${watchedFoldersList.length}`}
              open={foldersOpen}
              onToggle={() => setFoldersOpen((o) => !o)}
            />
            <Collapse open={foldersOpen}>
              <div className="watch-sub-body">
                <div style={{ display: "flex", gap: 6, marginBottom: 8 }}>
                  <input
                    className="path-input"
                    placeholder="Add folder path (e.g. C:\Users\April\Downloads)"
                    value={newWatchFolder}
                    onChange={(e) => setNewWatchFolder(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter") void handleAddWatchFolder(newWatchFolder);
                    }}
                  />
                  <button
                    className="btn btn-secondary"
                    onClick={() => void handleAddWatchFolder(newWatchFolder)}
                    disabled={saving}
                    aria-label="Add Sentry folder"
                  >
                    <Plus size={14} />
                  </button>
                </div>
                {watchedFoldersList.length === 0 && (
                  <div className="empty-inline">Safe files and Downloads are watched by default.</div>
                )}
                {watchedFoldersList.map((wf) => (
                  <div key={wf} className="watch-folder-row list-in">
                    <span className="mono-inline">{wf}</span>
                    <button className="icon-btn" onClick={() => void handleRemoveWatchFolder(wf)} aria-label="Remove folder">
                      <Trash2 size={13} />
                    </button>
                  </div>
                ))}
              </div>
            </Collapse>
          </div>
        </section>

        {/* Behavior monitoring & response */}
        <section className="card watch-card">
          <SectionHead icon={<SlidersHorizontal size={16} />} title="Behavior Monitoring &amp; Response" />
          <p className="watch-desc">
            Watches safe files (e.g. cheat loaders) through user-mode Windows event tracing for access outside their allowed areas or to private data.
          </p>

          {!watchStatus?.is_elevated && (
            <div className="watch-admin-note">
              <span>
                <AlertTriangle size={13} style={{ verticalAlign: "middle", marginRight: 5 }} />
                <strong>Needs admin</strong> (Vigil never elevates silently).
              </span>
              <button
                className="btn btn-secondary btn-sm"
                style={{ flexShrink: 0 }}
                onClick={async () => {
                  const res = await relaunchAsAdmin();
                  setNoticeError(false); setNotice(res.note ?? "Requested UAC elevation.");
                }}
              >
                Relaunch as Admin
              </button>
            </div>
          )}

          <div className="watch-rows">
            <label className="watch-row">
              <span>Enable behavior monitoring</span>
              <input
                type="checkbox"
                checked={Boolean(settings.watch_behavior_monitoring_enabled)}
                onChange={(e) =>
                  void handleSaveSettings(
                    { ...settings, watch_behavior_monitoring_enabled: e.target.checked },
                    "Behavior monitoring preference saved."
                  )
                }
              />
            </label>
            <label className="watch-row">
              <span>Response on violation</span>
              <select
                className="path-input watch-select wide"
                value={settings.watch_default_response_action ?? "alert_only"}
                onChange={(e) => {
                  const act = e.target.value as BehaviorResponseAction;
                  void handleSaveSettings(
                    {
                      ...settings,
                      watch_default_response_action: act,
                      watch_default_also_stop_process:
                        act === "auto_quarantine_on_violation" ? settings.watch_default_also_stop_process : false,
                    },
                    "Default response action updated."
                  );
                }}
              >
                <option value="alert_only">Alert only (default)</option>
                <option value="auto_quarantine_on_violation">Auto-quarantine on violation (opt-in)</option>
              </select>
            </label>
            <label className={isAutoQuarantine ? "watch-row" : "watch-row dim"}>
              <span>Also stop the process (never anti-cheat or Windows system processes)</span>
              <input
                type="checkbox"
                disabled={!isAutoQuarantine}
                checked={isAutoQuarantine && Boolean(settings.watch_default_also_stop_process)}
                onChange={(e) =>
                  void handleSaveSettings(
                    { ...settings, watch_default_also_stop_process: e.target.checked },
                    "Process termination preference saved."
                  )
                }
              />
            </label>
            <label className={isAutoQuarantine ? "watch-row" : "watch-row dim"}>
              <span>Quarantine dropped files together with parent (opt-in)</span>
              <input
                type="checkbox"
                disabled={!isAutoQuarantine}
                checked={isAutoQuarantine && Boolean(settings.watch_quarantine_dropped_with_parent)}
                onChange={(e) =>
                  void handleSaveSettings(
                    { ...settings, watch_quarantine_dropped_with_parent: e.target.checked },
                    "Dropped-file quarantine preference saved."
                  )
                }
              />
            </label>
            <label className="watch-row">
              <span>Out-of-scope grace threshold (private data always triggers immediately)</span>
              <input
                type="number"
                min={1}
                max={20}
                className="path-input"
                style={{ width: 70, padding: "4px 8px" }}
                value={settings.watch_default_grace_threshold ?? 3}
                onChange={(e) =>
                  void handleSaveSettings(
                    { ...settings, watch_default_grace_threshold: Math.max(1, Number(e.target.value) || 3) },
                    "Grace threshold updated."
                  )
                }
              />
            </label>
          </div>

          <div className="watch-private">
            <div className="watch-private-title">Private data checked for</div>
            <div className="watch-chips">
              {PRIVATE_DATA_CATEGORIES.map((c) => (
                <span key={c} className="pill pill-muted">{c}</span>
              ))}
            </div>
          </div>
        </section>
        {/* Guard Everything */}
        <section className="card watch-card guard-card">
          <SectionHead
            icon={<Radar size={16} />}
            title="Guard Everything"
            hint={guardOn ? "on" : "off by default"}
            open={guardOpen}
            onToggle={() => setGuardOpen((o) => !o)}
            right={
              <button
                className={guardOn ? "switch-btn on" : "switch-btn"}
                role="switch"
                aria-checked={guardOn}
                aria-label="Guard Everything"
                onClick={() =>
                  void handleSaveSettings(
                    { ...settings, sentry_guard_enabled: !guardOn },
                    !guardOn ? "Guard Everything enabled (observes and alerts only)." : "Guard Everything turned off."
                  )
                }
              >
                <span className="switch-knob" />
                <span className="switch-label">{guardOn ? "ON" : "OFF"}</span>
              </button>
            }
          />
          <p className="watch-desc">
            Optional layer that watches <strong>any</strong> program — not just safe files — for access to sensitive data, remote-access activity, and keylogging or screen capture.
          </p>
          <div className="guard-note">
            <EyeIcon size={13} />
            <span>Observes and alerts — it reacts right after something happens, it doesn't block it.</span>
          </div>
          <Collapse open={guardOpen}>
            <div className="watch-sub-body guard-body">
              {!enabled && (
                <div className="empty-inline" style={{ textAlign: "left", padding: "6px 0" }}>
                  Turn on Sentry above to use Guard Everything.
                </div>
              )}
              {!watchStatus?.is_elevated && (
                <div className="watch-admin-note">
                  <span>
                    <AlertTriangle size={13} style={{ verticalAlign: "middle", marginRight: 5 }} />
                    <strong>Needs admin</strong> for user-mode event tracing (Vigil never elevates silently).
                  </span>
                  <button
                    className="btn btn-secondary btn-sm"
                    style={{ flexShrink: 0 }}
                    onClick={async () => {
                      const res = await relaunchAsAdmin();
                      setNoticeError(false); setNotice(res.note ?? "Requested UAC elevation.");
                    }}
                  >
                    Relaunch as Admin
                  </button>
                </div>
              )}
              <div className={guardOn ? "guard-subs" : "guard-subs dim"}>
                <label className="watch-row">
                  <span><KeyRound size={13} className="guard-sub-icon" /> Sensitive data <em className="guard-sub-hint">passwords, cookies, Discord tokens, wallets, SSH keys, Credential Manager</em></span>
                  <input
                    type="checkbox"
                    disabled={!guardOn}
                    checked={guardOn && settings.sentry_guard_sensitive_data !== false}
                    onChange={(e) => void handleSaveSettings({ ...settings, sentry_guard_sensitive_data: e.target.checked }, "Guard Everything updated.")}
                  />
                </label>
                <label className="watch-row">
                  <span><Globe size={13} className="guard-sub-icon" /> Remote access <em className="guard-sub-hint">unknown listeners, repeated outbound connections, unexpected remote tools</em></span>
                  <input
                    type="checkbox"
                    disabled={!guardOn}
                    checked={guardOn && settings.sentry_guard_remote_access !== false}
                    onChange={(e) => void handleSaveSettings({ ...settings, sentry_guard_remote_access: e.target.checked }, "Guard Everything updated.")}
                  />
                </label>
                <label className="watch-row">
                  <span><EyeIcon size={13} className="guard-sub-icon" /> Keylogging / screen capture <em className="guard-sub-hint">shown with an honest confidence level</em></span>
                  <input
                    type="checkbox"
                    disabled={!guardOn}
                    checked={guardOn && settings.sentry_guard_keylog_capture !== false}
                    onChange={(e) => void handleSaveSettings({ ...settings, sentry_guard_keylog_capture: e.target.checked }, "Guard Everything updated.")}
                  />
                </label>
              </div>
              <p className="watch-desc" style={{ marginTop: 8 }}>
                Findings become normal detections in Threats, with severity reasoning and a Family Tree where available. Response follows <strong>Behavior Monitoring &amp; Response</strong>: alert only by default, auto-quarantine only if you opt in. Toasts follow the minimum severity above.
              </p>
              <div className="guard-excl">
                <div className="watch-private-title">Exclusions ({(settings.sentry_guard_exclusions ?? []).length})</div>
                <div style={{ display: "flex", gap: 6, margin: "6px 0" }}>
                  <input
                    className="path-input"
                    placeholder="Program name, full path, or folder (e.g. backup.exe)"
                    value={newExclusion}
                    onChange={(e) => setNewExclusion(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter") void addExclusion();
                    }}
                  />
                  <button className="btn btn-secondary" onClick={() => void addExclusion()} disabled={saving} aria-label="Add exclusion">
                    <Plus size={14} />
                  </button>
                </div>
                {(settings.sentry_guard_exclusions ?? []).map((x) => (
                  <div key={x} className="watch-folder-row list-in">
                    <span className="mono-inline">{x}</span>
                    <button
                      className="icon-btn"
                      aria-label="Remove exclusion"
                      onClick={() =>
                        void handleSaveSettings(
                          { ...settings, sentry_guard_exclusions: (settings.sentry_guard_exclusions ?? []).filter((y) => y !== x) },
                          "Exclusion removed."
                        )
                      }
                    >
                      <Trash2 size={13} />
                    </button>
                  </div>
                ))}
              </div>
            </div>
          </Collapse>
        </section>

      </div>

      {/* Scope profiles */}
      <section className="card watch-card">
        <SectionHead icon={<ShieldAlert size={16} />} title="Marked safe" hint={`${allowlist.length} safe file${allowlist.length === 1 ? "" : "s"}`} />
        <p className="watch-desc">
          Files marked safe are hidden from scans while Vigil watches for changes. Expand a file to edit the folders it may use or relearn them. Removing a file stops watching it and shows it in scans again.
        </p>
        {allowlist.length === 0 ? (
          <div className="empty-inline">No safe files yet. Use Mark safe on a detection in the Threats tab.</div>
        ) : (
          <div className="watch-profiles">
            {allowlist.map((entry) => {
              const profOpen = expandedProfile[entry.id] ?? false;
              const prof = entry.behavior_profile;
              return (
                <div key={entry.id} className="watch-profile list-in">
                 <div style={{ display: "flex", alignItems: "center" }}>
                  <button
                    className="watch-profile-head"
                    onClick={() => setExpandedProfile((p) => ({ ...p, [entry.id]: !profOpen }))}
                    aria-expanded={profOpen}
                  >
                    <div style={{ minWidth: 0 }}>
                      <div style={{ fontWeight: 600, fontSize: 13 }}>
                        {entry.file_name}{" "}
                        {entry.changed_since_baseline ? (
                          <span className="badge badge-critical" style={{ marginLeft: 6 }}>Changed since baseline</span>
                        ) : (
                          <span className="badge badge-clean" style={{ marginLeft: 6 }}>Baseline intact</span>
                        )}
                      </div>
                      <div className="mono-inline" style={{ fontSize: 11, opacity: 0.72 }}>
                        {entry.path ?? entry.sha256.slice(0, 16) + "…"} · {prof?.allowed_paths.length ?? 0} allowed paths
                      </div>
                    </div>
                    <ChevronDown size={16} className={profOpen ? "chev chev-open" : "chev"} />
                  </button>
                  <div style={{ display: "flex", flexShrink: 0, gap: 6, padding: "0 12px 0 0" }}>
                    {entry.changed_since_baseline && (
                      <button
                        className="btn btn-secondary btn-sm"
                        onClick={async () => {
                          try {
                            await keepSafeUpdateBaseline(entry.id);
                            await loadAll();
                            setNoticeError(false); setNotice("Updated baseline for " + entry.file_name);
                            onChanged?.();
                          } catch (e) {
                            setNoticeError(false); setNotice("Could not update " + entry.file_name + ": " + String(e));
                          }
                        }}
                      >
                        Keep safe (update baseline)
                      </button>
                    )}
                    <button
                      className="btn btn-secondary btn-sm"
                      onClick={async () => {
                        try {
                          await removeAllowlist(entry.id);
                          await loadAll();
                          setNoticeError(false); setNotice("Removed " + entry.file_name + " from Marked safe and stopped watching it.");
                          onChanged?.();
                        } catch (e) {
                          setNoticeError(false); setNotice("Could not remove " + entry.file_name + ": " + String(e));
                        }
                      }}
                      aria-label={"Remove " + entry.file_name + " from Marked safe"}
                      title="Remove from Marked safe and stop watching"
                    >
                      <Trash2 size={12} />
                      Remove
                    </button>
                  </div>
                 </div>
                  <Collapse open={profOpen && Boolean(prof)}>
                    {prof && (
                      <div className="watch-profile-body">
                        <div className="row-between" style={{ marginBottom: 6 }}>
                          <strong style={{ fontSize: 12 }}>Allowed Paths</strong>
                          <button
                            className="btn btn-secondary btn-sm"
                            onClick={async () => {
                              await startLearningMode(entry.id, 10);
                              await loadAll();
                              setNoticeError(false); setNotice("Learning mode active for 10 minutes on " + entry.file_name);
                            }}
                          >
                            Learn for 10 min
                          </button>
                        </div>
                        {prof.learning_until && (
                          <div className="badge badge-medium pop-in" style={{ marginBottom: 6 }}>
                            Learning until {new Date(prof.learning_until).toLocaleTimeString()}
                          </div>
                        )}
                        {prof.allowed_paths.length === 0 && <div className="empty-inline">No allowed paths yet.</div>}
                        {prof.allowed_paths.map((ap, i) => (
                          <div key={i} className="watch-path-row">
                            <span className="mono-inline" style={{ fontSize: 11 }}>• {ap}</span>
                            <button
                              className="icon-btn"
                              aria-label="Remove allowed path"
                              onClick={async () => {
                                await updateBehaviorProfile(entry.id, {
                                  ...prof,
                                  allowed_paths: prof.allowed_paths.filter((_, j) => j !== i),
                                });
                                await loadAll();
                                setNoticeError(false); setNotice("Removed allowed path from " + entry.file_name);
                              }}
                            >
                              <Trash2 size={12} />
                            </button>
                          </div>
                        ))}
                        <div style={{ display: "flex", gap: 6, marginTop: 6 }}>
                          <input
                            className="path-input"
                            style={{ fontSize: 11, padding: "4px 8px" }}
                            placeholder="Add allowed folder path..."
                            value={profilePathDraft[entry.id] ?? ""}
                            onChange={(e) => setProfilePathDraft((p) => ({ ...p, [entry.id]: e.target.value }))}
                          />
                          <button
                            className="btn btn-secondary btn-sm"
                            onClick={async () => {
                              const val = (profilePathDraft[entry.id] ?? "").trim();
                              if (!val) return;
                              await updateBehaviorProfile(entry.id, {
                                ...prof,
                                allowed_paths: [...prof.allowed_paths, val],
                              });
                              setProfilePathDraft((p) => ({ ...p, [entry.id]: "" }));
                              await loadAll();
                              setNoticeError(false); setNotice("Added allowed path to " + entry.file_name);
                            }}
                          >
                            Add
                          </button>
                        </div>
                      </div>
                    )}
                  </Collapse>
                </div>
              );
            })}
          </div>
        )}
      </section>

      {/* Recent activity */}
      <section className="card watch-card">
        <SectionHead
          icon={<Activity size={16} />}
          title="Recent Activity"
          hint={`${activity.length}`}
          open={activityOpen}
          onToggle={() => setActivityOpen((o) => !o)}
        />
        <Collapse open={activityOpen}>
          <div className="watch-sub-body">
            {activity.length === 0 ? (
              <div className="empty-inline">Quiet — no findings recorded yet. Clean files never generate alerts.</div>
            ) : (
              <div className="watch-activity">
                {activity.slice(0, 12).map((act) => (
                  <div key={act.id} className="watch-activity-row list-in">
                    <div style={{ fontWeight: 600, display: "flex", gap: 6, alignItems: "center", flexWrap: "wrap" }}>
                      {(act.kind === "spawn" || act.kind === "drop" || act.kind === "drop_scan") && (
                        <span className={act.kind === "drop_scan" ? "badge badge-low" : "badge badge-high"}>
                          {act.kind === "spawn" ? "Spawned" : act.kind === "drop" ? "Dropped" : "Drop scan"}
                        </span>
                      )}
                      <span>{act.summary}</span>
                    </div>
                    <div className="mono-inline" style={{ fontSize: 11, opacity: 0.7 }}>
                      {new Date(act.timestamp).toLocaleTimeString()} · {act.file_path}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </Collapse>
      </section>

      {!isTauriRuntime() && (
        <section className="card watch-card">
          <SectionHead
            icon={<FlaskConical size={16} />}
            title="Preview Simulator"
            hint="preview only"
            open={simOpen}
            onToggle={() => setSimOpen((o) => !o)}
          />
          <Collapse open={simOpen}>
            <div className="watch-sub-body" style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
              <button
                className="btn btn-secondary"
                onClick={async () => {
                  const res = await simulateWatchDrift();
                  setWatchStatus(res.watch_status);
                  if (res.toast) onWatchToast?.(res.toast);
                  setNoticeError(false); setNotice("Simulated drift on trusted_helper.ps1 — check Threats tab.");
                  onChanged?.();
                }}
              >
                <ShieldAlert size={14} />
                <span>Simulate Safe-File Drift</span>
              </button>
              <button
                className="btn btn-primary"
                onClick={async () => {
                  const res = await simulateWatchEtw();
                  setWatchStatus(res.watch_status);
                  if (res.toast) onWatchToast?.(res.toast);
                  setNoticeError(false); setNotice(
                    res.detection?.quarantined
                      ? "Replayed ETW violation (Chrome Login Data + Discord leveldb) — auto-quarantined with Restore option."
                      : "Replayed ETW violation (Chrome Login Data + Discord leveldb) — alert recorded."
                  );
                  onChanged?.();
                }}
              >
                <Play size={14} />
                <span>Replay ETW Cheat-Loader Violation</span>
              </button>
              <button
                className="btn btn-secondary"
                onClick={async () => {
                  const res = await simulateWatchSpawn();
                  setWatchStatus(res.watch_status);
                  if (res.toast) onWatchToast?.(res.toast);
                  setNoticeError(false); setNotice(
                    res.detection?.quarantined
                      ? "Simulated spawn + dropped executable from watched_cheat_loader.exe — auto-quarantined (opt-in setting)."
                      : "Simulated spawn + dropped executable from watched_cheat_loader.exe — recorded in Recent Activity; dropped file queued for an on-demand scan."
                  );
                  onChanged?.();
                }}
              >
                <GitBranch size={14} />
                <span>Simulate Spawn &amp; Dropped File</span>
              </button>
              <button
                className="btn btn-secondary"
                onClick={async () => {
                  const res = await simulateSentryGuard();
                  setWatchStatus(res.watch_status);
                  if (res.toasts?.[0]) onWatchToast?.(res.toasts[0]);
                  const q = res.detections.filter((d) => d.quarantined).length;
                  setNoticeError(false); setNotice(
                    "Simulated Guard Everything: " + res.detections.length + " finding(s) — unsigned Temp process reading Chrome passwords, unexpected AnyDesk, unknown listener. " +
                      (q > 0 ? q + " auto-quarantined (opt-in setting)." : "Alert only; see Threats and Recent Activity.")
                  );
                  onChanged?.();
                }}
              >
                <Radar size={14} />
                <span>Simulate Guard Everything</span>
              </button>
            </div>
          </Collapse>
        </section>
      )}
      </>
      )}
    </div>
  );
}
