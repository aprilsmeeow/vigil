import { useEffect, useState } from "react";
import { Skeleton } from "./Skeleton";
import { AdminModeSetting } from "./AdminMode";
import { UpdateSetting } from "./UpdateSetting";
import {
  X,
  KeyRound,
  FileCode2,
  ShieldCheck,
  Eye,
  Plus,
  Trash2,
  CheckCircle2,
  RefreshCw,
} from "lucide-react";
import {
  getLolDriversStatus,
  getMalwareHashesStatus,
  getSettings,
  getYaraStatus,
  keepSafeUpdateBaseline,
  listAllowlist,
  pickScanFolder,
  removeAllowlist,
  saveSettings,
  updateLolDrivers,
  updateMalwareHashesFeed,
} from "../api";
import { usePresence } from "../motion";
import type {
  AllowlistEntry,
  AppSettings,
  LolDriversStatus,
  MalwareHashStatus,
  YaraStatusReport,
} from "../types";

interface SettingsDrawerProps {
  open: boolean;
  onClose: () => void;
  onChanged?: () => void;
  onOpenWatch?: () => void;
}

export function SettingsDrawer({ open, onClose, onChanged, onOpenWatch }: SettingsDrawerProps) {
  const [tab, setTab] = useState<"allowlist" | "yara" | "keys">("allowlist");
  const [settings, setSettings] = useState<AppSettings>({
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
  });
  const [newFolder, setNewFolder] = useState("");
  const [yaraStatus, setYaraStatus] = useState<YaraStatusReport | null>(null);
  const [lolStatus, setLolStatus] = useState<LolDriversStatus | null>(null);
  const [hashStatus, setHashStatus] = useState<MalwareHashStatus | null>(null);
  const [allowlist, setAllowlist] = useState<AllowlistEntry[]>([]);
  const [notice, setNotice] = useState<string | null>(null);
  const { mounted, shown } = usePresence(open);
  const [saving, setSaving] = useState(false);
  const [loaded, setLoaded] = useState(false);

  const loadAll = async () => {
    try {
      const [s, y, a, l, h] = await Promise.all([
        getSettings(),
        getYaraStatus(),
        listAllowlist(),
        getLolDriversStatus(),
        getMalwareHashesStatus(),
      ]);
      setSettings(s);
      setYaraStatus(y);
      setAllowlist(a);
      setLolStatus(l);
      setHashStatus(h);
    } catch (e) {
      setNotice("Failed to load settings: " + String(e));
    } finally {
      setLoaded(true);
    }
  };

  useEffect(() => {
    if (open) {
      setNotice(null);
      void loadAll();
    }
  }, [open]);


  const handleSaveSettings = async (next: AppSettings, msg = "Settings saved.") => {
    setSaving(true);
    setNotice(null);
    try {
      const saved = await saveSettings(next);
      setSettings(saved);
      const y = await getYaraStatus();
      setYaraStatus(y);
      setNotice(msg);
      onChanged?.();
    } catch (e) {
      setNotice("Save failed: " + String(e));
    } finally {
      setSaving(false);
    }
  };

  const handleAddYaraFolder = async (folder: string) => {
    const trimmed = folder.trim();
    if (!trimmed) return;
    if (settings.yara_rule_folders.includes(trimmed)) {
      setNotice("Folder already added.");
      return;
    }
    setNewFolder("");
    await handleSaveSettings(
      { ...settings, yara_rule_folders: [...settings.yara_rule_folders, trimmed] },
      "YARA folder added."
    );
  };

  if (!mounted) return null;

  return (
    <div className={shown ? "drawer-backdrop is-open" : "drawer-backdrop"} onClick={onClose}>
      <aside
        className="drawer-panel"
        style={{ width: "min(680px, 95vw)" }}
        onClick={(e) => e.stopPropagation()}
      >
        <div className="drawer-header">
          <div>
            <h2 className="drawer-title">Settings</h2>
            <p className="drawer-subtitle">
              On-demand by default. API keys, YARA rules, drivers, and safe files.
            </p>
          </div>
          <button className="icon-btn" onClick={onClose} aria-label="Close settings">
            <X size={18} />
          </button>
        </div>

        <AdminModeSetting />
        <UpdateSetting />

        <div className="subtab-row" style={{ marginBottom: 14, flexWrap: "wrap" }}>
          <button
            className={tab === "allowlist" ? "subtab active" : "subtab"}
            onClick={() => setTab("allowlist")}
          >
            <ShieldCheck size={14} />
            <span>Safe Files ({allowlist.length})</span>
          </button>
          <button
            className={tab === "yara" ? "subtab active" : "subtab"}
            onClick={() => setTab("yara")}
          >
            <FileCode2 size={14} />
            <span>Rules & Drivers</span>
          </button>
          <button
            className={tab === "keys" ? "subtab active" : "subtab"}
            onClick={() => setTab("keys")}
          >
            <KeyRound size={14} />
            <span>API Keys</span>
          </button>
        </div>

        <div className="settings-watch-link">
          <Eye size={14} />
          <span>Sentry settings are in the <button className="link-btn" onClick={() => { onClose(); onOpenWatch?.(); }}>Sentry tab</button>.</span>
        </div>

        {notice && (
          <div className="info-banner" style={{ marginBottom: 12 }}>
            <CheckCircle2 size={15} />
            <span>{notice}</span>
          </div>
        )}

        <div className="drawer-body">
          {!loaded ? <Skeleton rows={5} label="Loading settings" /> : (<>
          {tab === "allowlist" && (
            <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
              <p style={{ fontSize: 12, opacity: 0.8, margin: 0 }}>
                Safe files are re-checked on every scan against their stored 8-field baseline. Their allowed-area profiles for Sentry are edited in the Sentry tab.
              </p>
              {allowlist.length === 0 ? (
                <div className="empty-state">No safe files yet. Mark a detection safe from the Threats view.</div>
              ) : (
                allowlist.map((entry) => (
                    <div key={entry.id} className="card" style={{ padding: 12 }}>
                      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", gap: 8 }}>
                        <div>
                          <div style={{ fontWeight: 600, fontSize: 13 }}>
                            {entry.file_name}{" "}
                            {entry.changed_since_baseline ? (
                              <span className="badge badge-critical" style={{ marginLeft: 6 }}>Changed since baseline</span>
                            ) : (
                              <span className="badge badge-clean" style={{ marginLeft: 6 }}>Baseline intact</span>
                            )}
                          </div>
                          <div className="mono-inline" style={{ fontSize: 11, opacity: 0.72 }}>
                            {entry.path ?? entry.sha256.slice(0, 16) + "…"}
                          </div>
                        </div>
                        <div style={{ display: "flex", gap: 6 }}>
                          {entry.changed_since_baseline && (
                            <button
                              className="btn btn-secondary"
                              style={{ fontSize: 11, padding: "4px 8px" }}
                              onClick={async () => {
                                await keepSafeUpdateBaseline(entry.id);
                                await loadAll();
                                setNotice("Updated baseline for " + entry.file_name);
                                onChanged?.();
                              }}
                            >
                              Keep Safe
                            </button>
                          )}
                          <button
                            className="icon-btn"
                            onClick={async () => {
                              await removeAllowlist(entry.id);
                              await loadAll();
                              onChanged?.();
                            }}
                          >
                            <Trash2 size={14} />
                          </button>
                        </div>
                      </div>

                    </div>
                ))
              )}
            </div>
          )}

          {tab === "yara" && (
            <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
              <div className="card" style={{ padding: 14 }}>
                <label style={{ display: "flex", justifyContent: "space-between", alignItems: "center", fontSize: 13 }}>
                  <span>Skip anti-cheat processes during Memory Scan (War Thunder aces.exe, EAC, BattlEye, Vanguard)</span>
                  <input
                    type="checkbox"
                    checked={settings.skip_anticheat_processes ?? true}
                    onChange={(e) =>
                      void handleSaveSettings(
                        { ...settings, skip_anticheat_processes: e.target.checked },
                        "Anti-cheat exclusion setting saved."
                      )
                    }
                  />
                </label>
              </div>

              <div className="card" style={{ padding: 14 }}>
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 10 }}>
                  <div>
                    <div style={{ fontWeight: 600, fontSize: 13 }}>LOLDrivers Database</div>
                    <div style={{ fontSize: 12, opacity: 0.78 }}>
                      {lolStatus
                        ? lolStatus.entry_count + " vulnerable BYOVD drivers (" + lolStatus.source + ")"
                        : "Bundled offline snapshot"}
                    </div>
                  </div>
                  <button
                    className="btn btn-secondary"
                    onClick={async () => {
                      setSaving(true);
                      try {
                        const updated = await updateLolDrivers();
                        setLolStatus(updated);
                        setNotice("Updated LOLDrivers list (" + updated.entry_count + " entries).");
                      } catch (e) {
                        setNotice("LOLDrivers update failed (offline snapshot still active): " + String(e));
                      } finally {
                        setSaving(false);
                      }
                    }}
                    disabled={saving}
                  >
                    <RefreshCw size={13} />
                    <span>Update LOLDrivers List</span>
                  </button>
                </div>
              </div>

              <div className="card" style={{ padding: 14 }}>
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 10 }}>
                  <div>
                    <div style={{ fontWeight: 600, fontSize: 13 }}>Offline Malware SHA-256 Hash List</div>
                    <div style={{ fontSize: 12, opacity: 0.78 }}>
                      {hashStatus
                        ? `${hashStatus.entry_count.toLocaleString()} active malware hashes (${hashStatus.source})`
                        : "Bundled offline snapshot"}
                    </div>
                  </div>
                  <button
                    className="btn btn-secondary"
                    onClick={async () => {
                      setSaving(true);
                      try {
                        const updated = await updateMalwareHashesFeed();
                        setHashStatus(updated);
                        setNotice("Updated malware hash list (" + updated.entry_count.toLocaleString() + " hashes).");
                      } catch (e) {
                        setNotice("Hash list update failed (offline snapshot still active): " + String(e));
                      } finally {
                        setSaving(false);
                      }
                    }}
                    disabled={saving}
                  >
                    <RefreshCw size={13} />
                    <span>Update Hash List</span>
                  </button>
                </div>
              </div>

              <div className="card" style={{ padding: 14 }}>
                <div style={{ fontWeight: 600, fontSize: 13, marginBottom: 6 }}>
                  YARA Rules ({(yaraStatus?.bundled_rule_count ?? 0) + (yaraStatus?.user_rule_count ?? 0)} loaded — {yaraStatus?.bundled_rule_count ?? 0} bundled GPL-compatible + {yaraStatus?.user_rule_count ?? 0} custom)
                </div>
                <div style={{ display: "flex", gap: 6, marginBottom: 8 }}>
                  <input
                    className="path-input"
                    placeholder="Path to folder containing .yar / .yara files"
                    value={newFolder}
                    onChange={(e) => setNewFolder(e.target.value)}
                  />
                  <button
                    className="btn btn-secondary"
                    onClick={async () => {
                      const picked = await pickScanFolder();
                      if (picked) await handleAddYaraFolder(picked);
                    }}
                  >
                    Browse
                  </button>
                  <button
                    className="btn btn-primary"
                    onClick={() => void handleAddYaraFolder(newFolder)}
                    disabled={saving}
                  >
                    <Plus size={14} />
                  </button>
                </div>
                {settings.yara_rule_folders.map((f) => (
                  <div key={f} style={{ display: "flex", justifyContent: "space-between", alignItems: "center", fontSize: 12, padding: "4px 0" }}>
                    <span className="mono-inline">{f}</span>
                    <button
                      className="icon-btn"
                      onClick={() =>
                        void handleSaveSettings(
                          { ...settings, yara_rule_folders: settings.yara_rule_folders.filter((x) => x !== f) },
                          "YARA folder removed."
                        )
                      }
                    >
                      <Trash2 size={13} />
                    </button>
                  </div>
                ))}
              </div>
            </div>
          )}

          {tab === "keys" && (
            <div className="card" style={{ padding: 14, display: "flex", flexDirection: "column", gap: 10 }}>
              <label style={{ fontSize: 13 }}>
                <div>VirusTotal v3 API Key (hash-only lookup, never uploads files)</div>
                <input
                  type="password"
                  className="path-input"
                  style={{ marginTop: 4 }}
                  value={settings.virustotal_api_key}
                  onChange={(e) => setSettings({ ...settings, virustotal_api_key: e.target.value })}
                />
              </label>
              <label style={{ fontSize: 13 }}>
                <div>MalwareBazaar Auth Key (optional)</div>
                <input
                  type="password"
                  className="path-input"
                  style={{ marginTop: 4 }}
                  value={settings.malwarebazaar_auth_key}
                  onChange={(e) => setSettings({ ...settings, malwarebazaar_auth_key: e.target.value })}
                />
              </label>
              <div className="card-hint" style={{ fontSize: 12 }}>
                Keys are stored in Windows Credential Manager, not in settings.json. A saved key is
                shown masked; leave it as is to keep it, type a new key to replace it, or clear the
                field and save to remove it.
              </div>
              <div>
                <button
                  className="btn btn-primary"
                  disabled={saving}
                  onClick={() => void handleSaveSettings(settings, "API keys saved.")}
                >
                  Save API Keys
                </button>
              </div>
            </div>
          )}
          </>)}
        </div>
      </aside>
    </div>
  );
}
