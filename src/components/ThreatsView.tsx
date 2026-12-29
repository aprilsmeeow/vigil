import { useState } from "react";
import { Collapse, DUR, prefersReducedMotion, usePresence, useRetained } from "../motion";
import {
  Trash2,
  Eye,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  Archive,
  CheckCircle2,
  ChevronDown,
  BadgeCheck,
  Cpu,
  HardDriveDownload,
  Activity,
} from "lucide-react";
import type { AuthenticodeInfo, Detection, QuarantineEntry, ScanRecord } from "../types";
import { FamilyTree } from "./FamilyTree";

interface ThreatsViewProps {
  activeScan: ScanRecord | null;
  quarantinedItems: QuarantineEntry[];
  onQuarantine: (detection: Detection) => Promise<void>;
  onRestore: (id: string) => Promise<void>;
  onMarkSafe: (detection: Detection, includePath: boolean) => Promise<void>;
  onKeepSafeBaseline: (allowlistId: string) => Promise<void>;
  onRemoveFromSafeList: (allowlistId: string) => Promise<void>;
  onInspectResources: (detection: Detection) => void;
  onQuarantineFamily: (detection: Detection, relatedPaths: string[]) => Promise<void>;
  onRestoreFamily: (familyGroupId: string) => Promise<number>;
}

function classificationLabel(det: Detection): string {
  const base =
    det.classification.kind === "malicious"
      ? "Malicious"
      : det.classification.kind === "cheat_loader"
        ? "Cheat Loader"
        : "Obfuscated / Packed";
  return det.classification.family ? `${base} (${det.classification.family})` : base;
}

function signatureBadge(sig?: AuthenticodeInfo): { text: string; cls: string } | null {
  if (!sig || sig.status === "not_applicable") return null;
  switch (sig.status) {
    case "trusted":
      return {
        text: `Signed · ${sig.signer ?? "Trusted"}`,
        cls: "badge badge-clean",
      };
    case "signed_unverified":
      return {
        text: `Signed (Unverified)${sig.signer ? `: ${sig.signer}` : ""}`,
        cls: "badge badge-low",
      };
    case "invalid":
      return { text: "Invalid Signature", cls: "badge badge-critical" };
    default:
      return { text: "Unsigned PE", cls: "badge badge-quarantined" };
  }
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function ThreatsView({
  activeScan,
  quarantinedItems,
  onQuarantine,
  onRestore,
  onMarkSafe,
  onKeepSafeBaseline,
  onRemoveFromSafeList,
  onInspectResources,
  onQuarantineFamily,
  onRestoreFamily,
}: ThreatsViewProps) {
  const [tab, setTab] = useState<"detections" | "quarantine">("detections");
  const [confirmDet, setConfirmDet] = useState<Detection | null>(null);
  const [safeModalDet, setSafeModalDet] = useState<Detection | null>(null);
  const [safeIncludePath, setSafeIncludePath] = useState(false);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [expandedReasoning, setExpandedReasoning] = useState<Record<string, boolean>>({});
  const [expandedTimeline, setExpandedTimeline] = useState<Record<string, boolean>>({});
  const [feedback, setFeedback] = useState<string | null>(null);
  const [leavingIds, setLeavingIds] = useState<Record<string, boolean>>({});
  const confirmPresence = usePresence(confirmDet !== null, DUR.med);
  const confirmShown = useRetained(confirmDet);
  const safePresence = usePresence(safeModalDet !== null, DUR.med);
  const safeShown = useRetained(safeModalDet);

  const animateOut = (id: string) =>
    new Promise<void>((resolve) => {
      setLeavingIds((prev) => ({ ...prev, [id]: true }));
      window.setTimeout(resolve, prefersReducedMotion() ? 1 : DUR.med);
    });
  const clearLeaving = (id: string) =>
    setLeavingIds((prev) => {
      const next = { ...prev };
      delete next[id];
      return next;
    });

  const [highlightId, setHighlightId] = useState<string | null>(null);
  const jumpToDetection = (id: string) => {
    setTab("detections");
    window.setTimeout(() => {
      const el = document.getElementById(`threat-${id}`);
      el?.scrollIntoView({ behavior: prefersReducedMotion() ? "auto" : "smooth", block: "center" });
      setHighlightId(id);
      window.setTimeout(() => setHighlightId(null), 1600);
    }, 30);
  };

  const detections = (() => {
    const raw = activeScan?.detections ?? [];
    const seen = new Set<string>();
    return raw.filter((d) => {
      if (seen.has(d.id)) return false;
      seen.add(d.id);
      return true;
    });
  })();
  const archiveNotices = activeScan?.archive_notices ?? [];

  const handleConfirmQuarantine = async () => {
    if (!confirmDet) return;
    setBusyId(confirmDet.id);
    setFeedback(null);
    const leavingId = confirmDet.id;
    setConfirmDet(null);
    try {
      await animateOut(leavingId);
      await onQuarantine(confirmDet);
      const label = confirmDet.archive_path
        ? `archive "${confirmDet.archive_path}"`
        : `"${confirmDet.file_name}"`;
      setFeedback(
        `Moved ${label} to Quarantine Vault. You can restore it anytime from the Quarantine tab.`
      );
    } catch (err) {
      setFeedback(`Quarantine failed: ${String(err)}`);
    } finally {
      clearLeaving(leavingId);
      setBusyId(null);
    }
  };

  const handleConfirmSafe = async () => {
    if (!safeModalDet) return;
    setBusyId(safeModalDet.id);
    setFeedback(null);
    try {
      await onMarkSafe(safeModalDet, safeIncludePath);
      setFeedback(
        `Added "${safeModalDet.file_name}" to Allowlist. It will be suppressed in future scans (manage in Settings > Allowlist).`
      );
      setSafeModalDet(null);
      setSafeIncludePath(false);
    } catch (err) {
      setFeedback(`Allowlist failed: ${String(err)}`);
    } finally {
      setBusyId(null);
    }
  };

  const handleRestore = async (entry: QuarantineEntry) => {
    setBusyId(entry.id);
    setFeedback(null);
    try {
      await animateOut(entry.id);
      await onRestore(entry.id);
      setFeedback(`Restored "${entry.file_name}" cleanly to ${entry.original_path} (SHA-256 verified).`);
    } catch (err) {
      setFeedback(`Restore failed: ${String(err)}`);
    } finally {
      clearLeaving(entry.id);
      setBusyId(null);
    }
  };

  return (
    <div className="view-stack">
      <div className="view-header">
        <div>
          <h1 className="view-title">Threats &amp; Quarantine</h1>
          <p className="view-subtitle">
            {activeScan
              ? `Showing detections from ${activeScan.target_path}${
                  (activeScan.suppressed_count ?? 0) > 0
                    ? ` · ${activeScan.suppressed_count} allowlisted suppressed`
                    : ""
                }`
              : "Run a scan from the Dashboard to inspect detections."}
          </p>
        </div>

        <div className="subtab-bar">
          <button
            className={tab === "detections" ? "subtab active" : "subtab"}
            onClick={() => setTab("detections")}
          >
            <ShieldAlert size={15} />
            <span>Detections ({detections.length})</span>
          </button>
          <button
            className={tab === "quarantine" ? "subtab active" : "subtab"}
            onClick={() => setTab("quarantine")}
          >
            <Archive size={15} />
            <span>Quarantine Vault ({quarantinedItems.length})</span>
          </button>
        </div>
      </div>

      {feedback && (
        <div className="info-banner notice-anim" key={feedback}>
          <CheckCircle2 size={15} />
          <span>{feedback}</span>
        </div>
      )}

      {tab === "detections" ? (
        detections.length === 0 ? (
          <div className="card empty-state">
            {activeScan
              ? "No threats were detected in this scan."
              : "No scan selected yet. Run a scan or click a previous scan in the Dashboard."}
          </div>
        ) : (
          <div className="threat-list">
            {detections.map((det) => {
              const isExpanded = expandedReasoning[det.id] ?? false;
              const sr = det.severity_reasoning;
              const sig = signatureBadge(det.signature);
              const yaraRules = det.classification.yara_rules ?? [];

              return (
                <article
                  key={`${activeScan?.id ?? "scan"}-${det.id}`}
                  id={`threat-${det.id}`}
                  className={`${leavingIds[det.id] ? "card threat-card is-leaving" : "card threat-card"}${highlightId === det.id ? " threat-highlight" : ""}`}
                >
                  <div className="threat-top">
                    <div className="threat-badges">
                      <span className={`badge badge-${det.severity}`}>
                        {det.severity.toUpperCase()} · {sr.composite_score}/100
                      </span>
                      <span className={`badge badge-class-${det.classification.kind}`}>
                        {classificationLabel(det)} · {det.classification.confidence}%
                      </span>
                      {sig && (
                        <span className={sig.cls}>
                          <BadgeCheck size={12} style={{ marginRight: 4 }} />
                          {sig.text}
                        </span>
                      )}
                      {yaraRules.map((yr, yi) => (
                        <span key={`${det.id}-yara-${yr}-${yi}`} className="badge badge-medium">
                          YARA: {yr}
                        </span>
                      ))}
                      {det.previously_marked_safe && (
                        <span className="badge badge-critical">Previously marked safe</span>
                      )}
                      {det.memory_info && (
                        <span className="badge badge-high">
                          <Cpu size={12} style={{ marginRight: 4 }} />
                          Memory · {det.memory_info.process_name} (PID {det.memory_info.pid})
                        </span>
                      )}
                      {det.driver_info && (
                        <span className="badge badge-high">
                          <HardDriveDownload size={12} style={{ marginRight: 4 }} />
                          Driver · {det.driver_info.is_loaded ? "Loaded" : "Unloaded"}
                        </span>
                      )}
                      {det.behavior_info && (
                        <span className="badge badge-critical">
                          <Activity size={12} style={{ marginRight: 4 }} />
                          Behavior Violation · {det.behavior_info.response_taken}
                        </span>
                      )}
                      {det.archive_path && (
                        <span className="badge badge-low">Inside Archive</span>
                      )}
                      {det.allowlisted && (
                        <span className="badge badge-clean">Allowlisted</span>
                      )}
                      {det.quarantined && (
                        <span className="badge badge-quarantined">Quarantined</span>
                      )}
                    </div>

                    <div className="threat-actions">
                      <button
                        className="btn btn-secondary btn-sm"
                        onClick={() => onInspectResources(det)}
                      >
                        <Eye size={14} />
                        <span>Inspect</span>
                      </button>
                      <button
                        className="btn btn-secondary btn-sm"
                        disabled={det.allowlisted || busyId === det.id}
                        onClick={() => setSafeModalDet(det)}
                        title="Add SHA-256 to Allowlist so future scans suppress this file"
                      >
                        <ShieldCheck size={14} />
                        <span>{det.allowlisted ? "Safe" : "Mark Safe"}</span>
                      </button>
                      <button
                        className="btn btn-danger btn-sm"
                        disabled={det.quarantined || busyId === det.id}
                        onClick={() => setConfirmDet(det)}
                        title="Moves file to reversible Quarantine Vault (never hard-deletes)"
                      >
                        <Trash2 size={14} />
                        <span>{det.quarantined ? "Quarantined" : "Delete"}</span>
                      </button>
                    </div>
                  </div>

                  <p className="threat-desc">{det.description}</p>
                  {det.memory_info && (
                    <div style={{ marginTop: 8, padding: "8px 10px", borderRadius: 8, background: "rgba(255,255,255,0.03)", border: "1px solid var(--border)", fontSize: 12 }}>
                      <strong>Process Memory:</strong> {det.memory_info.process_name} (PID {det.memory_info.pid}) · Base <span className="mono-inline">{det.memory_info.base_address}</span> · {det.memory_info.protection}
                      {det.memory_info.backing_path ? " · Backing image: " + det.memory_info.backing_path : " · Unbacked private memory (no file on disk; Vigil never kills processes during scans)"}
                    </div>
                  )}
                  {det.driver_info && (
                    <div style={{ marginTop: 8, padding: "8px 10px", borderRadius: 8, background: "rgba(255,255,255,0.03)", border: "1px solid var(--border)", fontSize: 12 }}>
                      <strong>Kernel Driver:</strong> {det.driver_info.driver_name}{det.driver_info.service_name ? " (service: " + det.driver_info.service_name + ")" : ""}
                      {det.driver_info.is_loaded && (
                        <div style={{ marginTop: 4, color: "var(--warning)" }}>
                          Loaded driver cannot be safely deleted live: {det.driver_info.unload_guidance}
                        </div>
                      )}
                    </div>
                  )}
                  {det.safe_file_diffs && det.safe_file_diffs.length > 0 && (
                    <div style={{ marginTop: 8, padding: "8px 10px", borderRadius: 8, background: "rgba(239,68,68,0.08)", border: "1px solid rgba(239,68,68,0.3)", fontSize: 12 }}>
                      <div style={{ fontWeight: 600, marginBottom: 4 }}>Safe-File Baseline Diff ({det.safe_file_diffs.length}):</div>
                      {det.safe_file_diffs.map((df, i) => (
                        <div key={i} className="mono-inline" style={{ fontSize: 11, marginBottom: 2 }}>
                          <strong>{df.field}:</strong> {df.baseline_value} → {df.current_value}
                        </div>
                      ))}
                      {det.allowlist_entry_id && (
                        <div style={{ display: "flex", gap: 8, marginTop: 8 }}>
                          <button className="btn btn-secondary" style={{ fontSize: 12, padding: "4px 10px" }} onClick={async () => { await onKeepSafeBaseline(det.allowlist_entry_id!); setFeedback("Updated safe baseline for " + det.file_name + "."); }}>Keep Safe (Update Baseline)</button>
                          <button className="btn btn-danger" style={{ fontSize: 12, padding: "4px 10px" }} onClick={async () => { await onRemoveFromSafeList(det.allowlist_entry_id!); setFeedback("Removed " + det.file_name + " from Safe List."); }}>Remove from Safe List</button>
                        </div>
                      )}
                    </div>
                  )}
                  {det.behavior_info && (
                    <div style={{ marginTop: 8, padding: "8px 10px", borderRadius: 8, background: "rgba(239,68,68,0.08)", border: "1px solid rgba(239,68,68,0.3)", fontSize: 12 }}>
                      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", cursor: "pointer" }} onClick={() => setExpandedTimeline((prev) => ({ ...prev, [det.id]: !prev[det.id] }))}>
                        <strong>ETW Event Timeline ({det.behavior_info.events.length} events · {det.behavior_info.outside_scope_count} outside scope)</strong>
                        <ChevronDown size={14} className={expandedTimeline[det.id] ? "chev chev-open" : "chev"} />
                      </div>
                      <Collapse open={Boolean(expandedTimeline[det.id])}>
                        <div style={{ marginTop: 6, display: "flex", flexDirection: "column", gap: 4 }}>
                          {det.behavior_info.events.map((ev, i) => (
                            <div key={i} style={{ display: "flex", justifyContent: "space-between", gap: 8, fontSize: 11, padding: "4px 6px", borderRadius: 4, background: ev.outside_scope ? "rgba(239,68,68,0.14)" : "rgba(255,255,255,0.03)" }}>
                              <span className="mono-inline" style={{ wordBreak: "break-all" }}>[{ev.operation}] {ev.target_path}</span>
                              <span className={ev.private_data_category ? "badge badge-critical" : ev.outside_scope ? "badge badge-high" : "badge badge-clean"} style={{ flexShrink: 0 }}>
                                {ev.private_data_category ? ev.private_data_category.replaceAll("_", " ") : ev.outside_scope ? "Outside scope" : "In scope"}
                              </span>
                            </div>
                          ))}
                        </div>
                      
                      </Collapse>
                      {det.behavior_info.quarantine_id && (
                        <div style={{ marginTop: 8 }}>
                          <button className="btn btn-secondary" style={{ fontSize: 12, padding: "4px 10px" }} onClick={async () => { await onRestore(det.behavior_info!.quarantine_id!); setFeedback("Restored " + det.file_name + " from Quarantine Vault."); }}>
                            <RotateCcw size={13} />
                            <span>Restore Auto-Quarantined File</span>
                          </button>
                        </div>
                      )}
                    </div>
                  )}

                  <FamilyTree
                    detection={det}
                    allDetections={detections}
                    quarantinedItems={quarantinedItems}
                    onJumpToDetection={jumpToDetection}
                    onQuarantineFamily={async (d, paths) => {
                      setFeedback(null);
                      try {
                        await onQuarantineFamily(d, paths);
                        setFeedback(
                          `Quarantined the family of "${d.file_name}" (${paths.length + 1} selected file(s) requested). Restore them together from the Quarantine Vault.`
                        );
                      } catch (err) {
                        setFeedback(`Family quarantine failed: ${String(err)}`);
                      }
                    }}
                  />

                  <div className="threat-meta">
                    <div>
                      <span className="meta-label">Location:</span>{" "}
                      <span className="mono-inline">{det.file_path}</span>
                    </div>
                    <div className="meta-secondary">
                      <span>Size: {formatBytes(det.file_size)}</span>
                      <span>SHA-256: {det.sha256.slice(0, 16)}…</span>
                    </div>
                  </div>

                  <div className="reasoning-box">
                    <button
                      className="reasoning-toggle"
                      onClick={() =>
                        setExpandedReasoning((prev) => ({ ...prev, [det.id]: !isExpanded }))
                      }
                    >
                      <span>Severity Reasoning — {sr.summary}</span>
                      <ChevronDown size={15} className={isExpanded ? "chev chev-open" : "chev"} />
                    </button>

                    <Collapse open={isExpanded}>
                      <div className="reasoning-grid">
                        {[sr.signature_confidence, sr.behavior_risk, sr.file_location_risk].map(
                          (f) => (
                            <div key={f.factor} className="factor-card">
                              <div className="factor-head">
                                <span className="factor-name">{f.factor}</span>
                                <span className="factor-score">
                                  {f.score}/100 ({f.weight_pct}% wt)
                                </span>
                              </div>
                              <div className="mini-bar">
                                <div className="mini-bar-fill" style={{ width: `${f.score}%` }} />
                              </div>
                              <p className="factor-exp">{f.explanation}</p>
                            </div>
                          )
                        )}
                      </div>
                    
                    </Collapse>
                  </div>
                </article>
              );
            })}

            {archiveNotices.length > 0 && (
              <div className="card">
                <div className="indicator-heading">Archive Inspection Notes ({archiveNotices.length})</div>
                <div className="resource-list">
                  {archiveNotices.map((n, i) => (
                    <div key={i} className="resource-card">
                      <div className="resource-card-top">
                        <span className="mono-inline">{n.archive_path}</span>
                        <span className="access-tag">{n.format} · {n.status}</span>
                      </div>
                      <div className="resource-evidence">{n.note}</div>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        )
      ) : quarantinedItems.length === 0 ? (
        <div className="card empty-state">
          Quarantine Vault is empty. Clicking <strong>Delete</strong> on a detection safely moves it here with a restore path.
        </div>
      ) : (
        <div className="threat-list">
          {quarantinedItems.map((item) => (
            <article key={item.id} className={leavingIds[item.id] ? "card quarantine-card is-leaving" : "card quarantine-card"}>
              <div className="threat-top">
                <div className="threat-badges">
                  <span className={`badge badge-${item.severity}`}>
                    {item.severity.toUpperCase()}
                  </span>
                  <span className="badge badge-quarantined">{item.classification_label}</span>
                  {item.family_group_id && <span className="badge badge-low">Family</span>}
                </div>
                <div style={{ display: "flex", gap: 8 }}>
                  {item.family_group_id && (
                    <button
                      className="btn btn-secondary btn-sm"
                      disabled={busyId === item.id}
                      onClick={async () => {
                        setBusyId(item.id);
                        setFeedback(null);
                        try {
                          const n = await onRestoreFamily(item.family_group_id!);
                          setFeedback(`Restored family (${n} file(s)) to their original paths (SHA-256 verified).`);
                        } catch (err) {
                          setFeedback(`Family restore failed: ${String(err)}`);
                        } finally {
                          setBusyId(null);
                        }
                      }}
                      title="Restore every file quarantined together with this one"
                    >
                      <RotateCcw size={14} />
                      <span>Restore family</span>
                    </button>
                  )}
                  <button
                    className="btn btn-primary btn-sm"
                    disabled={busyId === item.id}
                    onClick={() => handleRestore(item)}
                  >
                    <RotateCcw size={14} />
                    <span>{busyId === item.id ? "Restoring…" : "Restore"}</span>
                  </button>
                </div>
              </div>
              <p className="threat-desc">{item.description}</p>
              <div className="threat-meta">
                <div>
                  <span className="meta-label">Original Path:</span>{" "}
                  <span className="mono-inline">{item.original_path}</span>
                </div>
                <div className="meta-secondary">
                  <span>SHA-256: {item.original_sha256.slice(0, 20)}…</span>
                  <span>Quarantined: {new Date(item.quarantined_at).toLocaleString()}</span>
                </div>
              </div>
            </article>
          ))}
        </div>
      )}

      {/* Quarantine Confirmation Modal */}
      {confirmPresence.mounted && confirmShown && (
        <div className={confirmPresence.shown ? "modal-backdrop is-open" : "modal-backdrop"} onClick={() => setConfirmDet(null)}>
          <div className="modal-card" onClick={(e) => e.stopPropagation()}>
            <h3>{confirmShown.archive_path ? "Quarantine Outer Archive?" : "Quarantine File?"}</h3>
            <p>
              {confirmShown.archive_path
                ? "This detection lives inside an archive. Vigil will move the entire archive into the reversible Quarantine Vault (never hard-deletes) so it can be restored intact."
                : `Vigil never hard-deletes files. Moving ${confirmShown.file_name} to the Quarantine Vault neutralizes it while keeping a verified SHA-256 copy you can restore anytime.`}
            </p>
            <div className="mono-path modal-path">
              {confirmShown.archive_path ?? confirmShown.file_path}
            </div>
            <div className="modal-actions">
              <button className="btn btn-secondary" onClick={() => setConfirmDet(null)}>
                Cancel
              </button>
              <button
                className="btn btn-danger"
                onClick={handleConfirmQuarantine}
                disabled={busyId === confirmShown.id}
              >
                <Trash2 size={14} />
                <span>{busyId === confirmShown.id ? "Quarantining…" : "Move to Quarantine"}</span>
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Allowlist / Mark Safe Modal */}
      {safePresence.mounted && safeShown && (
        <div className={safePresence.shown ? "modal-backdrop is-open" : "modal-backdrop"} onClick={() => setSafeModalDet(null)}>
          <div className="modal-card" onClick={(e) => e.stopPropagation()}>
            <h3>Mark as Safe (Allowlist)?</h3>
            <p>
              Future scans will suppress <strong>{safeShown.file_name}</strong> by its SHA-256
              hash. You can remove it anytime in <strong>Settings &gt; Allowlist</strong>.
            </p>
            <div className="mono-path modal-path">SHA-256: {safeShown.sha256}</div>
            <label className="checkbox-row">
              <input
                type="checkbox"
                checked={safeIncludePath}
                onChange={(e) => setSafeIncludePath(e.target.checked)}
              />
              <span>Restrict allowlist rule to this exact file path only</span>
            </label>
            <div className="modal-actions">
              <button className="btn btn-secondary" onClick={() => setSafeModalDet(null)}>
                Cancel
              </button>
              <button
                className="btn btn-primary"
                onClick={handleConfirmSafe}
                disabled={busyId === safeShown.id}
              >
                <ShieldCheck size={14} />
                <span>Confirm Allowlist</span>
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
