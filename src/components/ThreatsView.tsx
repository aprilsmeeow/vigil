import { Pager, usePaged, orEmpty } from "./Pager";
import { useMemo, useState } from "react";
import { Skeleton } from "./Skeleton";
import { createPortal } from "react-dom";
import { Collapse, DUR, prefersReducedMotion, usePresence, useRetained } from "../motion";
import {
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
  OctagonX,
  RotateCw,
  X,
} from "lucide-react";
import type {
  AuthenticodeInfo,
  Detection,
  PendingRebootEntry,
  QuarantineEntry,
  RunningProcessInfo,
  ScanRecord,
  StopAndQuarantineResult,
} from "../types";
import { getRunningProcessesForFile } from "../api";
import { FamilyTree } from "./FamilyTree";
import { ActionLegend, DeleteButton, DeleteDialog, useDeleteProtection, type DeleteTarget } from "./PermanentDelete";
import { DetectionHistoryCard } from "./DetectionHistoryCard";
import { AllowWatchIcon, HarmCategoryIcon, VerdictIcon } from "./VigilIcons";
import { allowAndWatchDetection } from "../api";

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
  pendingRebootItems: PendingRebootEntry[];
  onStopAndQuarantine: (detection: Detection) => Promise<StopAndQuarantineResult>;
  onScheduleRebootQuarantine: (detection: Detection) => Promise<PendingRebootEntry>;
  onCancelPendingReboot: (id: string) => Promise<void>;
  onDeleted: () => Promise<void>;
}


function resolveVerdict(det: Detection): "clean_cheat" | "informational" | "suspicious" | "harmful" {
  if (det.verdict) return det.verdict;
  if (det.classification.kind === "cheat_loader") return "clean_cheat";
  if (det.classification.kind === "obfuscated_packed") return "informational";
  return det.severity === "low" || det.severity === "medium" ? "suspicious" : "harmful";
}

function resolveVerdictLabel(det: Detection): string {
  if (det.verdict_label && det.verdict_label.trim()) return det.verdict_label;
  const v = resolveVerdict(det);
  if (v === "clean_cheat") return "Cheat, looks clean";
  if (v === "informational") return "Packed (no harmful traits)";
  if (v === "suspicious") return "Suspicious";
  return "Harmful";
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
  pendingRebootItems,
  onStopAndQuarantine,
  onScheduleRebootQuarantine,
  onCancelPendingReboot,
  onDeleted,
}: ThreatsViewProps) {
  const [tab, setTab] = useState<"detections" | "quarantine">("detections");
  const [confirmDet, setConfirmDet] = useState<Detection | null>(null);
  const [safeModalDet, setSafeModalDet] = useState<Detection | null>(null);
  const [stopModalDet, setStopModalDet] = useState<Detection | null>(null);
  const [stopProcs, setStopProcs] = useState<RunningProcessInfo[]>([]);
  const [stopLoading, setStopLoading] = useState(false);
  const [stopStillLocked, setStopStillLocked] = useState(false);
  const [stopModalMsg, setStopModalMsg] = useState<string | null>(null);
  const [safeIncludePath, setSafeIncludePath] = useState(false);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [watchedIds, setWatchedIds] = useState<Record<string, boolean>>({});
  const [expandedReasoning, setExpandedReasoning] = useState<Record<string, boolean>>({});
  const [expandedTimeline, setExpandedTimeline] = useState<Record<string, boolean>>({});
  const [feedback, setFeedback] = useState<string | null>(null);
  const [leavingIds, setLeavingIds] = useState<Record<string, boolean>>({});
  const confirmPresence = usePresence(confirmDet !== null, DUR.med);
  const confirmShown = useRetained(confirmDet);
  const safePresence = usePresence(safeModalDet !== null, DUR.med);
  const safeShown = useRetained(safeModalDet);
  const stopPresence = usePresence(stopModalDet !== null, DUR.med);
  const stopShown = useRetained(stopModalDet);

  const openStopModal = async (det: Detection) => {
    setStopModalDet(det);
    setStopProcs([]);
    setStopStillLocked(false);
    setStopModalMsg(null);
    setStopLoading(true);
    try {
      const list = await getRunningProcessesForFile(det.file_path);
      setStopProcs(list);
    } catch (err) {
      setStopModalMsg(String(err));
    } finally {
      setStopLoading(false);
    }
  };

  const pendingByPath = new Map(
    pendingRebootItems.map((p) => [p.original_path.replace(/\//g, "\\").toLowerCase(), p])
  );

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
    const at = detections.findIndex((d) => d.id === id);
    if (at >= 0) detPage.go(Math.floor(at / detPage.size));
    window.setTimeout(() => {
      const el = document.getElementById(`threat-${id}`);
      el?.scrollIntoView({ behavior: prefersReducedMotion() ? "auto" : "smooth", block: "center" });
      setHighlightId(id);
      window.setTimeout(() => setHighlightId(null), 1600);
    }, 30);
  };

  const detections = useMemo(() => {
    const raw = activeScan?.detections ?? [];
    const seen = new Set<string>();
    return raw.filter((d) => {
      if (seen.has(d.id)) return false;
      seen.add(d.id);
      return true;
    });
  }, [activeScan?.detections]);
  const archiveNotices = orEmpty(activeScan?.archive_notices);
  const detPage = usePaged(detections, 20, activeScan?.id);
  const noticePage = usePaged(archiveNotices, 10, activeScan?.id);
  const vaultPage = usePaged(quarantinedItems, 20);
  const [deleteTarget, setDeleteTarget] = useState<DeleteTarget | null>(null);
  const protection = useDeleteProtection(
    tab === "detections"
      ? detPage.items.filter((d) => !d.memory_info && !d.driver_info && !d.deletion).map((d) => d.archive_path ?? d.file_path)
      : vaultPage.items.map((q) => q.original_path)
  );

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
            <span>Quarantine Vault ({quarantinedItems.length + pendingRebootItems.length})</span>
          </button>
        </div>
      </div>

      {feedback && (
        <div className="info-banner notice-anim" key={feedback}>
          <CheckCircle2 size={15} />
          <span>{feedback}</span>
        </div>
      )}

      {tab === "detections" && detections.length > 0 && <ActionLegend />}

      {tab === "detections" ? (
        detections.length === 0 ? (
          <div className="card empty-state">
            {activeScan
              ? "No threats were detected in this scan."
              : "No scan selected yet. Run a scan or click a previous scan in the Dashboard."}
          </div>
        ) : (
          <div className="threat-list">
            <Pager paged={detPage} />
            {detPage.items.map((det) => {
              const isExpanded = expandedReasoning[det.id] ?? false;
              const sr = det.severity_reasoning;
              const sig = signatureBadge(det.signature);
              const yaraRules = det.classification.yara_rules ?? [];
              const verdict = resolveVerdict(det);
              const verdictLabel = resolveVerdictLabel(det);
              const harmReasons = det.harm_reasons ?? [];
              const isWatched = Boolean(watchedIds[det.id] || det.allowlisted);
              const cardAccent =
                verdict === "clean_cheat"
                  ? " threat-card-clean-cheat"
                  : verdict === "informational"
                    ? " threat-card-info"
                    : "";

              return (
                <article
                  key={`${activeScan?.id ?? "scan"}-${det.id}`}
                  id={`threat-${det.id}`}
                  className={`${leavingIds[det.id] ? "card threat-card is-leaving" : "card threat-card"}${cardAccent}${highlightId === det.id ? " threat-highlight" : ""}`}
                >
                  <div className="threat-top">
                    <div className="threat-badges">
                      <span className={`badge verdict-pill verdict-${verdict}`}>
                        <VerdictIcon verdict={verdict} size={13} />
                        <span>{verdictLabel}</span>
                      </span>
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
                      {det.deletion && (
                        <span className="badge badge-quarantined" title={new Date(det.deletion.at).toLocaleString()}>
                          {det.deletion.status}
                        </span>
                      )}
                      {pendingByPath.has(det.file_path.replace(/\//g, "\\").toLowerCase()) && (
                        <span className="badge badge-medium">
                          <RotateCw size={11} style={{ marginRight: 4 }} />
                          Pending reboot
                        </span>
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
                      {!det.memory_info && !det.quarantined && !det.deletion && (
                        <button
                          className={`btn btn-sm btn-allow-watch${isWatched ? " is-watching" : ""}`}
                          disabled={isWatched || busyId === det.id}
                          onClick={async () => {
                            setBusyId(det.id);
                            setFeedback(null);
                            try {
                              await allowAndWatchDetection({
                                sha256: det.sha256,
                                path: det.file_path,
                                file_name: det.file_name,
                                reason: "Allowed & watched via one-click cheat protection",
                              });
                              setWatchedIds((prev) => ({ ...prev, [det.id]: true }));
                              setFeedback(
                                `Allowed & watching "${det.file_name}". Sentry is learning its normal scope and will only alert if it touches passwords, tokens, wallets, or unusual network targets.`
                              );
                            } catch (err) {
                              setFeedback(`Allow & watch failed: ${String(err)}`);
                            } finally {
                              setBusyId(null);
                            }
                          }}
                          title="One-click: allow this file and have Sentry learn its normal scope (game folder & config) while watching for password/token/wallet theft"
                        >
                          <AllowWatchIcon size={14} />
                          <span>{isWatched ? "Watching" : "Allow & watch"}</span>
                        </button>
                      )}
                      {!det.deletion && (<>
                      <button
                        className="btn btn-secondary btn-sm"
                        disabled={isWatched || busyId === det.id}
                        onClick={() => setSafeModalDet(det)}
                        title="Add SHA-256 to Allowlist so future scans suppress this file"
                      >
                        <ShieldCheck size={14} />
                        <span>{isWatched ? "Safe" : "Mark Safe"}</span>
                      </button>
                      {!det.memory_info && !det.quarantined && (
                        <button
                          className="btn btn-secondary btn-sm"
                          disabled={busyId === det.id}
                          onClick={() => void openStopModal(det)}
                          title="Close the running program first, then quarantine"
                        >
                          <OctagonX size={14} />
                          <span>Stop &amp; Quarantine</span>
                        </button>
                      )}
                      <button
                        className="btn btn-primary btn-sm"
                        disabled={det.quarantined || busyId === det.id}
                        onClick={() => setConfirmDet(det)}
                        title="Move to Vigil's vault, restorable anytime"
                      >
                        <Archive size={14} />
                        <span>{det.quarantined ? "Quarantined" : "Quarantine"}</span>
                      </button>
                      {!det.memory_info && !det.quarantined && activeScan && (
                        <DeleteButton
                          busy={busyId === det.id}
                          blocked={det.driver_info ? "Kernel drivers can't be deleted here." : protection[det.archive_path ?? det.file_path]}
                          onClick={() => {
                            const path = det.archive_path ?? det.file_path;
                            setDeleteTarget({
                              kind: "file", scanId: activeScan.id, detectionId: det.id, path, archive: !!det.archive_path,
                              name: det.archive_path ? path.split(/[\\/]/).pop() || path : det.file_name,
                            });
                          }}
                        />
                      )}
                      </>)}
                    </div>
                  </div>

                  <p className="threat-desc">{det.description}</p>
                  {harmReasons.length > 0 && (
                    <div className="harm-reasons-box">
                      <div className="harm-reasons-head">Cheat Harm Check — {harmReasons.length} flag{harmReasons.length === 1 ? "" : "s"}</div>
                      <div className="harm-reasons-list">
                        {harmReasons.map((hr, hIdx) => (
                          <div key={`${det.id}-hr-${hIdx}`} className={`harm-reason-row harm-sev-${hr.severity}`}>
                            <HarmCategoryIcon category={hr.category} size={13} className="harm-reason-icon" />
                            <div className="harm-reason-text">
                              <strong>{hr.summary}</strong>
                              <span className="muted-sm"> — {hr.evidence}</span>
                            </div>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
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

                  {!det.deletion && <FamilyTree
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
                  />}

                  {!det.memory_info && <DetectionHistoryCard detection={det} />}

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
            <Pager paged={detPage} anchor />

            {archiveNotices.length > 0 && (
              <div className="card">
                <div className="indicator-heading">Archive Inspection Notes ({archiveNotices.length})</div>
                <div className="resource-list">
                  {noticePage.items.map((n, i) => (
                    <div key={i} className="resource-card">
                      <div className="resource-card-top">
                        <span className="mono-inline">{n.archive_path}</span>
                        <span className="access-tag">{n.format} · {n.status}</span>
                      </div>
                      <div className="resource-evidence">{n.note}</div>
                    </div>
                  ))}
                </div>
                <Pager paged={noticePage} />
              </div>
            )}
          </div>
        )
      ) : quarantinedItems.length === 0 && pendingRebootItems.length === 0 ? (
        <div className="card empty-state">
          Quarantine Vault is empty. Clicking <strong>Quarantine</strong> on a detection safely moves it here with a restore path.
        </div>
      ) : (
        <div className="threat-list">
          {pendingRebootItems.length > 0 && (
            <div className="card pending-reboot-section">
              <div className="indicator-heading" style={{ display: "flex", alignItems: "center", gap: 6 }}>
                <RotateCw size={14} />
                <span>Pending Reboot Quarantine ({pendingRebootItems.length})</span>
              </div>
              <p className="muted-sm" style={{ margin: "4px 0 10px" }}>
                Windows will move these locked files before they load on the next restart. Vigil finishes neutralizing them into the reversible Quarantine Vault on next launch.
              </p>
              <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                {pendingRebootItems.map((p) => (
                  <div key={p.id} className="pending-reboot-row">
                    <div>
                      <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                        <span className="badge badge-medium">Pending reboot</span>
                        <strong>{p.file_name}</strong>
                        <span className={`badge badge-${p.severity}`}>{p.severity.toUpperCase()}</span>
                      </div>
                      <div className="mono-inline" style={{ fontSize: 11, marginTop: 4, color: "var(--text-secondary)" }}>
                        {p.original_path}
                      </div>
                    </div>
                    <button
                      type="button"
                      className="btn btn-secondary btn-sm"
                      disabled={busyId === p.id}
                      onClick={async () => {
                        setBusyId(p.id);
                        try {
                          await onCancelPendingReboot(p.id);
                          setFeedback(`Cancelled pending reboot quarantine for "${p.file_name}".`);
                        } catch (err) {
                          setFeedback(`Cancel failed: ${String(err)}`);
                        } finally {
                          setBusyId(null);
                        }
                      }}
                    >
                      <X size={13} />
                      <span>Cancel</span>
                    </button>
                  </div>
                ))}
              </div>
            </div>
          )}
          <Pager paged={vaultPage} />
          {vaultPage.items.map((item) => (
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
                  <DeleteButton
                    busy={busyId === item.id}
                    blocked={protection[item.original_path]}
                    onClick={() => setDeleteTarget({
                      kind: "vault", id: item.id, name: item.file_name, path: item.original_path,
                      family: item.family_group_id
                        ? quarantinedItems.filter((q) => q.id !== item.id && q.family_group_id === item.family_group_id).map((q) => q.original_path)
                        : [],
                    })}
                  />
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
          <Pager paged={vaultPage} anchor />
        </div>
      )}

      <DeleteDialog
        target={deleteTarget}
        onClose={() => setDeleteTarget(null)}
        onDone={(msg) => {
          setFeedback(msg);
          void onDeleted();
        }}
      />

      {/* Quarantine Confirmation Modal */}
      {confirmPresence.mounted && confirmShown && (
        <div className={confirmPresence.shown ? "modal-backdrop is-open" : "modal-backdrop"} onClick={() => setConfirmDet(null)}>
          <div className="modal-card" onClick={(e) => e.stopPropagation()}>
            <h3>{confirmShown.archive_path ? "Quarantine Outer Archive?" : "Quarantine File?"}</h3>
            <p>
              {confirmShown.archive_path
                ? "This detection lives inside an archive. Vigil will move the entire archive into the reversible Quarantine Vault so it can be restored intact."
                : `Moving ${confirmShown.file_name} to the Quarantine Vault neutralizes it while keeping a verified SHA-256 copy you can restore anytime.`}
            </p>
            <div className="mono-path modal-path">
              {confirmShown.archive_path ?? confirmShown.file_path}
            </div>
            <div className="modal-actions">
              <button className="btn btn-secondary" onClick={() => setConfirmDet(null)}>
                Cancel
              </button>
              <button
                className="btn btn-primary"
                onClick={handleConfirmQuarantine}
                disabled={busyId === confirmShown.id}
              >
                <Archive size={14} />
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

      {stopPresence.mounted && stopShown && createPortal(
        <div
          className={`modal-backdrop ${stopPresence.shown ? "is-open" : ""}`}
          onClick={() => !busyId && setStopModalDet(null)}
        >
          <div className="modal-card" onClick={(e) => e.stopPropagation()}>
            <h3>Stop &amp; Quarantine "{stopShown.file_name}"</h3>
            <p className="muted-sm" style={{ marginTop: 4 }}>
              Vigil will only end the processes listed below after you confirm, then move the file
              into the reversible Quarantine Vault. System, PPL, anti-cheat, and protected game
              processes are never terminated.
            </p>

            {stopLoading ? (
              <div style={{ margin: "12px 0" }}>
                <div className="history-muted">Checking running processes for this file…</div>
                <Skeleton rows={2} label="Checking running processes" />
              </div>
            ) : stopProcs.length === 0 ? (
              <div className="history-info-note" style={{ margin: "12px 0" }}>
                <span>
                  No running processes matched this executable path right now. You can quarantine it
                  directly or schedule Quarantine on reboot if Windows keeps it locked.
                </span>
              </div>
            ) : (
              <div className="stop-proc-list">
                {stopProcs.map((p) => (
                  <div key={p.pid} className="stop-proc-row">
                    <div>
                      <strong>{p.name}</strong>{" "}
                      <span className="mono-inline" style={{ fontSize: 11, color: "var(--text-secondary)" }}>
                        PID {p.pid}
                      </span>
                      <div className="mono-inline" style={{ fontSize: 11, color: "var(--text-muted)" }}>
                        {p.exe_path}
                      </div>
                    </div>
                    {p.protected_reason ? (
                      <span className="badge badge-critical" title={p.protected_reason}>
                        Protected
                      </span>
                    ) : (
                      <span className="badge badge-high">Will stop</span>
                    )}
                  </div>
                ))}
              </div>
            )}

            {stopProcs.some((p) => p.protected_reason) && (
              <div className="history-error" style={{ marginTop: 8 }}>
                Blocked:{" "}
                {stopProcs
                  .filter((p) => p.protected_reason)
                  .map((p) => `${p.name}: ${p.protected_reason}`)
                  .join("; ")}
              </div>
            )}

            {stopModalMsg && (
              <div className="history-info-note" style={{ marginTop: 8 }}>
                <span>{stopModalMsg}</span>
              </div>
            )}

            <div className="modal-actions" style={{ flexWrap: "wrap" }}>
              <button
                type="button"
                className="btn btn-secondary"
                disabled={busyId === stopShown.id}
                onClick={() => setStopModalDet(null)}
              >
                Cancel
              </button>
              <button
                type="button"
                className="btn btn-secondary"
                disabled={busyId === stopShown.id}
                onClick={async () => {
                  setBusyId(stopShown.id);
                  try {
                    await onScheduleRebootQuarantine(stopShown);
                    setFeedback(
                      `Scheduled "${stopShown.file_name}" for Quarantine on reboot. You can cancel it anytime from Quarantine Vault.`
                    );
                    setStopModalDet(null);
                  } catch (err) {
                    setStopModalMsg(String(err));
                  } finally {
                    setBusyId(null);
                  }
                }}
              >
                <RotateCw size={13} />
                <span>{stopStillLocked ? "Schedule Quarantine on Reboot" : "Quarantine on Reboot"}</span>
              </button>
              <button
                type="button"
                className="btn btn-danger"
                disabled={
                  busyId === stopShown.id ||
                  stopLoading ||
                  stopProcs.some((p) => Boolean(p.protected_reason))
                }
                onClick={async () => {
                  setBusyId(stopShown.id);
                  setStopModalMsg(null);
                  try {
                    const res = await onStopAndQuarantine(stopShown);
                    if (res.quarantined_entry) {
                      setFeedback(res.message);
                      setStopModalDet(null);
                    } else if (res.still_locked) {
                      setStopStillLocked(true);
                      setStopModalMsg(res.message);
                    } else {
                      setStopModalMsg(res.message);
                    }
                  } catch (err) {
                    setStopModalMsg(String(err));
                  } finally {
                    setBusyId(null);
                  }
                }}
              >
                {busyId === stopShown.id ? "Working…" : "Confirm Stop & Quarantine"}
              </button>
            </div>
          </div>
        </div>,
        document.body
      )}
    </div>
  );
}