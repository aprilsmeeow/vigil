import { Pager, usePaged, orEmpty } from "./Pager";
import { useState } from "react";
import { Skeleton } from "./Skeleton";
import {
  ChevronDown,
  Clock,
  Route,
  Globe,
  FilePlus2,
  ArrowRightLeft,
  Copy,
  History,
  Info,
  RefreshCw,
} from "lucide-react";
import { Collapse } from "../motion";
import { getDetectionHistory } from "../api";
import type { Detection, DetectionHistory, PathStep } from "../types";

interface DetectionHistoryCardProps {
  detection: Detection;
}

function formatTs(ts?: string | null): string {
  if (!ts) return "Undated";
  const d = new Date(ts);
  if (Number.isNaN(d.getTime())) return ts;
  return d.toLocaleString(undefined, {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

function confidenceBadge(conf: string): { label: string; cls: string } {
  switch (conf) {
    case "high":
      return { label: "High", cls: "badge badge-clean" };
    case "medium":
      return { label: "Medium", cls: "badge badge-low" };
    case "correlation":
      return { label: "Correlation · not proof", cls: "badge badge-medium" };
    default:
      return { label: "Low", cls: "badge badge-quarantined" };
  }
}

function stepLabel(kind: string): string {
  switch (kind) {
    case "downloaded":
      return "Downloaded";
    case "created":
      return "Created";
    case "renamed":
      return "Renamed";
    case "moved":
      return "Moved";
    case "copied":
      return "Copied";
    case "shadow_copy":
      return "Restore point";
    case "shortcut_ref":
      return "Shortcut ref";
    case "deleted":
      return "Removed";
    case "current":
      return "Current";
    default:
      return kind;
  }
}

function StepIcon({ kind }: { kind: string }) {
  switch (kind) {
    case "downloaded":
      return <Globe size={13} />;
    case "created":
      return <FilePlus2 size={13} />;
    case "renamed":
    case "moved":
      return <ArrowRightLeft size={13} />;
    case "copied":
      return <Copy size={13} />;
    case "shadow_copy":
      return <History size={13} />;
    default:
      return <Route size={13} />;
  }
}

function sourceStatusCls(status: string): string {
  if (status === "ok") return "history-source-chip history-source-ok";
  if (status === "admin_required") return "history-source-chip history-source-warn";
  return "history-source-chip";
}

export function DetectionHistoryCard({ detection }: DetectionHistoryCardProps) {
  const [open, setOpen] = useState(false);
  const [loading, setLoading] = useState(false);
  const [data, setData] = useState<DetectionHistory | null>(null);
  const entryPage = usePaged(orEmpty(data?.entries), 25);
  const [error, setError] = useState<string | null>(null);

  const load = async (force = false) => {
    setLoading(true);
    setError(null);
    try {
      const res = await getDetectionHistory(detection.file_path, detection.sha256, force);
      setData(res);
    } catch (err) {
      setError(String(err));
    } finally {
      setLoading(false);
    }
  };

  const toggle = () => {
    const next = !open;
    setOpen(next);
    if (next && !data && !loading) {
      void load();
    }
  };

  return (
    <div className="history-card" data-history-for={detection.id}>
      <button
        type="button"
        className="history-card-header"
        onClick={toggle}
        aria-expanded={open}
      >
        <div className="history-card-title">
          <Clock size={14} className="history-icon" />
          <span>History &amp; Path Journey</span>
          {data && (
            <span className="history-count-pill">
              {data.entries.length} event{data.entries.length === 1 ? "" : "s"} ·{" "}
              {data.path_history.steps.length} path step
              {data.path_history.steps.length === 1 ? "" : "s"}
            </span>
          )}
        </div>
        <ChevronDown size={14} className={open ? "chev chev-open" : "chev"} />
      </button>

      <Collapse open={open}>
        <div className="history-card-body">
          {loading && (
            <>
              <div className="history-muted">Collecting read-only forensic history…</div>
              {!data && <Skeleton rows={3} label="Collecting history" />}
            </>
          )}
          {error && <div className="history-error">Could not load history: {error}</div>}

          {data && (
            <>
              {data.admin_required_note && (
                <div className="history-info-note">
                  <Info size={13} />
                  <span>{data.admin_required_note}</span>
                </div>
              )}

              {/* Compact vertical Path Journey */}
              <div className="history-section">
                <div className="history-section-head">
                  <span className="history-section-label">
                    <Route size={13} /> Path history
                  </span>
                  <button
                    type="button"
                    className="btn-link"
                    onClick={(e) => {
                      e.stopPropagation();
                      void load(true);
                    }}
                    title="Refresh read-only history"
                  >
                    <RefreshCw size={12} /> Refresh
                  </button>
                </div>

                <div className="path-journey">
                  {data.path_history.steps.map((step: PathStep, idx: number) => (
                    <div key={idx} className="path-step">
                      <div className="path-step-rail">
                        <span className={`path-step-dot path-dot-${step.kind}`}>
                          <StepIcon kind={step.kind} />
                        </span>
                        {idx < data.path_history.steps.length - 1 && (
                          <span className="path-step-line" />
                        )}
                      </div>
                      <div className="path-step-content">
                        <div className="path-step-top">
                          <span className="path-step-kind">{stepLabel(step.kind)}</span>
                          <span className="history-source-tag">{step.source}</span>
                          {step.timestamp && (
                            <span className="history-ts">{formatTs(step.timestamp)}</span>
                          )}
                        </div>
                        <div className="mono-inline path-step-path">{step.path}</div>
                        <div className="path-step-detail">{step.detail}</div>
                      </div>
                    </div>
                  ))}
                </div>

                <div className="history-window-note">
                  <Info size={12} />
                  <span>{data.path_history.journal_window_note}</span>
                </div>
              </div>

              {/* Merged chronological timeline */}
              <div className="history-section">
                <div className="history-section-head">
                  <span className="history-section-label">
                    <Clock size={13} /> Forensic timeline ({data.entries.length})
                  </span>
                </div>
                {data.entries.length === 0 ? (
                  <div className="history-muted">
                    No historical artifacts matched this file across checked Windows sources.
                  </div>
                ) : (
                  <div className="forensic-timeline">
                    {entryPage.items.map((ev, idx) => {
                      const conf = confidenceBadge(ev.confidence);
                      return (
                        <div key={idx} className="forensic-row">
                          <div className="forensic-row-top">
                            <span className="forensic-title">{ev.title}</span>
                            <div className="forensic-badges">
                              <span className="history-source-tag">{ev.source}</span>
                              <span className={conf.cls}>{conf.label}</span>
                              <span className="history-ts">{formatTs(ev.timestamp)}</span>
                            </div>
                          </div>
                          <div className="forensic-detail mono-inline">{ev.detail}</div>
                          {ev.note && <div className="forensic-note">{ev.note}</div>}
                        </div>
                      );
                    })}
                    <Pager paged={entryPage} />
                  </div>
                )}
              </div>

              {/* Checked sources strip */}
              <div className="history-sources-row">
                {data.sources.map((s) => (
                  <span key={s.source} className={sourceStatusCls(s.status)} title={s.note}>
                    {s.source}:{" "}
                    {s.status === "ok"
                      ? `${s.count} hit${s.count === 1 ? "" : "s"}`
                      : s.status === "admin_required"
                        ? "Admin needed"
                        : s.status === "not_available"
                          ? "Not available"
                          : "None"}
                  </span>
                ))}
              </div>
            </>
          )}
        </div>
      </Collapse>
    </div>
  );
}
