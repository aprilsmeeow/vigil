import { useEffect, useState } from "react";
import { usePresence, useRetained } from "../motion";
import { X, ShieldAlert, Eye, Cpu, Info, Globe, ExternalLink } from "lucide-react";
import { lookupReputation } from "../api";
import type { Detection, ReputationLookupResponse } from "../types";

interface ResourceAccessDrawerProps {
  detection: Detection | null;
  onClose: () => void;
}

function formatDate(iso: string | null): string {
  if (!iso) return "Timestamp unavailable";
  try {
    return new Date(iso).toLocaleString();
  } catch {
    return iso;
  }
}

export function ResourceAccessDrawer({ detection: detectionProp, onClose }: ResourceAccessDrawerProps) {
  const [repLoading, setRepLoading] = useState(false);
  const [repResult, setRepResult] = useState<ReputationLookupResponse | null>(null);
  const [repError, setRepError] = useState<string | null>(null);

  useEffect(() => {
    setRepResult(null);
    setRepError(null);
    setRepLoading(false);
  }, [detectionProp?.id]);

  const { mounted, shown } = usePresence(detectionProp !== null);
  const retained = useRetained(detectionProp);
  if (!mounted || !retained) return null;
  const detection = retained;

  const report = detection.resource_access;

  const handleCheckReputation = async () => {
    setRepLoading(true);
    setRepError(null);
    try {
      const res = await lookupReputation(detection.sha256);
      setRepResult(res);
    } catch (e) {
      setRepError(String(e));
    } finally {
      setRepLoading(false);
    }
  };

  return (
    <div className={shown ? "drawer-backdrop is-open" : "drawer-backdrop"} onClick={onClose}>
      <aside className="drawer-panel" onClick={(e) => e.stopPropagation()}>
        <div className="drawer-header">
          <div>
            <div className="drawer-kicker">Detection Inspection</div>
            <h2 className="drawer-title">{detection.file_name}</h2>
            <div className="mono-path">{detection.file_path}</div>
          </div>
          <button className="icon-btn" onClick={onClose} aria-label="Close resource drawer">
            <X size={18} />
          </button>
        </div>

        <div className="drawer-status-bar">
          <span className={report.is_currently_running ? "pill pill-danger" : "pill pill-muted"}>
            <Cpu size={13} />
            {report.is_currently_running
              ? "Active Process Observed (User-Mode)"
              : "No Active Process Observed"}
          </span>
          <span className="pill pill-info">Scan-Only · No Kernel Driver</span>
        </div>

        <div className="drawer-body">
          {/* On-Demand Hash Reputation Lookup */}
          <section className="drawer-section">
            <div className="section-heading">
              <Globe size={16} className="accent-cyan" />
              <h3>Hash Reputation (On-Demand)</h3>
              <button
                className="btn btn-primary btn-sm"
                style={{ marginLeft: "auto" }}
                disabled={repLoading}
                onClick={handleCheckReputation}
              >
                {repLoading ? "Checking…" : "Check Hash Reputation"}
              </button>
            </div>
            <p className="section-sub">
              Queries VirusTotal API v3 and MalwareBazaar for SHA-256{" "}
              <code className="mono-inline">{detection.sha256.slice(0, 16)}…</code> only when you
              click above. Configure keys in Settings &gt; API Keys.
            </p>

            {repError && <div className="error-banner">{repError}</div>}

            {repResult && (
              <div className="resource-list">
                {repResult.providers.map((p) => (
                  <div key={p.provider} className="resource-card">
                    <div className="resource-card-top">
                      <span className="resource-cat">{p.provider}</span>
                      <span
                        className={
                          p.status === "found"
                            ? "badge badge-high"
                            : p.status === "rate_limited"
                              ? "badge badge-medium"
                              : "access-tag"
                        }
                      >
                        {p.detection_ratio ?? p.status.replace("_", " ")}
                      </span>
                    </div>
                    <div className="resource-evidence">{p.message}</div>
                    {p.family_names.length > 0 && (
                      <div className="resource-evidence">
                        <strong>Families:</strong> {p.family_names.join(", ")}
                      </div>
                    )}
                    {p.first_seen && (
                      <div className="resource-time">First seen: {formatDate(p.first_seen)}</div>
                    )}
                    {p.permalink && (
                      <a
                        className="rep-link"
                        href={p.permalink}
                        target="_blank"
                        rel="noreferrer"
                      >
                        <span>Open report</span>
                        <ExternalLink size={12} />
                      </a>
                    )}
                  </div>
                ))}
              </div>
            )}
          </section>

          <section className="drawer-section">
            <div className="section-heading">
              <ShieldAlert size={16} className="accent-cyan" />
              <h3>Resources It Can Access</h3>
              <span className="count-chip">{report.can_access.length}</span>
            </div>
            <p className="section-sub">
              Statically derived from PE import tables, embedded strings, script commands, and manifest privileges.
            </p>
            <div className="resource-list">
              {report.can_access.map((cap, idx) => (
                <div key={idx} className="resource-card">
                  <div className="resource-card-top">
                    <span className="resource-cat">{cap.category}</span>
                    <span className="access-tag">{cap.access_level}</span>
                  </div>
                  <div className="resource-name">{cap.resource}</div>
                  <div className="resource-evidence">{cap.evidence}</div>
                </div>
              ))}
            </div>
          </section>

          <section className="drawer-section">
            <div className="section-heading">
              <Eye size={16} className="accent-indigo" />
              <h3>Resources It Has Accessed</h3>
              <span className="count-chip">{report.has_accessed.length}</span>
            </div>
            <p className="section-sub">
              Verifiable user-mode runtime &amp; forensic artifacts observed during this scan (timestamps, Mark-of-the-Web, active process state, readable Prefetch).
            </p>

            {report.has_accessed.length === 0 ? (
              <div className="empty-inline">
                No observed runtime or forensic access records were found for this file.
              </div>
            ) : (
              <div className="resource-list">
                {report.has_accessed.map((obs, idx) => (
                  <div key={idx} className="resource-card">
                    <div className="resource-card-top">
                      <span className="resource-cat">{obs.category}</span>
                      <span className="source-tag">{obs.source}</span>
                    </div>
                    <div className="resource-name mono-inline">{obs.resource}</div>
                    <div className="resource-evidence">{obs.detail}</div>
                    {obs.observed_at && (
                      <div className="resource-time">Observed: {formatDate(obs.observed_at)}</div>
                    )}
                  </div>
                ))}
              </div>
            )}

            <div className="observation-note">
              <Info size={15} />
              <span>{report.observation_note}</span>
            </div>
          </section>
        </div>
      </aside>
    </div>
  );
}
