import { Pager, usePaged } from "./Pager";
import { useState } from "react";
import { FileText, FileDown, CheckCircle2 } from "lucide-react";
import { exportReport } from "../api";
import type { ScanRecord } from "../types";

interface ReportsViewProps {
  history: ScanRecord[];
  onInspectScan: (scan: ScanRecord) => void;
}

function formatDate(iso: string): string {
  try {
    return new Date(iso).toLocaleString();
  } catch {
    return iso;
  }
}

export function ReportsView({ history, onInspectScan }: ReportsViewProps) {
  const [busyKey, setBusyKey] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const paged = usePaged(history, 20);

  const handleExport = async (scanId: string, format: "html" | "pdf") => {
    const key = `${scanId}-${format}`;
    setBusyKey(key);
    setNotice(null);
    try {
      const msg = await exportReport(scanId, format);
      setNotice(msg);
    } catch (e) {
      setNotice(`Export failed: ${String(e)}`);
    } finally {
      setBusyKey(null);
    }
  };

  return (
    <div className="view-stack">
      <div className="view-header">
        <div>
          <h1 className="view-title">Reports</h1>
          <p className="view-subtitle">
            Export any past scan as a self-contained HTML or PDF report including detections,
            severity reasoning, Authenticode signatures, and startup audit findings.
          </p>
        </div>
      </div>

      {notice && (
        <div className="info-banner notice-anim">
          <CheckCircle2 size={15} />
          <span>{notice}</span>
        </div>
      )}

      <section className="card">
        <div className="card-header">
          <h2>Completed Scans ({history.length})</h2>
        </div>

        {history.length === 0 ? (
          <div className="empty-state">
            No scans available to export yet. Run a scan from the Dashboard first.
          </div>
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Date</th>
                  <th>Mode</th>
                  <th>Target</th>
                  <th>Files</th>
                  <th>Threats</th>
                  <th>Startup Flagged</th>
                  <th>Export</th>
                </tr>
              </thead>
              <tbody>
                {paged.items.map((scan) => {
                  const startupFlagged = (scan.startup_audit ?? []).filter((s) => s.suspicious).length;
                  return (
                    <tr key={scan.id}>
                      <td>{formatDate(scan.completed_at)}</td>
                      <td>
                        <span className="badge badge-low">
                          {(scan.scan_mode ?? "custom").toUpperCase()}
                        </span>
                      </td>
                      <td
                        className="mono-cell clickable-text"
                        title={scan.target_path}
                        onClick={() => onInspectScan(scan)}
                      >
                        {scan.target_path}
                      </td>
                      <td>{scan.files_scanned.toLocaleString()}</td>
                      <td>
                        <span
                          className={
                            scan.threats_found > 0 ? "badge badge-high" : "badge badge-clean"
                          }
                        >
                          {scan.threats_found}
                        </span>
                      </td>
                      <td>{startupFlagged}</td>
                      <td>
                        <div className="threat-actions">
                          <button
                            className="btn btn-secondary btn-sm"
                            disabled={busyKey === `${scan.id}-html`}
                            onClick={() => handleExport(scan.id, "html")}
                          >
                            <FileText size={13} />
                            <span>HTML</span>
                          </button>
                          <button
                            className="btn btn-primary btn-sm"
                            disabled={busyKey === `${scan.id}-pdf`}
                            onClick={() => handleExport(scan.id, "pdf")}
                          >
                            <FileDown size={13} />
                            <span>PDF</span>
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
            <Pager paged={paged} />
          </div>
        )}
      </section>
    </div>
  );
}
