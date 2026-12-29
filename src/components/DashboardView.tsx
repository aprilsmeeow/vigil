import { Pager, usePaged, orEmpty } from "./Pager";
import { useMemo, useState } from "react";
import { useScanProgress } from "../progressStore";
import { Skeleton } from "./Skeleton";
import { Collapse } from "../motion";
import {
  Play,
  Square,
  FolderOpen,
  HardDrive,
  Zap,
  ShieldCheck,
  AlertTriangle,
  Clock,
  FileSearch,
  ChevronRight,
  ChevronDown,
  Power,
  CalendarClock,
  Cpu,
  HardDriveDownload,
} from "lucide-react";
import type {
  DefaultTargetsResponse,
  ScanMode,
  ScanRecord,
  ScanSchedule,
  StartupItem,
} from "../types";

interface DashboardViewProps {
  scanMode: ScanMode;
  setScanMode: (mode: ScanMode) => void;
  includeMemoryScan: boolean;
  setIncludeMemoryScan: (v: boolean) => void;
  includeDriverAudit: boolean;
  setIncludeDriverAudit: (v: boolean) => void;
  customPath: string;
  setCustomPath: (path: string) => void;
  onPickFolder: () => void;
  onStartScan: () => void;
  onCancelScan: () => void;
  isScanning: boolean;
  cancelling?: boolean;
  history: ScanRecord[];
  selectedScanId: string | null;
  onSelectScan: (scan: ScanRecord) => void;
  defaultTargets: DefaultTargetsResponse | null;
  errorMessage: string | null;
  startupItems: StartupItem[];
  startupLoading?: boolean;
  onRefreshStartup: () => void;
  dueSchedules: ScanSchedule[];
  onRunDueSchedule: (schedule: ScanSchedule) => void;
  onDismissDue: (id: string) => void;
  sentryEnabled?: boolean;
  sentryPaused?: boolean;
}

function formatDuration(ms: number): string {
  if (ms < 1000) return `${ms} ms`;
  const secs = ms / 1000;
  if (secs < 60) return `${secs.toFixed(1)} s`;
  const mins = Math.floor(secs / 60);
  const rem = Math.round(secs % 60);
  return `${mins}m ${rem}s`;
}

function formatDate(iso: string): string {
  try {
    return new Date(iso).toLocaleString();
  } catch {
    return iso;
  }
}

export function DashboardView({
  scanMode,
  setScanMode,
  includeMemoryScan,
  setIncludeMemoryScan,
  includeDriverAudit,
  setIncludeDriverAudit,
  customPath,
  setCustomPath,
  onPickFolder,
  onStartScan,
  onCancelScan,
  isScanning,
  cancelling = false,
  history,
  selectedScanId,
  onSelectScan,
  defaultTargets,
  errorMessage,
  startupItems,
  startupLoading = false,
  onRefreshStartup,
  dueSchedules,
  onRunDueSchedule,
  onDismissDue,
  sentryEnabled = false,
  sentryPaused = false,
}: DashboardViewProps) {
  const [driversOpen, setDriversOpen] = useState(false);
  const [skippedOpen, setSkippedOpen] = useState(false);
  const [startupExpanded, setStartupExpanded] = useState(false);

  const uniqueHistory = useMemo(() => {
    const seen = new Set<string>();
    return history.filter((s) => {
      if (seen.has(s.id)) return false;
      seen.add(s.id);
      return true;
    });
  }, [history]);
  const totalScans = uniqueHistory.length;
  const totalFilesEver = uniqueHistory.reduce((acc, s) => acc + s.files_scanned, 0);
  const latestScan = uniqueHistory[0] ?? null;
  const suspiciousStartupCount = startupItems.filter((i) => i.suspicious).length;
  const drivers = useMemo(() => [...orEmpty(latestScan?.driver_audit)].sort((a, b) => Number(b.suspicious) - Number(a.suspicious)), [latestScan?.driver_audit]);
  const sortedStartup = useMemo(() => [...startupItems].sort((a, b) => Number(b.suspicious) - Number(a.suspicious)), [startupItems]);
  const driverPage = usePaged(drivers, 20, latestScan?.id);
  const startupPage = usePaged(sortedStartup, 20);
  const historyPage = usePaged(uniqueHistory, 10);

  return (
    <div className="view-stack">
      <div className="view-header">
        <div>
          <h1 className="view-title">Dashboard</h1>
          <p className="view-subtitle">
            {sentryEnabled && !sentryPaused
              ? "Windows 11 25H2 · Sentry active (observe-only) — no install blocking, no auto-delete."
              : sentryEnabled && sentryPaused
              ? "Windows 11 25H2 · Sentry paused — on-demand scans active, no auto-delete."
              : "On-demand inspection for Windows 11 25H2 · Sentry off — zero background footprint, no install blocking, no auto-delete."}
          </p>
        </div>
        <div className={sentryEnabled && !sentryPaused ? "guarantee-pill watch-pill-on" : sentryEnabled ? "guarantee-pill" : "guarantee-pill sentry-pill-off"}>
          <ShieldCheck size={15} />
          <span>
            {sentryEnabled && !sentryPaused
              ? "Sentry Active"
              : sentryEnabled && sentryPaused
              ? "Sentry Paused"
              : "On-Demand Mode"}
          </span>
        </div>
      </div>

      {/* Due Scheduled Scan Banner (on launch) */}
      {dueSchedules.map((due) => (
        <div key={due.id} className="policy-banner row-between">
          <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
            <CalendarClock size={16} />
            <span>
              <strong>Scheduled scan due:</strong> {due.name} ({String(due.scan_mode).toUpperCase()}). Run now?
            </span>
          </div>
          <div className="threat-actions">
            <button
              className="btn btn-primary btn-sm"
              disabled={isScanning}
              onClick={() => onRunDueSchedule(due)}
            >
              Run Now
            </button>
            <button
              className="btn btn-secondary btn-sm"
              onClick={() => onDismissDue(due.id)}
            >
              Dismiss
            </button>
          </div>
        </div>
      ))}

      {/* Scan Launcher Card */}
      <section className="card hero-card">
        <div className="hero-top">
          <div className="mode-toggle">
            <button
              className={scanMode === "quick" ? "mode-btn active" : "mode-btn"}
              onClick={() => setScanMode("quick")}
              disabled={isScanning}
            >
              <Zap size={15} />
              <span>Quick</span>
            </button>
            <button
              className={scanMode === "full" ? "mode-btn active" : "mode-btn"}
              onClick={() => setScanMode("full")}
              disabled={isScanning}
            >
              <HardDrive size={15} />
              <span>Full</span>
            </button>
            <button
              className={scanMode === "custom" ? "mode-btn active" : "mode-btn"}
              onClick={() => setScanMode("custom")}
              disabled={isScanning}
            >
              <FolderOpen size={15} />
              <span>Custom</span>
            </button>
          </div>

          <div className="hero-actions">
            {isScanning ? (
              <button className="btn btn-danger" onClick={onCancelScan} disabled={cancelling}>
                <Square size={15} />
                <span>{cancelling ? "Cancelling…" : "Cancel Scan"}</span>
              </button>
            ) : (
              <button
                className="btn btn-primary"
                onClick={onStartScan}
                disabled={scanMode === "custom" && !customPath.trim()}
              >
                <Play size={15} />
                <span>Run Scan</span>
              </button>
            )}
          </div>
        </div>

        {scanMode === "quick" && (
          <div className="target-summary">
            <span className="target-label">Quick Targets:</span>
            <span className="mono-inline">
              Downloads · Desktop · Temp · %AppData% · %LocalAppData% · Startup Items · Running Processes
            </span>
          </div>
        )}

        {(scanMode === "full" || scanMode === "custom") && (
          <div className="target-summary" style={{ gap: 10, flexWrap: "wrap", alignItems: "center" }}>
            <span className="target-label">Deep Checks:</span>
            <button
              type="button"
              className={includeMemoryScan ? "badge badge-clean" : "badge badge-quarantined"}
              style={{ cursor: "pointer", border: "none", display: "inline-flex", alignItems: "center", gap: 5 }}
              onClick={() => setIncludeMemoryScan(!includeMemoryScan)}
              disabled={isScanning}
              title="Inspect user-mode process memory for RWX shellcode, unbacked PEs, and hollowed modules"
            >
              <Cpu size={12} />
              Memory Scan: {includeMemoryScan ? "ON" : "OFF"}
            </button>
            <button
              type="button"
              className={includeDriverAudit ? "badge badge-clean" : "badge badge-quarantined"}
              style={{ cursor: "pointer", border: "none", display: "inline-flex", alignItems: "center", gap: 5 }}
              onClick={() => setIncludeDriverAudit(!includeDriverAudit)}
              disabled={isScanning}
              title="Audit loaded & registered kernel drivers against Authenticode and LOLDrivers"
            >
              <HardDriveDownload size={12} />
              Driver Audit: {includeDriverAudit ? "ON" : "OFF"}
            </button>
          </div>
        )}

        {scanMode === "full" && (
          <div className="target-summary">
            <span className="target-label">Full scan covers all fixed drives:</span>
            <span className="mono-inline">
              {defaultTargets?.full_scan_paths.join("  ·  ") || "Detecting drives…"}
            </span>
            <span style={{ opacity: 0.7, fontSize: 11, flexBasis: "100%" }}>
              Includes Program Files and other partitions. Skips Windows\WinSxS and other system stores, Vigil's own folders, and media and game asset files.
            </span>
          </div>
        )}

        {scanMode === "custom" && (
          <div className="custom-path-row">
            <input
              type="text"
              className="path-input"
              placeholder="Select or enter a folder path to scan (e.g. C:\Users\April\Downloads)"
              value={customPath}
              onChange={(e) => setCustomPath(e.target.value)}
              disabled={isScanning}
            />
            <button className="btn btn-secondary" onClick={onPickFolder} disabled={isScanning}>
              <FolderOpen size={15} />
              <span>Browse…</span>
            </button>
          </div>
        )}

        {errorMessage && (
          <div className="error-banner">
            <AlertTriangle size={15} />
            <span>{errorMessage}</span>
          </div>
        )}

        <ProgressPanel isScanning={isScanning} cancelling={cancelling} />
      </section>

      {/* Quick Summary Stats */}
      <div className="stats-grid">
        <div className="stat-card">
          <div className="stat-label">Previous Scans</div>
          <div className="stat-value">{totalScans}</div>
        </div>
        <div className="stat-card">
          <div className="stat-label">Total Files Inspected</div>
          <div className="stat-value">{totalFilesEver.toLocaleString()}</div>
        </div>
        <div className="stat-card">
          <div className="stat-label">Latest Scan Threats</div>
          <div className={latestScan && latestScan.threats_found > 0 ? "stat-value text-amber" : "stat-value text-cyan"}>
            {latestScan ? latestScan.threats_found : 0}
          </div>
        </div>
      </div>

      
      {latestScan?.memory_summary && (
        <section className="card">
          <div className="collapsible-head">
            <button
              className="collapsible-trigger"
              onClick={() => setSkippedOpen((o) => !o)}
            >
              <Cpu size={16} className="accent-cyan" />
              <span className="collapsible-title">Memory Scan</span>
              <span className="badge badge-low">
                {latestScan.memory_summary.processes_scanned} processes · {latestScan.memory_summary.regions_inspected} regions
              </span>
              {latestScan.memory_summary.limited_coverage && (
                <span className="badge badge-medium">Limited Coverage (Run as Admin for full access)</span>
              )}
              {latestScan.memory_summary.skipped_processes.length > 0 && (
                <span className="badge badge-quarantined">
                  {latestScan.memory_summary.skipped_processes.length} skipped
                </span>
              )}
              <span style={{ marginLeft: "auto", display: "inline-flex" }}>
                <ChevronDown size={16} className={skippedOpen ? "chev chev-open" : "chev"} />
              </span>
            </button>
          </div>
          <Collapse open={skippedOpen}>
            <div style={{ fontSize: 12, opacity: 0.9, marginTop: 12 }}>
              <p style={{ margin: "0 0 8px" }}>{latestScan.memory_summary.elevation_note}</p>
              {latestScan.memory_summary.skipped_processes.length > 0 && (
                <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
                  {latestScan.memory_summary.skipped_processes.map((sp, i) => (
                    <div key={i} className="mono-inline" style={{ fontSize: 12 }}>
                      PID {sp.pid} · {sp.name} — {sp.reason}
                    </div>
                  ))}
                </div>
              )}
            </div>
          </Collapse>
        </section>
      )}

      {latestScan?.driver_audit && latestScan.driver_audit.length > 0 && (
        <section className="card">
          <div className="collapsible-head">
            <button
              className="collapsible-trigger"
              onClick={() => setDriversOpen((o) => !o)}
            >
              <HardDriveDownload size={16} className="accent-cyan" />
              <span className="collapsible-title">Drivers ({latestScan.driver_audit.length})</span>
              {latestScan.driver_audit.filter((d) => d.suspicious).length > 0 ? (
                <span className="badge badge-high">
                  {latestScan.driver_audit.filter((d) => d.suspicious).length} flagged
                </span>
              ) : (
                <span className="badge badge-clean">All clean</span>
              )}
              <span style={{ marginLeft: "auto", display: "inline-flex" }}>
                <ChevronDown size={16} className={driversOpen ? "chev chev-open" : "chev"} />
              </span>
            </button>
          </div>
          <Collapse open={driversOpen}>
            <div style={{ display: "flex", flexDirection: "column", gap: 8, marginTop: 12 }}>
              {driverPage.items.map((drv) => (
                <div
                  key={drv.id}
                  style={{
                    padding: "8px 10px",
                    borderRadius: 8,
                    border: "1px solid var(--border)",
                    display: "flex",
                    justifyContent: "space-between",
                    alignItems: "center",
                    gap: 12,
                    flexWrap: "wrap",
                  }}
                >
                  <div>
                    <div style={{ fontWeight: 600, fontSize: 13 }}>
                      {drv.name}{" "}
                      <span className="badge badge-low" style={{ marginLeft: 6 }}>
                        {drv.is_loaded ? "Loaded" : "Registered"}
                      </span>
                      {drv.is_loldriver && (
                        <span className="badge badge-critical" style={{ marginLeft: 6 }}>
                          {"LOLDriver" + (drv.loldriver_cve ? " · " + drv.loldriver_cve : "")}
                        </span>
                      )}
                    </div>
                    <div className="mono-inline" style={{ fontSize: 11, opacity: 0.75 }}>
                      {drv.file_path ?? "Path unavailable"}
                    </div>
                    {drv.flags.length > 0 && (
                      <div style={{ fontSize: 11, color: "var(--danger)", marginTop: 2 }}>
                        {drv.flags.join(" · ")}
                      </div>
                    )}
                  </div>
                  <span className={drv.suspicious ? "badge badge-high" : "badge badge-clean"}>
                    {drv.signature.status === "trusted"
                      ? "Signed · " + (drv.signature.signer ?? "Trusted")
                      : drv.signature.status}
                  </span>
                </div>
              ))}
              <Pager paged={driverPage} />
            </div>
          </Collapse>
        </section>
      )}
      {/* Collapsible Startup / Persistence Audit Card */}
      <section className="card">
        <div className="collapsible-head">
          <button
            className="collapsible-trigger"
            onClick={() => setStartupExpanded((v) => !v)}
          >
            <Power size={16} className="accent-cyan" />
            <span className="collapsible-title">Startup Items</span>
            {startupLoading && startupItems.length === 0 ? (
              <span className="badge badge-low">Checking…</span>
            ) : (
            <>
            <span className="badge badge-low">{startupItems.length} audited</span>
            {suspiciousStartupCount > 0 ? (
              <span className="badge badge-high">{suspiciousStartupCount} flagged</span>
            ) : (
              <span className="badge badge-clean">All clean</span>
            )}
            </>
            )}
            <span style={{ marginLeft: "auto", display: "inline-flex" }}>
              <ChevronDown size={16} className={startupExpanded ? "chev chev-open" : "chev"} />
            </span>
          </button>
          {startupExpanded && (
            <button className="btn btn-secondary btn-sm" onClick={onRefreshStartup} disabled={startupLoading}>
              {startupLoading ? "Auditing…" : "Re-Audit"}
            </button>
          )}
        </div>

        <Collapse open={startupExpanded}>
          <div className="resource-list" style={{ marginTop: 14 }}>
            {startupLoading && startupItems.length === 0 ? (
              <Skeleton rows={4} label="Checking startup items" />
            ) : startupItems.length === 0 ? (
              <div className="empty-inline">No startup entries found.</div>
            ) : (
              startupPage.items.map((item) => (
                <div key={item.id} className="resource-card">
                  <div className="resource-card-top">
                    <div className="threat-badges">
                      <strong>{item.name}</strong>
                      <span className="access-tag">{item.source}</span>
                      {item.signature?.signer && (
                        <span className="badge badge-low">Signer: {item.signature.signer}</span>
                      )}
                    </div>
                    <span className={item.suspicious ? "badge badge-high" : "badge badge-clean"}>
                      {item.suspicious ? "Flagged" : "Normal"}
                    </span>
                  </div>
                  <div className="mono-path">{item.command}</div>
                  {item.flags.length > 0 && (
                    <div className="resource-evidence text-amber">
                      Flags: {item.flags.join(" · ")}
                    </div>
                  )}
                </div>
              ))
            )}
            <Pager paged={startupPage} />
          </div>
        </Collapse>
      </section>

      {/* Previous Scans Table */}
      <section className="card">
        <div className="card-header">
          <h2>Previous Scans</h2>
          <span className="card-hint">Click any scan row to inspect its detections</span>
        </div>

        {uniqueHistory.length === 0 ? (
          <div className="empty-state">
            No scans recorded yet. Choose a target above and click <strong>Run Scan</strong>.
          </div>
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Date</th>
                  <th>Mode</th>
                  <th>Target</th>
                  <th>Files Scanned</th>
                  <th>Threats Found</th>
                  <th>Duration</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {historyPage.items.map((scan) => {
                  const isSelected = scan.id === selectedScanId;
                  return (
                    <tr
                      key={scan.id}
                      className={isSelected ? "row-selected clickable-row" : "clickable-row"}
                      onClick={() => onSelectScan(scan)}
                    >
                      <td>{formatDate(scan.completed_at)}</td>
                      <td>
                        <span className="access-tag">
                          {(scan.scan_mode ?? "custom").toUpperCase()}
                        </span>
                      </td>
                      <td className="mono-cell" title={scan.target_path}>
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
                      <td>{formatDuration(scan.duration_ms)}</td>
                      <td className="row-arrow">
                        <ChevronRight size={15} />
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
            <Pager paged={historyPage} />
          </div>
        )}
      </section>
    </div>
  );
}

function ProgressPanel({ isScanning, cancelling }: { isScanning: boolean; cancelling?: boolean }) {
  const progress = useScanProgress();
  return (
    <>
        {(isScanning || progress) && (
          <div className="progress-panel">
            <div className="progress-header">
              <div className="progress-status">
                <span className={isScanning ? "pulse-dot active" : "pulse-dot done"} />
                <span>
                  {isScanning
                    ? cancelling
                      ? "Cancelling scan…"
                      : `${progress?.phase || "Preparing scan"}…`
                    : progress?.phase === "Scan cancelled"
                      ? "Scan cancelled"
                      : "Last scan completed"}
                </span>
              </div>
              <span className="progress-pct">
                {progress ? `${progress.percent.toFixed(1)}%` : "0.0%"}
              </span>
            </div>

            <div className="progress-track">
              <div
                className="progress-fill"
                style={{ transform: `scaleX(${Math.min(100, progress?.percent ?? 0) / 100})` }}
              />
            </div>

            <div className="progress-metrics">
              <div className="metric-chip">
                <FileSearch size={14} />
                <span>
                  Files scanned:{" "}
                  <strong>
                    {progress?.files_scanned.toLocaleString() ?? 0}
{progress?.total_files != null
                      ? ` / ${progress.total_files.toLocaleString()}`
                      : progress?.files_discovered
                        ? ` / ${progress.files_discovered.toLocaleString()}+`
                        : ""}
                  </strong>
                </span>
              </div>
              <div className="metric-chip">
                <AlertTriangle size={14} />
                <span>
                  Threats found:{" "}
                  <strong className={(progress?.threats_found ?? 0) > 0 ? "text-amber" : ""}>
                    {progress?.threats_found ?? 0}
                  </strong>
                </span>
              </div>
              <div className="metric-chip">
                <Clock size={14} />
                <span>
                  Elapsed: <strong>{formatDuration(progress?.elapsed_ms ?? 0)}</strong>
                </span>
              </div>
            </div>

            {progress?.current_file && (
              <div className="current-file mono-path" title={progress.current_file}>
                Inspecting: {progress.current_file}
              </div>
            )}
          </div>
        )}
    </>
  );
}
