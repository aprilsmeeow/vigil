import { useEffect, useMemo, useRef, useState } from "react";
import { pushProgress, setProgress } from "./progressStore";
import { AdminModePrompt } from "./components/AdminMode";
import { ViewSkeleton } from "./components/Skeleton";
import {
  LayoutDashboard,
  ShieldAlert,
  Layers,

  CalendarClock,
  FileBarChart2,
  Settings,
  HelpCircle,
} from "lucide-react";
import {
  markSafe,
  cancelScan,
  createSchedule,
  deleteSchedule,
  getDefaultScanTargets,
  getDueSchedules,
  getScanHistory,
  getStartupAudit,
  keepSafeUpdateBaseline,
  listQuarantined,
  removeAllowlist,
  listSchedules,
  onScanComplete,
  onScanFailed,
  getScanStatus,
  getScanById,
  onScanProgress,
  pickScanFolder,
  quarantineThreat,
  quarantineFamily,
  restoreFamily,
  recordScheduleRun,
  restoreQuarantined,
  startScan,
  toggleScheduleTask,
  stopAndQuarantine,
  scheduleQuarantineOnReboot,
  listPendingRebootQuarantines,
  cancelPendingRebootQuarantine,
  getStartupIntegrity,
  getRootkitAssessment,
} from "./api";
import { sentryController, useSentry } from "./sentry";
import type {
  DefaultTargetsResponse,
  Detection,
  QuarantineEntry,
  ScanMode,
  ScanRecord,
  ScanSchedule,
  ScheduleFrequency,
  StartupItem,
  ToastRecord,
  PendingRebootEntry,
  StartupIntegrityStatus,
  RootkitAssessment,
} from "./types";
import { VigilLogo } from "./components/VigilLogo";
import { SentryEye } from "./components/SentryEye";
import { DashboardView } from "./components/DashboardView";
import { ThreatsView } from "./components/ThreatsView";
import { ClassificationView } from "./components/ClassificationView";
import { SchedulingView } from "./components/SchedulingView";
import { ReportsView } from "./components/ReportsView";
import { ResourceAccessDrawer } from "./components/ResourceAccessDrawer";
import { SettingsDrawer } from "./components/SettingsDrawer";
import { ToastHost } from "./components/ToastHost";
import { WatchView } from "./components/WatchView";
import { TamperBanner } from "./components/TamperBanner";
import { OfflineScanCard } from "./components/OfflineScanCard";
import { HelpView, type HelpSectionId } from "./components/HelpView";

type NavView = "dashboard" | "threats" | "watch" | "classification" | "scheduling" | "reports" | "help";

const VIEW_TITLES: Record<NavView, string> = {
  dashboard: "Dashboard",
  threats: "Threats & Quarantine",
  watch: "Sentry",
  classification: "Classification",
  scheduling: "Scheduling",
  reports: "Reports",
  help: "Help",
};

export function App() {
  const [view, setView] = useState<NavView>("dashboard");
  const [scanMode, setScanMode] = useState<ScanMode>("quick");
  const [includeMemoryScan, setIncludeMemoryScan] = useState(true);
  const [includeDriverAudit, setIncludeDriverAudit] = useState(true);
  const [customPath, setCustomPath] = useState("");
  const [activeToast, setActiveToast] = useState<ToastRecord | null>(null);
  const [isScanning, setIsScanning] = useState(false);
  const [history, setHistory] = useState<ScanRecord[]>([]);
  const [selectedScanId, setSelectedScanId] = useState<string | null>(null);
  const [quarantinedItems, setQuarantinedItems] = useState<QuarantineEntry[]>([]);
  const [defaultTargets, setDefaultTargets] = useState<DefaultTargetsResponse | null>(null);
  const [startupItems, setStartupItems] = useState<StartupItem[]>([]);
  const [schedules, setSchedules] = useState<ScanSchedule[]>([]);
  const [dueSchedules, setDueSchedules] = useState<ScanSchedule[]>([]);
  const activeScheduleRunId = useRef<string | null>(null);
  const setActiveScheduleRunId = (id: string | null) => {
    activeScheduleRunId.current = id;
  };
  const [cancelling, setCancelling] = useState(false);
  const activeScanId = useRef<string | null>(null);
  const startingScan = useRef(false);
  const cancelPending = useRef(false);
  const finishedScanIds = useRef(new Set<string>());
  const finishScanRef = useRef<(r: ScanRecord) => void>(() => {});
  const [initialLoading, setInitialLoading] = useState(true);
  const [startupLoading, setStartupLoading] = useState(true);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [drawerDetection, setDrawerDetection] = useState<Detection | null>(null);
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [helpTarget, setHelpTarget] = useState<HelpSectionId | null>(null);
  const [helpNonce, setHelpNonce] = useState(0);
  const openHelp = (section: HelpSectionId | null = null) => {
    setSettingsOpen(false);
    setHelpTarget(section);
    setHelpNonce((n) => n + 1);
    setView("help");
  };
  const [pendingRebootItems, setPendingRebootItems] = useState<PendingRebootEntry[]>([]);
  const [startupIntegrity, setStartupIntegrity] = useState<StartupIntegrityStatus | null>(null);
  const [rootkitAssessment, setRootkitAssessment] = useState<RootkitAssessment | null>(null);
  const sentry = useSentry();
  const sentryOn = sentry.enabled;
  const sentryPaused = sentry.paused;

  const refreshPersistence = async () => {
    try {
      void sentryController.refresh();
      // Integrity includes the Defender check, so it never holds up the rest.
      getStartupIntegrity().then(setStartupIntegrity).catch(() => {});
      const [hist, vault, scheds, due, pendingRb] = await Promise.all([
        getScanHistory(),
        listQuarantined(),
        listSchedules(),
        getDueSchedules(),
        listPendingRebootQuarantines().catch(() => []),
      ]);
      setHistory(hist);
      setQuarantinedItems(vault);
      setSchedules(scheds);
      setDueSchedules(due);
      setPendingRebootItems(pendingRb);
      const latestVulnDrivers =
        hist[0]?.driver_audit
          ?.filter((d) => d.is_loaded && d.is_loldriver)
          .map((d) => d.name) ?? [];
    getRootkitAssessment(latestVulnDrivers)
      .then(setRootkitAssessment)
      .catch(() => {});
      setSelectedScanId((prev) => prev ?? hist[0]?.id ?? null);
    } catch (err) {
      setErrorMessage(String(err));
    } finally {
      setInitialLoading(false);
    }
  };

  const refreshStartup = async (force = false) => {
    setStartupLoading(true);
    try {
      const items = await getStartupAudit(force);
      setStartupItems(items);
    } catch {
      // non-fatal
    } finally {
      setStartupLoading(false);
    }
  };

  useEffect(() => {
    getDefaultScanTargets().then(setDefaultTargets).catch(() => {});
    void refreshPersistence();
    void refreshStartup();

    let disposed = false;
    const unlisteners: (() => void)[] = [];
    const track = (fn: () => void) => {
      if (disposed) fn();
      else unlisteners.push(fn);
    };

    onScanProgress((p) => {
      if (finishedScanIds.current.has(p.scan_id)) return;
      if (activeScanId.current && activeScanId.current !== p.scan_id) return;
      pushProgress(p);
    }).then(track).catch(() => {});

    onScanFailed((msg) => {
      activeScanId.current = null;
      activeScheduleRunId.current = null;
      setIsScanning(false);
      setCancelling(false);
      setProgress(null);
      setErrorMessage(msg);
    }).then(track).catch(() => {});

    const finishScan = (record: ScanRecord) => {
      if (finishedScanIds.current.has(record.id)) return;
      finishedScanIds.current.add(record.id);
      activeScanId.current = null;
      setCancelling(false);
      setProgress((prev) =>
        prev && prev.scan_id === record.id
          ? { ...prev, files_scanned: record.files_scanned, threats_found: record.threats_found, current_file: "",
              percent: record.status === "cancelled" ? prev.percent : 100,
              phase: record.status === "cancelled" ? "Scan cancelled" : "Last scan completed" }
          : prev
      );
      setIsScanning(false);
      setHistory((prev) => [record, ...prev.filter((r) => r.id !== record.id)]);
      setSelectedScanId(record.id);
      if (record.startup_audit && record.startup_audit.length > 0) {
        setStartupItems(record.startup_audit);
      }
      const schedId = activeScheduleRunId.current;
      activeScheduleRunId.current = null;
      if (schedId) {
        void recordScheduleRun(
          schedId,
          `${record.files_scanned} files scanned · ${record.threats_found} threat(s) found`
        ).then(() => refreshPersistence());
      }
    };
    finishScanRef.current = finishScan;
    onScanComplete(finishScan).then(track).catch(() => {});

    // Reattach to a scan that kept running while the window was closed.
    getScanStatus()
      .then((s) => {
        if (!disposed && s?.running && s.scan_id) {
          activeScanId.current = s.scan_id;
          setProgress(s.progress);
          setIsScanning(true);
        }
      })
      .catch(() => {});

    return () => {
      disposed = true;
      unlisteners.forEach((fn) => fn());
    };
  }, []);

  // Initial load happens in refreshPersistence; afterwards only re-check on focus,
  // throttled, since every in-app change already refreshes Sentry state.
  useEffect(() => {
    let last = Date.now();
    const refresh = () => {
      if (Date.now() - last < 5000) return;
      last = Date.now();
      void sentryController.refresh();
    };
    window.addEventListener("focus", refresh);
    return () => window.removeEventListener("focus", refresh);
  }, []);

  // Fallback polling so progress and completion arrive even if an event is missed.
  useEffect(() => {
    if (!isScanning) return;
    let stopped = false;
    const timer = window.setInterval(async () => {
      const id = activeScanId.current;
      if (!id) return;
      try {
        const s = await getScanStatus();
        if (stopped || !s || activeScanId.current !== id) return;
        if (s.running) {
          const p = s.progress;
          if (p) setProgress((prev) => (prev && prev.scan_id === p.scan_id && prev.elapsed_ms > p.elapsed_ms ? prev : p));
          return;
        }
        const rec = s.last_completed_id === id ? await getScanById(id) : null;
        if (stopped || activeScanId.current !== id) return;
        if (rec) {
          finishScanRef.current(rec);
        } else {
          activeScanId.current = null;
          activeScheduleRunId.current = null;
          setIsScanning(false);
          setCancelling(false);
          setProgress(null);
          setErrorMessage(s.error ?? "The scan ended unexpectedly.");
        }
      } catch {
        // retry on the next tick
      }
    }, 500);
    return () => {
      stopped = true;
      window.clearInterval(timer);
    };
  }, [isScanning]);

  const activeScan = useMemo(() => {
    if (!selectedScanId) return history[0] ?? null;
    return history.find((s) => s.id === selectedScanId) ?? history[0] ?? null;
  }, [history, selectedScanId]);

  const needsDetail = !!activeScan && activeScan.detections.length === 0 && activeScan.threats_found > 0;
  const detailId = needsDetail ? activeScan!.id : null;
  useEffect(() => {
    if (!detailId) return;
    getScanById(detailId)
      .then((full) => {
        if (full) setHistory((prev) => prev.map((r) => (r.id === full.id ? full : r)));
      })
      .catch((err) => setErrorMessage(String(err)));
  }, [detailId]);

  const activeThreatsCount = needsDetail ? activeScan!.threats_found : activeScan?.detections.length ?? 0;

  const handlePickFolder = async () => {
    try {
      const chosen = await pickScanFolder();
      if (chosen) {
        setCustomPath(chosen);
        setScanMode("custom");
      }
    } catch (err) {
      setErrorMessage(String(err));
    }
  };

  const launchScan = async (mode: ScanMode, path?: string, scheduleId?: string) => {
    setErrorMessage(null);
    setProgress(null);
    setCancelling(false);
    activeScanId.current = null;
    setIsScanning(true);
    setActiveScheduleRunId(scheduleId ?? null);
    startingScan.current = true;
    cancelPending.current = false;
    try {
      const id = await startScan(mode, mode === "custom" ? path : undefined, includeMemoryScan, includeDriverAudit);
      startingScan.current = false;
      if (id !== "started" && !finishedScanIds.current.has(id)) activeScanId.current = id;
      if (cancelPending.current) void cancelScan().catch(() => {});
    } catch (err) {
      startingScan.current = false;
      setCancelling(false);
      setIsScanning(false);
      setActiveScheduleRunId(null);
      setErrorMessage(String(err));
    }
  };

  const handleStartScan = async () => {
    await launchScan(scanMode, customPath);
  };

  const handleCancelScan = async () => {
    setCancelling(true);
    if (startingScan.current) {
      cancelPending.current = true;
      return;
    }
    try {
      const ok = await cancelScan();
      if (!ok && !activeScanId.current) {
        setIsScanning(false);
        setCancelling(false);
      }
    } catch (err) {
      setCancelling(false);
      setErrorMessage(String(err));
    }
  };

  const handleSelectScan = (scan: ScanRecord) => {
    setSelectedScanId(scan.id);
    setView("threats");
  };

  const handleQuarantine = async (det: Detection) => {
    const label = det.classification.family
      ? `${det.classification.kind} (${det.classification.family})`
      : det.classification.kind;
    // Quarantining a detection inside an archive quarantines the whole outer archive
    const targetPath = det.archive_path ?? det.file_path;
    await quarantineThreat({
      filePath: targetPath,
      classificationLabel: label,
      severity: det.severity,
      description: det.description,
    });
    await refreshPersistence();
  };

  const handleQuarantineFamily = async (det: Detection, relatedPaths: string[]) => {
    const label = det.classification.family
      ? `${det.classification.kind} (${det.classification.family})`
      : det.classification.kind;
    await quarantineFamily({
      filePath: det.archive_path ?? det.file_path,
      classificationLabel: label,
      severity: det.severity,
      description: det.description,
      relatedPaths,
    });
    await refreshPersistence();
  };

  const handleRestoreFamily = async (familyGroupId: string) => {
    const res = await restoreFamily(familyGroupId);
    await refreshPersistence();
    return res.restored.length;
  };

  const handleRestore = async (id: string) => {
    await restoreQuarantined(id);
    await refreshPersistence();
  };

  const handleKeepSafeBaseline = async (allowlistId: string) => {
    await keepSafeUpdateBaseline(allowlistId);
    await refreshPersistence();
  };

  const handleRemoveFromSafeList = async (allowlistId: string) => {
    await removeAllowlist(allowlistId);
    await refreshPersistence();
  };

  const handleMarkSafe = async (det: Detection) => {
    await markSafe({
      sha256: det.sha256,
      path: det.file_path,
      fileName: det.file_name,
      reason: "Marked safe by user",
    });
    await refreshPersistence();
  };

  const handleCreateSchedule = async (params: {
    name: string;
    frequency: ScheduleFrequency;
    time_hhmm: string;
    day_of_week: number | null;
    day_of_month: number | null;
    scan_mode: ScanMode;
    custom_path: string | null;
    launch_at_scheduled_time: boolean;
  }) => {
    await createSchedule(params);
    await refreshPersistence();
  };

  const handleToggleScheduleTask = async (id: string, enable: boolean) => {
    await toggleScheduleTask(id, enable);
    await refreshPersistence();
  };

  const handleDeleteSchedule = async (id: string) => {
    await deleteSchedule(id);
    await refreshPersistence();
  };

  const handleRunScheduleNow = async (s: ScanSchedule) => {
    setDueSchedules((prev) => prev.filter((d) => d.id !== s.id));
    setView("dashboard");
    const m = (s.scan_mode === "quick" || s.scan_mode === "full" || s.scan_mode === "custom"
      ? s.scan_mode
      : "quick") as ScanMode;
    setScanMode(m);
    if (s.custom_path) setCustomPath(s.custom_path);
    await launchScan(m, s.custom_path ?? undefined, s.id);
  };


  const handleStopAndQuarantine = async (det: Detection) => {
    const label =
      det.classification.kind === "malicious"
        ? "Malicious"
        : det.classification.kind === "cheat_loader"
          ? "Cheat Loader"
          : "Obfuscated / Packed";
    const res = await stopAndQuarantine({
      filePath: det.file_path,
      classificationLabel: label,
      severity: det.severity,
      description: det.description,
    });
    if (res.quarantined_entry) {
      await refreshPersistence();
    }
    return res;
  };

  const handleScheduleRebootQuarantine = async (det: Detection) => {
    const label =
      det.classification.kind === "malicious"
        ? "Malicious"
        : det.classification.kind === "cheat_loader"
          ? "Cheat Loader"
          : "Obfuscated / Packed";
    const entry = await scheduleQuarantineOnReboot({
      filePath: det.file_path,
      classificationLabel: label,
      severity: det.severity,
      description: det.description,
    });
    await refreshPersistence();
    return entry;
  };

  const handleCancelPendingReboot = async (id: string) => {
    await cancelPendingRebootQuarantine(id);
    await refreshPersistence();
  };

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand">
          <VigilLogo size={36} />
          <div>
            <div className="brand-name">Vigil</div>
            <div className="brand-tagline">On-Demand &amp; Sentry</div>
          </div>
        </div>

        <nav className="nav-list">
          <button
            className={view === "dashboard" ? "nav-item active" : "nav-item"}
            onClick={() => setView("dashboard")}
          >
            <LayoutDashboard size={17} />
            <span>Dashboard</span>
          </button>

          <button
            className={view === "threats" ? "nav-item active" : "nav-item"}
            onClick={() => setView("threats")}
          >
            <ShieldAlert size={17} />
            <span>Threats</span>
            {activeThreatsCount > 0 && <span className="nav-badge">{activeThreatsCount}</span>}
          </button>

          <button
            className={
              "nav-item nav-sentry " + (sentryOn ? "sentry-on" : "sentry-off") + (view === "watch" ? " active" : "")
            }
            onClick={() => setView("watch")}
            title={sentryOn ? "Sentry is on" : "Sentry is off"}
            data-sentry={sentryOn ? "on" : "off"}
          >
            <span className="nav-sentry-bg" aria-hidden="true" />
            <SentryEye active={sentryOn} size={18} />
            <span>Sentry</span>
            <span className="nav-sentry-state" aria-hidden="true" />
          </button>

          <button
            className={view === "classification" ? "nav-item active" : "nav-item"}
            onClick={() => setView("classification")}
          >
            <Layers size={17} />
            <span>Classification</span>
          </button>

          <button
            className={view === "scheduling" ? "nav-item active" : "nav-item"}
            onClick={() => setView("scheduling")}
          >
            <CalendarClock size={17} />
            <span>Scheduling</span>
            {dueSchedules.length > 0 && <span className="nav-badge">{dueSchedules.length}</span>}
          </button>

          <button
            className={view === "reports" ? "nav-item active" : "nav-item"}
            onClick={() => setView("reports")}
          >
            <FileBarChart2 size={17} />
            <span>Reports</span>
          </button>
        </nav>

        <div className="sidebar-footer">
          <button
            className={view === "help" ? "nav-item settings-btn help-btn active" : "nav-item settings-btn help-btn"}
            onClick={() => openHelp(null)}
          >
            <HelpCircle size={17} />
            <span>Help</span>
          </button>
          <button className="nav-item settings-btn" onClick={() => setSettingsOpen(true)}>
            <Settings size={17} />
            <span>Settings</span>
          </button>

          <div className={sentryOn && !sentryPaused ? "scope-card scope-card-sentry" : "scope-card"}>
            <div className="scope-title">
              {sentryOn
                ? sentryPaused
                  ? "Sentry Paused"
                  : "Sentry Active · Observe Only"
                : "Sentry off — zero background footprint"}
            </div>
            <ul>
              <li>
                {sentryOn && !sentryPaused
                  ? "Sentry active: observes, never blocks"
                  : sentryOn
                  ? "Optional Sentry: observes, never blocks"
                  : "On-demand scans only"}
              </li>
              <li>No kernel driver or service</li>
              <li>No install/download blocking</li>
              <li>Nothing deleted automatically</li>
            </ul>
          </div>
        </div>
      </aside>

      <main className="main-content">
        <TamperBanner status={startupIntegrity} />
        <AdminModePrompt />
        <div className="view-anim" key={view}>
        {view === "dashboard" && rootkitAssessment?.should_show_guidance && (
          <OfflineScanCard assessment={rootkitAssessment} />
        )}

        {view === "dashboard" && (
          <DashboardView
            scanMode={scanMode}
            setScanMode={setScanMode}
            includeMemoryScan={includeMemoryScan}
            setIncludeMemoryScan={setIncludeMemoryScan}
            includeDriverAudit={includeDriverAudit}
            setIncludeDriverAudit={setIncludeDriverAudit}
            customPath={customPath}
            setCustomPath={setCustomPath}
            onPickFolder={handlePickFolder}
            onStartScan={handleStartScan}
            onCancelScan={handleCancelScan}
            isScanning={isScanning}
            cancelling={cancelling}
            history={history}
            selectedScanId={selectedScanId}
            onSelectScan={handleSelectScan}
            defaultTargets={defaultTargets}
            errorMessage={errorMessage}
            startupItems={startupItems}
            startupLoading={startupLoading}
            onRefreshStartup={() => void refreshStartup(true)}
            dueSchedules={dueSchedules}
            onRunDueSchedule={handleRunScheduleNow}
            onDismissDue={(id) => setDueSchedules((prev) => prev.filter((d) => d.id !== id))}
            sentryEnabled={sentryOn}
            sentryPaused={sentryPaused}
          />
        )}

        {(initialLoading && view !== "dashboard" && view !== "watch") || (needsDetail && (view === "threats" || view === "classification")) ? (
          <ViewSkeleton title={VIEW_TITLES[view]} />
        ) : (
        <>
        {view === "threats" && (
          <ThreatsView
            activeScan={activeScan}
            quarantinedItems={quarantinedItems}
            onQuarantine={handleQuarantine}
            onRestore={handleRestore}
            onMarkSafe={handleMarkSafe}
            onKeepSafeBaseline={handleKeepSafeBaseline}
            onRemoveFromSafeList={handleRemoveFromSafeList}
            onInspectResources={setDrawerDetection}
            onQuarantineFamily={handleQuarantineFamily}
            onRestoreFamily={handleRestoreFamily}
            pendingRebootItems={pendingRebootItems}
            onStopAndQuarantine={handleStopAndQuarantine}
            onScheduleRebootQuarantine={handleScheduleRebootQuarantine}
            onCancelPendingReboot={handleCancelPendingReboot}
            onDeleted={refreshPersistence}
            onOpenHelp={openHelp}
          />
        )}

        {view === "watch" && (
          <WatchView
            onOpenHelp={openHelp}
            onChanged={() => void refreshPersistence()}
            onWatchToast={(t) => setActiveToast(t)}
          />
        )}

        {view === "classification" && (
          <ClassificationView
            activeScan={activeScan}
            onInspectResources={setDrawerDetection}
          />
        )}

        {view === "scheduling" && (
          <SchedulingView
            schedules={schedules}
            isScanning={isScanning}
            onCreateSchedule={handleCreateSchedule}
            onToggleTask={handleToggleScheduleTask}
            onDeleteSchedule={handleDeleteSchedule}
            onRunNow={handleRunScheduleNow}
          />
        )}

        {view === "reports" && (
          <ReportsView history={history} onInspectScan={handleSelectScan} />
        )}

        {view === "help" && <HelpView target={helpTarget} targetNonce={helpNonce} />}
        </>
        )}
        </div>
      </main>

      <ResourceAccessDrawer
        detection={drawerDetection}
        onClose={() => setDrawerDetection(null)}
      />

      <SettingsDrawer
        open={settingsOpen}
        onClose={() => setSettingsOpen(false)}
        onChanged={() => void refreshPersistence()}
        onOpenWatch={() => setView("watch")}
        onOpenHelp={openHelp}
      />

      <ToastHost
        toast={activeToast}
        onOpenThreat={() => {
          setSettingsOpen(false);
          setView("threats");
          setActiveToast(null);
        }}
        onRestore={async (id) => {
          await handleRestore(id);
          setActiveToast(null);
        }}
        onDismiss={() => setActiveToast(null)}
      />
    </div>
  );
}

export default App;
