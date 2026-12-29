import { useState } from "react";
import { CalendarClock, Plus, Trash2, Play, ShieldCheck, CheckCircle2 } from "lucide-react";
import type { ScanMode, ScanSchedule, ScheduleFrequency } from "../types";

interface SchedulingViewProps {
  schedules: ScanSchedule[];
  isScanning: boolean;
  onCreateSchedule: (params: {
    name: string;
    frequency: ScheduleFrequency;
    time_hhmm: string;
    day_of_week: number | null;
    day_of_month: number | null;
    scan_mode: ScanMode;
    custom_path: string | null;
    launch_at_scheduled_time: boolean;
  }) => Promise<void>;
  onToggleTask: (id: string, enable: boolean) => Promise<void>;
  onDeleteSchedule: (id: string) => Promise<void>;
  onRunNow: (schedule: ScanSchedule) => Promise<void>;
}

const WEEKDAYS = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"];

function formatDate(iso: string | null): string {
  if (!iso) return "Never";
  try {
    return new Date(iso).toLocaleString();
  } catch {
    return iso;
  }
}

export function SchedulingView({
  schedules,
  isScanning,
  onCreateSchedule,
  onToggleTask,
  onDeleteSchedule,
  onRunNow,
}: SchedulingViewProps) {
  const [name, setName] = useState("Weekly Quick Scan");
  const [frequency, setFrequency] = useState<ScheduleFrequency>("weekly");
  const [timeHhmm, setTimeHhmm] = useState("09:00");
  const [dayOfWeek, setDayOfWeek] = useState(1);
  const [dayOfMonth, setDayOfMonth] = useState(1);
  const [scanMode, setScanMode] = useState<ScanMode>("quick");
  const [customPath, setCustomPath] = useState("");
  const [launchTask, setLaunchTask] = useState(false);
  const [busy, setBusy] = useState(false);
  const [feedback, setFeedback] = useState<string | null>(null);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!name.trim()) return;
    setBusy(true);
    setFeedback(null);
    try {
      await onCreateSchedule({
        name: name.trim(),
        frequency,
        time_hhmm: timeHhmm,
        day_of_week: frequency === "weekly" ? dayOfWeek : null,
        day_of_month: frequency === "monthly" ? dayOfMonth : null,
        scan_mode: scanMode,
        custom_path: scanMode === "custom" ? customPath.trim() || null : null,
        launch_at_scheduled_time: launchTask,
      });
      setFeedback(`Saved schedule "${name.trim()}".`);
    } catch (err) {
      setFeedback(`Could not create schedule: ${String(err)}`);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="view-stack">
      <div className="view-header">
        <div>
          <h1 className="view-title">Scheduling</h1>
          <p className="view-subtitle">
            Plan recurring scans without any background daemon or Windows service.
          </p>
        </div>
      </div>

      <div className="policy-banner">
        <ShieldCheck size={16} />
        <span>
          <strong>Zero background service:</strong> By default Vigil checks due schedules when you
          open the app and asks for confirmation. Enable the opt-in toggle to register a visible
          user-mode Windows Task Scheduler entry launching <code>Vigil.exe --scheduled-scan &lt;id&gt;</code>.
        </span>
      </div>

      {feedback && (
        <div className="info-banner notice-anim">
          <CheckCircle2 size={15} />
          <span>{feedback}</span>
        </div>
      )}

      <section className="card">
        <div className="card-header">
          <h2>New Schedule</h2>
        </div>
        <form className="schedule-form" onSubmit={handleSubmit}>
          <div className="form-grid">
            <div className="form-group">
              <label className="form-label">Name</label>
              <input
                className="path-input"
                value={name}
                onChange={(e) => setName(e.target.value)}
                required
              />
            </div>

            <div className="form-group">
              <label className="form-label">Frequency</label>
              <select
                className="path-input"
                value={frequency}
                onChange={(e) => setFrequency(e.target.value as ScheduleFrequency)}
              >
                <option value="daily">Daily</option>
                <option value="weekly">Weekly</option>
                <option value="monthly">Monthly</option>
              </select>
            </div>

            <div className="form-group">
              <label className="form-label">Time (24h)</label>
              <input
                type="time"
                className="path-input"
                value={timeHhmm}
                onChange={(e) => setTimeHhmm(e.target.value)}
                required
              />
            </div>

            {frequency === "weekly" && (
              <div className="form-group">
                <label className="form-label">Day of Week</label>
                <select
                  className="path-input"
                  value={dayOfWeek}
                  onChange={(e) => setDayOfWeek(Number(e.target.value))}
                >
                  {WEEKDAYS.map((d, i) => (
                    <option key={d} value={i}>
                      {d}
                    </option>
                  ))}
                </select>
              </div>
            )}

            {frequency === "monthly" && (
              <div className="form-group">
                <label className="form-label">Day of Month (1–28)</label>
                <input
                  type="number"
                  min={1}
                  max={28}
                  className="path-input"
                  value={dayOfMonth}
                  onChange={(e) => setDayOfMonth(Number(e.target.value))}
                />
              </div>
            )}

            <div className="form-group">
              <label className="form-label">Scan Mode</label>
              <select
                className="path-input"
                value={scanMode}
                onChange={(e) => setScanMode(e.target.value as ScanMode)}
              >
                <option value="quick">Quick Scan</option>
                <option value="full">Full System Scan</option>
                <option value="custom">Custom Folder</option>
              </select>
            </div>
          </div>

          {scanMode === "custom" && (
            <div className="form-group">
              <label className="form-label">Custom Folder Path</label>
              <input
                className="path-input"
                placeholder="C:\Users\April\Downloads"
                value={customPath}
                onChange={(e) => setCustomPath(e.target.value)}
              />
            </div>
          )}

          <label className="checkbox-row">
            <input
              type="checkbox"
              checked={launchTask}
              onChange={(e) => setLaunchTask(e.target.checked)}
            />
            <span>
              Launch Vigil at the scheduled time (opt-in user-mode Windows Task Scheduler task via{" "}
              <code>schtasks</code>)
            </span>
          </label>

          <div>
            <button type="submit" className="btn btn-primary" disabled={busy}>
              <Plus size={15} />
              <span>{busy ? "Saving…" : "Create Schedule"}</span>
            </button>
          </div>
        </form>
      </section>

      <section className="card">
        <div className="card-header">
          <h2>Saved Schedules ({schedules.length})</h2>
        </div>

        {schedules.length === 0 ? (
          <div className="empty-state">No scan schedules created yet.</div>
        ) : (
          <div className="threat-list">
            {schedules.map((s) => (
              <div key={s.id} className="resource-card">
                <div className="threat-top">
                  <div className="threat-badges">
                    <CalendarClock size={16} className="accent-cyan" />
                    <strong>{s.name}</strong>
                    <span className="badge badge-low">
                      {s.frequency.toUpperCase()} · {s.time_hhmm}
                    </span>
                    <span className="badge badge-class-cheat_loader">
                      {String(s.scan_mode).toUpperCase()}
                    </span>
                    {s.task_registered && (
                      <span className="badge badge-clean">Task Scheduler: {s.task_name}</span>
                    )}
                  </div>
                  <div className="threat-actions">
                    <button
                      className="btn btn-secondary btn-sm"
                      disabled={isScanning}
                      onClick={() => onRunNow(s)}
                    >
                      <Play size={13} />
                      <span>Run Now</span>
                    </button>
                    <button
                      className="btn btn-secondary btn-sm"
                      onClick={() => onToggleTask(s.id, !s.launch_at_scheduled_time)}
                    >
                      {s.launch_at_scheduled_time ? "Remove OS Task" : "Enable OS Task"}
                    </button>
                    <button
                      className="btn btn-danger btn-sm"
                      onClick={() => onDeleteSchedule(s.id)}
                    >
                      <Trash2 size={13} />
                    </button>
                  </div>
                </div>

                <div className="meta-secondary" style={{ marginTop: 6 }}>
                  <span>Next run: {formatDate(s.next_run_at)}</span>
                  <span>Last run: {formatDate(s.last_run_at)}</span>
                  {s.last_result && <span>Last result: {s.last_result}</span>}
                </div>
              </div>
            ))}
          </div>
        )}
      </section>
    </div>
  );
}
