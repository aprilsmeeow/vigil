import { useEffect, useState } from "react";
import { Shield, ShieldAlert, X } from "lucide-react";
import { dismissAdminRefresh, getAdminMode, peekCached, setAdminMode } from "../api";
import { usePresence } from "../motion";
import type { AdminModeStatus } from "../types";
import { HelpLink, type HelpSectionId } from "./HelpView";

const LABEL = {
  off: { text: "Off", cls: "badge badge-quarantined" },
  on: { text: "On", cls: "badge badge-clean" },
  needs_refresh: { text: "Needs refresh", cls: "badge badge-medium" },
};

function useAdminToggle(onDone: () => void) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const apply = async (on: boolean) => {
    setBusy(true);
    setError(null);
    try {
      if (await setAdminMode(on)) return; // Vigil is restarting.
      onDone();
    } catch (e) {
      setError(String(e));
    }
    setBusy(false);
  };
  return { busy, error, apply };
}

export function AdminModeSetting({ onOpenHelp }: { onOpenHelp?: (section: HelpSectionId) => void }) {
  const [status, setStatus] = useState<AdminModeStatus | null>(() => peekCached<AdminModeStatus>("get_admin_mode") ?? null);
  const load = () => void getAdminMode().then(setStatus).catch(() => {});
  useEffect(load, []);
  const { busy, error, apply } = useAdminToggle(load);
  if (!status?.supported) return null;
  const on = status.state !== "off";
  const label = LABEL[status.state];
  return (
    <div className="admin-mode">
      <div className="admin-mode-row">
        <Shield size={16} className="admin-mode-icon" aria-hidden="true" />
        <div className="admin-mode-text">
          <div className="admin-mode-title">
            Always run as admin (no prompt)
            <span key={status.state} className={label.cls + " pop-in"}>{label.text}</span>
            <HelpLink section="admin" onOpenHelp={onOpenHelp} label="Help: admin mode" />
          </div>
          <p>
            Opens Vigil with admin rights without asking each time. Keeps a protected copy in Program Files so other
            programs can't hijack it.
          </p>
        </div>
        {status.state === "needs_refresh" && (
          <button className="btn btn-secondary btn-sm" disabled={busy} onClick={() => void apply(true)}>
            Refresh
          </button>
        )}
        <button
          className={on ? "switch-btn on" : "switch-btn"}
          role="switch"
          aria-checked={on}
          aria-label="Always run as admin (no prompt)"
          disabled={busy}
          onClick={() => void apply(!on)}
        >
          <span className="switch-knob" />
          <span className="switch-label">{busy ? "…" : on ? "ON" : "OFF"}</span>
        </button>
      </div>
      {error && <div className="admin-mode-error notice-anim">{error}</div>}
    </div>
  );
}

/** One-time refresh prompt after an update, plus errors from a setup relaunch. */
export function AdminModePrompt() {
  const [status, setStatus] = useState<AdminModeStatus | null>(null);
  const [open, setOpen] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const { mounted, shown } = usePresence(open);
  const { busy, error, apply } = useAdminToggle(() => setOpen(false));

  useEffect(() => {
    getAdminMode()
      .then((s) => {
        setStatus(s);
        setNotice(s.error);
        if (s.prompt_refresh) {
          setOpen(true);
          void dismissAdminRefresh().catch(() => {});
        }
      })
      .catch(() => {});
  }, []);

  const outdated = status?.copy_version && status.copy_version !== status.current_version;
  return (
    <>
      {notice && (
        <div className="error-banner admin-mode-notice">
          <ShieldAlert size={16} />
          <span style={{ flex: 1 }}>Admin mode: {notice}</span>
          <button className="icon-btn" aria-label="Dismiss" onClick={() => setNotice(null)}>
            <X size={14} />
          </button>
        </div>
      )}
      {mounted && status && (
        <div className={shown ? "modal-backdrop is-open" : "modal-backdrop"}>
          <div className="modal-card" role="dialog" aria-modal="true" aria-label="Refresh admin mode">
            <h3 className="admin-mode-title">
              <Shield size={16} className="admin-mode-icon" /> Refresh admin mode?
            </h3>
            <p>
              {outdated
                ? `The protected admin copy is version ${status.copy_version}, and this is ${status.current_version}.`
                : "The admin mode startup task is missing."}{" "}
              Refreshing needs one Windows approval. Until then Vigil opens without admin rights. You can also do this
              later in Settings.
            </p>
            {error && <div className="admin-mode-error notice-anim">{error}</div>}
            <div className="modal-actions">
              <button className="btn btn-secondary" disabled={busy} onClick={() => setOpen(false)}>
                Not now
              </button>
              <button className="btn btn-primary" disabled={busy} onClick={() => void apply(true)}>
                {busy ? "Waiting…" : "Refresh"}
              </button>
            </div>
          </div>
        </div>
      )}
    </>
  );
}
