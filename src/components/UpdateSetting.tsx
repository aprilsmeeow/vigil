import { useEffect, useRef, useState } from "react";
import { Download, RefreshCw } from "lucide-react";
import { listen } from "@tauri-apps/api/event";
import {
  cancelUpdateDownload,
  checkForUpdates,
  discardUpdate,
  downloadUpdate,
  getScanStatus,
  installUpdate,
  isTauriRuntime,
  openReleasePage,
} from "../api";
import type { UpdateCheck, UpdateError, UpdateProgress } from "../types";

type Phase = "idle" | "checking" | "checked" | "downloading" | "ready" | "installing";

function asError(e: unknown): UpdateError {
  if (e && typeof e === "object" && "message" in e) return e as UpdateError;
  return { message: String(e), offer_release_page: false, release_url: "", cancelled: false };
}

function mb(n: number): string {
  return (n / (1024 * 1024)).toFixed(1) + " MB";
}

/** Manual update check. Nothing is contacted until the user clicks. */
export function UpdateSetting() {
  const [phase, setPhase] = useState<Phase>("idle");
  const [check, setCheck] = useState<UpdateCheck | null>(null);
  const [error, setError] = useState<UpdateError | null>(null);
  const [progress, setProgress] = useState<UpdateProgress | null>(null);
  const [verifiedBy, setVerifiedBy] = useState<string | null>(null);
  const [scanWarn, setScanWarn] = useState(false);
  const alive = useRef(true);
  const phaseRef = useRef<Phase>("idle");
  phaseRef.current = phase;

  useEffect(() => {
    alive.current = true;
    if (!isTauriRuntime()) return;
    let unlisten: (() => void) | undefined;
    void listen<UpdateProgress>("update-progress", (e) => setProgress(e.payload)).then((u) => {
      if (alive.current) unlisten = u;
      else u();
    });
    return () => {
      alive.current = false;
      unlisten?.();
      // Closing Settings while a download runs cancels it; a verified download that was never
      // installed is removed.
      if (phaseRef.current === "downloading") void cancelUpdateDownload();
      if (phaseRef.current === "ready") void discardUpdate().catch(() => {});
    };
  }, []);

  const runCheck = async () => {
    setPhase("checking");
    setError(null);
    setScanWarn(false);
    try {
      const c = await checkForUpdates();
      setCheck(c);
    } catch (e) {
      setCheck(null);
      setError(asError(e));
    }
    setPhase("checked");
  };

  const runDownload = async () => {
    setPhase("downloading");
    setError(null);
    setProgress(null);
    try {
      const r = await downloadUpdate();
      setVerifiedBy(r.checksum_source);
      setPhase("ready");
      const s = await getScanStatus().catch(() => null);
      if (s?.running) setScanWarn(true);
      else await runInstall();
    } catch (e) {
      const err = asError(e);
      setError(err.cancelled ? null : err);
      setPhase("checked");
    }
  };

  const runInstall = async () => {
    setScanWarn(false);
    setPhase("installing");
    try {
      await installUpdate();
    } catch (e) {
      setError(asError(e));
      setPhase("checked");
    }
  };

  const cancelLater = async () => {
    setScanWarn(false);
    await discardUpdate().catch(() => {});
    setPhase("checked");
  };

  const pct = progress && progress.total > 0 ? Math.min(100, Math.round((progress.downloaded / progress.total) * 100)) : null;
  const newer = check?.update_available ?? false;

  return (
    <div className="admin-mode update-setting">
      <div className="admin-mode-row">
        <Download size={16} className="admin-mode-icon" aria-hidden="true" />
        <div className="admin-mode-text">
          <div className="admin-mode-title">
            Updates
            {check && <span className="update-version">v{check.current_version}</span>}
          </div>
          <p>Checks GitHub for a new release only when you click. Nothing updates in the background.</p>
        </div>
        <button className="btn btn-secondary btn-sm" disabled={phase === "checking" || phase === "downloading" || phase === "installing"} onClick={() => void runCheck()}>
          <RefreshCw size={13} />
          <span>{phase === "checking" ? "Checking…" : "Check for updates"}</span>
        </button>
      </div>

      {phase !== "idle" && phase !== "checking" && check && !error && (
        <div className="update-result notice-anim">
          {!newer ? (
            <span>You're on the latest version.</span>
          ) : (
            <>
              <div className="update-new">Vigil {check.latest_version} is available.</div>
              {check.notes_changes && check.notes_changes.length > 0 ? (
                <ul className="update-changes">
                  {check.notes_changes.map((c, i) => (
                    <li key={i}>{c}</li>
                  ))}
                  {(check.notes_more ?? 0) > 0 && <li className="update-changes-more">+{check.notes_more} more</li>}
                </ul>
              ) : (
                check.notes_excerpt && <p className="update-notes">{check.notes_excerpt}</p>
              )}
              <div className="update-actions">
                {check.checksum_available && phase === "checked" && (
                  <button className="btn btn-primary btn-sm" onClick={() => void runDownload()}>
                    Update now
                  </button>
                )}
                {!check.checksum_available && (
                  <span className="update-warn">This release has no published checksum, so Vigil won't install it automatically.</span>
                )}
                <button className="link-btn" onClick={() => void openReleasePage(check.release_url)}>
                  Release notes
                </button>
              </div>
            </>
          )}
        </div>
      )}

      {phase === "downloading" && (
        <div className="update-result notice-anim">
          <div className="update-progress-row">
            <span>
              {progress?.phase === "verify"
                ? "Checking SHA-256…"
                : progress?.phase === "checksum"
                  ? "Fetching checksum…"
                  : "Downloading" + (progress ? " " + mb(progress.downloaded) + (progress.total ? " of " + mb(progress.total) : "") : "…")}
            </span>
            {pct !== null && progress?.phase === "download" && <span>{pct}%</span>}
            <button className="link-btn" onClick={() => void cancelUpdateDownload()}>
              Cancel
            </button>
          </div>
          <div className="progress-track" role="progressbar" aria-valuenow={pct ?? undefined} aria-valuemin={0} aria-valuemax={100}>
            <div
              className={pct === null || progress?.phase !== "download" ? "progress-fill update-indeterminate" : "progress-fill"}
              style={{ transform: "scaleX(" + (pct !== null && progress?.phase === "download" ? pct / 100 : 1) + ")" }}
            />
          </div>
        </div>
      )}

      {phase === "ready" && scanWarn && (
        <div className="update-result notice-anim">
          <div className="update-new">A scan is running.</div>
          <p className="update-notes">Installing the update closes Vigil and stops the scan. The download is verified{verifiedBy ? " (" + verifiedBy + ")" : ""}.</p>
          <div className="update-actions">
            <button className="btn btn-primary btn-sm" onClick={() => void runInstall()}>
              Stop scan and update
            </button>
            <button className="btn btn-secondary btn-sm" onClick={() => void cancelLater()}>
              Not now
            </button>
          </div>
        </div>
      )}

      {phase === "installing" && (
        <div className="update-result notice-anim">Starting the installer… Vigil will close. Finish the setup, then open Vigil again.</div>
      )}

      {error && (
        <div className="update-result notice-anim">
          <div className="admin-mode-error" style={{ marginTop: 0 }}>{error.message}</div>
          {error.offer_release_page && (
            <button className="link-btn" onClick={() => void openReleasePage(error.release_url)}>
              Open the release page
            </button>
          )}
        </div>
      )}
    </div>
  );
}
