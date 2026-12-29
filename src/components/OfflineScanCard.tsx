import { useState } from "react";
import { createPortal } from "react-dom";
import { ShieldAlert, Power, ChevronDown, ExternalLink } from "lucide-react";
import { Collapse, DUR, usePresence } from "../motion";
import { runDefenderOfflineScan } from "../api";
import { RescueUsbIcon } from "./VigilIcons";
import type { RootkitAssessment } from "../types";

interface OfflineScanCardProps {
  assessment: RootkitAssessment | null;
}

export function OfflineScanCard({ assessment }: OfflineScanCardProps) {
  const [showSteps, setShowSteps] = useState(false);
  const [confirmOpen, setConfirmOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [feedback, setFeedback] = useState<string | null>(null);
  const confirmPresence = usePresence(confirmOpen, DUR.med);

  if (!assessment || !assessment.should_show_guidance) return null;

  const defenderAvailable = assessment.defender_available !== false;
  const rescueScanners = assessment.rescue_scanners ?? [];

  const handleConfirm = async () => {
    setBusy(true);
    setFeedback(null);
    try {
      const msg = await runDefenderOfflineScan();
      setFeedback(msg);
      setConfirmOpen(false);
    } catch (err) {
      setFeedback(String(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="card offline-scan-card">
      <div className="offline-scan-head">
        <div className="offline-scan-title">
          {defenderAvailable ? (
            <ShieldAlert size={18} className="offline-scan-icon" />
          ) : (
            <RescueUsbIcon size={19} className="offline-scan-icon" />
          )}
          <div>
            <h3>{defenderAvailable ? "Offline Scan Recommended" : "Bootable Rescue Scan Recommended"}</h3>
            <p className="muted-sm">{assessment.summary}</p>
          </div>
        </div>
        {defenderAvailable && (
          <button
            type="button"
            className="btn btn-secondary"
            onClick={() => setConfirmOpen(true)}
          >
            <Power size={14} />
            <span>Run Defender Offline</span>
          </button>
        )}
      </div>

      <div className="offline-indicators">
        {assessment.indicators.map((ind, i) => (
          <div key={i} className="offline-indicator-row">
            <strong>{ind.summary}</strong>
            <span className="muted-sm">{ind.detail}</span>
          </div>
        ))}
      </div>

      {!defenderAvailable && rescueScanners.length > 0 && (
        <div className="rescue-scanners-grid">
          {rescueScanners.map((sc) => (
            <div key={sc.name} className="rescue-scanner-item">
              <div className="rescue-scanner-top">
                <RescueUsbIcon size={15} />
                <strong>{sc.name}</strong>
              </div>
              <p className="muted-sm" style={{ margin: "4px 0 8px" }}>{sc.note}</p>
              <a
                href={sc.url}
                target="_blank"
                rel="noreferrer"
                className="btn-link"
                style={{ fontSize: 12, display: "inline-flex", alignItems: "center", gap: 4 }}
              >
                <span>Official download page</span>
                <ExternalLink size={12} />
              </a>
            </div>
          ))}
        </div>
      )}

      <button
        type="button"
        className="btn-link offline-steps-toggle"
        onClick={() => setShowSteps((v) => !v)}
      >
        <span>
          {defenderAvailable
            ? "How to run Microsoft Defender Offline manually"
            : "How to boot from a free USB rescue scanner"}
        </span>
        <ChevronDown size={13} className={showSteps ? "chev chev-open" : "chev"} />
      </button>

      <Collapse open={showSteps}>
        <ol className="offline-steps-list">
          {assessment.manual_steps.map((step, idx) => (
            <li key={idx}>{step}</li>
          ))}
        </ol>
      </Collapse>

      {feedback && <div className="offline-feedback">{feedback}</div>}

      {confirmPresence.mounted && createPortal(
        <div
          className={`modal-backdrop ${confirmPresence.shown ? "is-open" : ""}`}
          onClick={() => !busy && setConfirmOpen(false)}
        >
          <div className="modal-card" onClick={(e) => e.stopPropagation()}>
            <h3>Restart into Microsoft Defender Offline?</h3>
            <p>
              This runs <code>Start-MpWDOScan</code> and will <strong>restart your PC</strong>{" "}
              immediately into Microsoft Defender Offline before Windows loads. Save any open work
              before continuing.
            </p>
            <div className="modal-actions">
              <button
                type="button"
                className="btn btn-secondary"
                disabled={busy}
                onClick={() => setConfirmOpen(false)}
              >
                Cancel
              </button>
              <button
                type="button"
                className="btn btn-danger"
                disabled={busy}
                onClick={() => void handleConfirm()}
              >
                {busy ? "Scheduling…" : "Restart & Run Offline Scan"}
              </button>
            </div>
          </div>
        </div>,
        document.body
      )}
    </div>
  );
}
