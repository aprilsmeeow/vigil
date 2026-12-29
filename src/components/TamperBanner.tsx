import { useState } from "react";
import { ShieldAlert, AlertTriangle, X } from "lucide-react";
import type { StartupIntegrityStatus } from "../types";

interface TamperBannerProps {
  status: StartupIntegrityStatus | null;
}

export function TamperBanner({ status }: TamperBannerProps) {
  const [dismissed, setDismissed] = useState(false);
  if (!status || dismissed) return null;

  const hasTamper = !status.integrity_ok && status.tamper_findings.length > 0;
  const hasShutdown = status.unexpected_shutdown;
  const hasDefender = Boolean(status.defender?.disabled_warning);

  if (!hasTamper && !hasShutdown && !hasDefender) return null;

  return (
    <div className={hasTamper ? "tamper-banner tamper-banner-critical" : "tamper-banner"}>
      <div className="tamper-banner-icon">
        {hasTamper ? <ShieldAlert size={18} /> : <AlertTriangle size={18} />}
      </div>
      <div className="tamper-banner-body">
        {hasTamper && (
          <div className="tamper-line">
            <strong>Tamper alert:</strong> One or more Vigil files changed since installation.{" "}
            <span className="mono-inline">
              {status.tamper_findings.map((f) => `${f.file} (${f.detail})`).join(" · ")}
            </span>
          </div>
        )}
        {hasShutdown && (
          <div className="tamper-line">
            <strong>Unexpected shutdown:</strong>{" "}
            {status.unexpected_shutdown_message ??
              "Vigil was closed unexpectedly last time — something may have killed it."}
          </div>
        )}
        {hasDefender && (
          <div className="tamper-line">
            <strong>Windows Security note:</strong> {status.defender.disabled_warning}
          </div>
        )}
      </div>
      <button
        type="button"
        className="btn-icon tamper-dismiss"
        onClick={() => setDismissed(true)}
        aria-label="Dismiss alert"
        title="Dismiss"
      >
        <X size={15} />
      </button>
    </div>
  );
}
