import { useEffect, useState } from "react";
import { defenderDisabledNoticeDismissed, dismissDefenderDisabledNotice } from "../api";
import { ShieldAlert, AlertTriangle, Info, X } from "lucide-react";
import type { StartupIntegrityStatus } from "../types";

interface TamperBannerProps {
  status: StartupIntegrityStatus | null;
}

export function TamperBanner({ status }: TamperBannerProps) {
  const [dismissed, setDismissed] = useState(false);
  const [defenderDismissed, setDefenderDismissed] = useState(true);
  useEffect(() => {
    defenderDisabledNoticeDismissed().then(setDefenderDismissed).catch(() => setDefenderDismissed(false));
  }, []);
  if (!status || dismissed) return null;

  const hasTamper = !status.integrity_ok && status.tamper_findings.length > 0;
  const hasShutdown = status.unexpected_shutdown;
  const hasDefenderDisabled = Boolean(status.defender?.disabled_warning) && !defenderDismissed;
  const hasNoDefender = Boolean(
    status.defender && !status.defender.available && status.defender.not_installed_note
  );

  if (!hasTamper && !hasShutdown && !hasDefenderDisabled && !hasNoDefender) return null;

  const isOnlyInfo = !hasTamper && !hasShutdown && !hasDefenderDisabled && hasNoDefender;
  const bannerCls = hasTamper
    ? "tamper-banner tamper-banner-critical"
    : isOnlyInfo
      ? "tamper-banner tamper-banner-info"
      : "tamper-banner";

  return (
    <div className={bannerCls}>
      <div className="tamper-banner-icon">
        {hasTamper ? (
          <ShieldAlert size={18} />
        ) : isOnlyInfo ? (
          <Info size={18} />
        ) : (
          <AlertTriangle size={18} />
        )}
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
        {hasDefenderDisabled && (
          <div className="tamper-line">
            <strong>Windows Security note:</strong> {status.defender.disabled_warning}
          </div>
        )}
        {hasNoDefender && (
          <div className="tamper-line">
            <strong>No real-time antivirus detected:</strong> {status.defender.not_installed_note}
          </div>
        )}
      </div>
      <button
        type="button"
        className="btn-icon tamper-dismiss"
        onClick={() => {
          setDismissed(true);
          if (status.defender?.disabled_warning) {
            setDefenderDismissed(true);
            void dismissDefenderDisabledNotice().catch(() => {});
          }
        }}
        aria-label="Dismiss note"
        title="Dismiss"
      >
        <X size={15} />
      </button>
    </div>
  );
}
