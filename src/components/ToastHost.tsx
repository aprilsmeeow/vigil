import { useRetained, usePresence } from "../motion";
import type { ToastRecord } from "../types";

interface ToastHostProps {
  toast: ToastRecord | null;
  onOpenThreat: () => void;
  onRestore: (id: string) => Promise<void>;
  onDismiss: () => void;
}

/** In-app notice for Sentry findings, with enter/exit animation. */
export function ToastHost({ toast, onOpenThreat, onRestore, onDismiss }: ToastHostProps) {
  const { mounted, shown } = usePresence(toast !== null);
  const current = useRetained(toast);
  if (!mounted || !current) return null;
  return (
    <div className={shown ? "app-toast is-open" : "app-toast"} role="status">
      <div className="app-toast-title">{current.title}</div>
      <div className="app-toast-body">{current.body}</div>
      <div className="app-toast-actions">
        <button className="btn btn-primary" onClick={onOpenThreat}>
          Open Threat
        </button>
        {current.quarantine_id && (
          <button className="btn btn-secondary" onClick={() => void onRestore(current.quarantine_id!)}>
            Restore
          </button>
        )}
        <button className="btn btn-secondary" onClick={onDismiss}>
          Dismiss
        </button>
      </div>
    </div>
  );
}
