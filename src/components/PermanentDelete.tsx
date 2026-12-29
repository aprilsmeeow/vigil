import { useEffect, useState } from "react";
import { HelpCircle, Trash2 } from "lucide-react";
import { checkDeleteProtection, deletePermanently, deleteQuarantinedPermanently, planPermanentDelete } from "../api";
import { Collapse, DUR, usePresence, useRetained } from "../motion";
import type { DeletePlan, DeleteResult } from "../types";

export type DeleteTarget =
  | { kind: "file"; scanId: string; detectionId: string; name: string; path: string; archive: boolean }
  | { kind: "vault"; id: string; name: string; path: string; family: string[] };

/** Protection reasons for the visible rows, keyed by path. */
export function useDeleteProtection(paths: string[]): Record<string, string> {
  const [map, setMap] = useState<Record<string, string>>({});
  const key = paths.join("\n");
  useEffect(() => {
    if (!key) return;
    let live = true;
    const list = key.split("\n");
    checkDeleteProtection(list)
      .then((res) => {
        if (!live) return;
        const next: Record<string, string> = {};
        res.forEach((r, i) => {
          if (r) next[list[i]] = r;
        });
        setMap(next);
      })
      .catch(() => {});
    return () => {
      live = false;
    };
  }, [key]);
  return map;
}

export function DeleteButton({ blocked, busy, onClick }: { blocked?: string | null; busy?: boolean; onClick: () => void }) {
  const tip = blocked ?? "Erase this file for good. Can't be undone";
  // The wrapper keeps the tooltip working while the button is disabled.
  return (
    <span title={tip} className="delete-wrap">
      <button className="btn btn-delete btn-sm" disabled={!!blocked || busy} onClick={onClick} aria-description={tip}>
        <Trash2 size={14} />
        <span>Delete permanently</span>
      </button>
    </span>
  );
}

export function ActionLegend() {
  const [open, setOpen] = useState(false);
  return (
    <div className="action-legend">
      <button className="link-btn action-legend-toggle" aria-expanded={open} onClick={() => setOpen((o) => !o)}>
        <HelpCircle size={14} /> What do these actions do?
      </button>
      <Collapse open={open}>
        <dl className="action-legend-list">
          <dt>Mark safe</dt>
          <dd>Stop flagging this file at this location and turn on Sentry to watch it. Vigil alerts you if the file changes or behaves suspiciously. Manage it under Sentry &gt; Marked safe.</dd>
          <dt>Quarantine</dt>
          <dd>Move to Vigil's vault, restorable anytime.</dd>
          <dt>Stop &amp; Quarantine</dt>
          <dd>Close the running program first, then quarantine.</dd>
          <dt>Delete permanently</dt>
          <dd>Erase the file for good after you confirm. Can't be undone. Vigil never does this on its own.</dd>
        </dl>
      </Collapse>
    </div>
  );
}

function summary(name: string, r: DeleteResult): string {
  let s = r.scheduled ? `"${name}" will be deleted permanently when Windows restarts.` : `Deleted "${name}" permanently.`;
  if (r.stopped) s += ` Stopped ${r.stopped} running process(es).`;
  if (r.related_deleted.length) s += ` Also deleted ${r.related_deleted.length} related file(s).`;
  if (r.skipped.length) s += ` Skipped: ${r.skipped.join(", ")}.`;
  return s;
}

export function DeleteDialog({ target, onClose, onDone }: { target: DeleteTarget | null; onClose: () => void; onDone: (msg: string) => void }) {
  const { mounted, shown } = usePresence(target !== null, DUR.med);
  const t = useRetained(target);
  const [plan, setPlan] = useState<DeletePlan | null>(null);
  const [family, setFamily] = useState(false);
  const [locked, setLocked] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!target) return;
    setFamily(false);
    setLocked(false);
    setBusy(false);
    setError(null);
    if (target.kind === "vault") {
      setPlan({ path: target.path, blocked_reason: null, running: [], family: target.family });
      return;
    }
    setPlan(null);
    let live = true;
    planPermanentDelete(target.scanId, target.detectionId, target.path)
      .then((p) => live && setPlan(p))
      .catch((e) => live && setError(String(e)));
    return () => {
      live = false;
    };
  }, [target]);

  if (!mounted || !t) return null;
  const close = () => !busy && onClose();
  const confirm = async () => {
    setBusy(true);
    setError(null);
    try {
      const r = t.kind === "vault"
        ? await deleteQuarantinedPermanently(t.id, family)
        : await deletePermanently(t.scanId, t.detectionId, family, locked);
      if (r.locked) setLocked(true);
      else {
        onClose();
        onDone(summary(t.name, r));
      }
    } catch (e) {
      setError(String(e));
    }
    setBusy(false);
  };
  const blocked = plan?.blocked_reason;

  return (
    <div className={shown ? "modal-backdrop is-open" : "modal-backdrop"} onClick={close}>
      <div className="modal-card" role="alertdialog" aria-modal="true" aria-label="Delete permanently" onClick={(e) => e.stopPropagation()}>
        <h3>Delete {t.name} permanently?</h3>
        <div className="mono-path modal-path">{t.path}</div>
        {blocked ? (
          <p>{blocked}</p>
        ) : (
          <>
            <p>
              {t.kind === "vault"
                ? "This erases the file from Vigil's vault."
                : t.archive
                  ? "This erases the whole archive that contains the detected file."
                  : "This erases the file from your PC."}{" "}
              <strong>It can't be undone.</strong>
            </p>
            {!plan && !error && <p>Checking the file…</p>}
            {plan && plan.running.length > 0 && <p>Vigil will close the running program first: {plan.running.join(", ")}.</p>}
            {plan && plan.family.length > 0 && (
              <div>
                <label className="delete-family">
                  <input type="checkbox" checked={family} disabled={busy} onChange={(e) => setFamily(e.target.checked)} />
                  Also delete {plan.family.length} related file{plan.family.length === 1 ? "" : "s"} (dropped files and copies)
                </label>
                {family && (
                  <ul className="delete-family-list">
                    {plan.family.map((f) => <li key={f} className="mono-inline">{f}</li>)}
                  </ul>
                )}
              </div>
            )}
            {locked && <p className="notice-anim">Windows has this file locked. Vigil can have Windows delete it on the next restart. This needs admin rights.</p>}
          </>
        )}
        {error && <div className="admin-mode-error notice-anim">{error}</div>}
        <div className="modal-actions">
          <button className="btn btn-secondary" autoFocus disabled={busy} onClick={close}>Cancel</button>
          {!blocked && (
            <button className="btn btn-delete" disabled={!plan || busy} onClick={() => void confirm()}>
              <Trash2 size={14} />
              <span>{busy ? "Deleting…" : locked ? "Delete on reboot" : "Delete permanently"}</span>
            </button>
          )}
        </div>
      </div>
    </div>
  );
}
