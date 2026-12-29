import { useMemo, useState } from "react";
import { ChevronDown, GitBranch, Users, Archive } from "lucide-react";
import { Collapse } from "../motion";
import type { Detection, LineageEdge, LineageGraph, LineageNode, QuarantineEntry } from "../types";

interface FamilyTreeProps {
  detection: Detection;
  allDetections: Detection[];
  quarantinedItems: QuarantineEntry[];
  onJumpToDetection: (detectionId: string) => void;
  onQuarantineFamily: (detection: Detection, relatedPaths: string[]) => Promise<void>;
}

function normPath(p?: string | null): string {
  return (p ?? "").replace(/\//g, "\\").toLowerCase();
}

function relationLabel(rel: string): string {
  switch (rel) {
    case "spawned":
      return "spawned";
    case "dropped":
      return "dropped";
    case "copied_self":
      return "copy of itself";
    case "persists_via":
      return "persists via";
    case "embedded":
      return "contains";
    default:
      return rel;
  }
}

function sourceLabel(src: string): string {
  switch (src) {
    case "static":
      return "Static";
    case "snapshot":
      return "Process snapshot";
    case "etw":
      return "Sentry (ETW)";
    default:
      return src;
  }
}

export function lineageHasContent(g?: LineageGraph | null): boolean {
  if (!g) return false;
  return g.edges.length > 0 || g.dropper_indicators.length > 0;
}

interface Row {
  node: LineageNode;
  edge: LineageEdge | null;
  depth: number;
  incoming?: boolean;
}

/** Files that can be quarantined together with the detection: dropped files and copies. */
export function familyCandidates(det: Detection): { path: string; label: string; kind: string }[] {
  const g = det.lineage;
  if (!g) return [];
  const out: { path: string; label: string; kind: string }[] = [];
  const seen = new Set<string>();
  for (const e of g.edges) {
    let targetId: string | null = null;
    let kind = "";
    if (e.relation === "dropped" && e.from === g.self_id) {
      targetId = e.to;
      kind = "Dropped";
    } else if (e.relation === "copied_self") {
      targetId = e.from === g.self_id ? e.to : e.from;
      kind = "Copy";
    }
    if (!targetId) continue;
    const n = g.nodes.find((x) => x.id === targetId);
    if (!n || n.kind !== "file" || !n.path) continue;
    const key = normPath(n.path);
    if (seen.has(key) || key === normPath(det.file_path)) continue;
    seen.add(key);
    out.push({ path: n.path, label: n.label, kind });
  }
  return out;
}

export function FamilyTree({
  detection,
  allDetections,
  quarantinedItems,
  onJumpToDetection,
  onQuarantineFamily,
}: FamilyTreeProps) {
  const g = detection.lineage;
  const [open, setOpen] = useState(false);
  const [familyOpen, setFamilyOpen] = useState(false);
  const candidates = useMemo(() => familyCandidates(detection), [detection]);
  const [selected, setSelected] = useState<Record<string, boolean>>({});
  const [busy, setBusy] = useState(false);

  if (!g || !lineageHasContent(g)) return null;

  const vaultPaths = new Map(quarantinedItems.map((q) => [normPath(q.original_path), q]));
  const isQuarantined = (n: LineageNode) =>
    n.kind === "file" && !!n.path && vaultPaths.has(normPath(n.path));

  const nodeById = (id: string) => g.nodes.find((n) => n.id === id);
  const selfId = g.self_id;

  const rows: Row[] = [];
  const parents = g.edges.filter(
    (e) => e.to === selfId && (e.relation === "spawned" || e.relation === "dropped")
  );
  for (const e of parents) {
    const n = nodeById(e.from);
    if (n) rows.push({ node: n, edge: e, depth: 0, incoming: true });
  }
  const selfNode = nodeById(selfId);
  if (selfNode) rows.push({ node: selfNode, edge: null, depth: parents.length ? 1 : 0 });
  const baseDepth = parents.length ? 2 : 1;

  const childrenOf = (id: string) =>
    g.edges.filter((e) => e.from === id && e.to !== id && e.to !== selfId);

  const visited = new Set<string>([selfId]);
  const walk = (id: string, depth: number) => {
    if (depth > 5) return;
    for (const e of childrenOf(id)) {
      if (visited.has(e.to)) continue;
      visited.add(e.to);
      const n = nodeById(e.to);
      if (!n) continue;
      rows.push({ node: n, edge: e, depth });
      if (n.kind === "process" || e.relation === "dropped") walk(e.to, depth + 1);
    }
  };
  walk(selfId, baseDepth);
  for (const e of g.edges.filter((e) => e.relation === "copied_self" && e.to === selfId)) {
    if (visited.has(e.from)) continue;
    visited.add(e.from);
    const n = nodeById(e.from);
    if (n) rows.push({ node: n, edge: e, depth: baseDepth });
  }

  const detectionForNode = (n: LineageNode): Detection | undefined => {
    if (n.detection_id && n.detection_id !== detection.id) {
      const d = allDetections.find((x) => x.id === n.detection_id);
      if (d) return d;
    }
    if (n.path && n.kind !== "embedded" && n.kind !== "persistence") {
      return allDetections.find(
        (x) => x.id !== detection.id && normPath(x.file_path) === normPath(n.path)
      );
    }
    return undefined;
  };

  const availableCandidates = candidates.filter((c) => !vaultPaths.has(normPath(c.path)));
  const selfQuarantined =
    detection.quarantined || vaultPaths.has(normPath(detection.archive_path ?? detection.file_path));
  const selectedPaths = availableCandidates.filter((c) => selected[c.path] ?? true).map((c) => c.path);

  const openFamily = () => {
    const init: Record<string, boolean> = {};
    for (const c of availableCandidates) init[c.path] = true;
    setSelected(init);
    setFamilyOpen((o) => !o);
  };

  const confirmFamily = async () => {
    setBusy(true);
    try {
      await onQuarantineFamily(detection, selectedPaths);
      setFamilyOpen(false);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="family-tree">
      <div className="family-head">
        <button className="family-toggle" onClick={() => setOpen((o) => !o)} aria-expanded={open}>
          <GitBranch size={14} />
          <span>Family Tree</span>
          {g.spawned_count > 0 && <span className="badge badge-high">Spawned {g.spawned_count}</span>}
          {g.dropped_count > 0 && <span className="badge badge-high">Dropped {g.dropped_count}</span>}
          {g.copies_count > 0 && <span className="badge badge-medium">Copies {g.copies_count}</span>}
          {g.embedded_count > 0 && <span className="badge badge-medium">Embedded {g.embedded_count}</span>}
          {g.likely_dropped_by_count > 0 && <span className="badge badge-low">Likely dropped</span>}
          <ChevronDown size={14} className={open ? "chev chev-open" : "chev"} />
        </button>
        {candidates.length > 0 && (
          <button
            className="btn btn-secondary btn-sm"
            onClick={openFamily}
            disabled={selfQuarantined && availableCandidates.length === 0}
            title="Quarantine this detection together with selected dropped files and copies (reversible)"
          >
            <Users size={13} />
            <span>Quarantine family</span>
          </button>
        )}
      </div>

      <Collapse open={familyOpen}>
        <div className="family-panel">
          <div className="family-panel-title">Quarantine family — choose what goes to the vault</div>
          <label className="checkbox-row family-check">
            <input type="checkbox" checked disabled />
            <span>
              <strong>{detection.file_name}</strong> (this detection){selfQuarantined ? " · already quarantined" : ""}
            </span>
          </label>
          {availableCandidates.map((c) => (
            <label key={c.path} className="checkbox-row family-check">
              <input
                type="checkbox"
                checked={selected[c.path] ?? true}
                onChange={(e) => setSelected((prev) => ({ ...prev, [c.path]: e.target.checked }))}
              />
              <span>
                <span className="badge badge-low" style={{ marginRight: 6 }}>{c.kind}</span>
                <span className="mono-inline">{c.path}</span>
              </span>
            </label>
          ))}
          {availableCandidates.length === 0 && (
            <div className="empty-inline">All related files are already in the Quarantine Vault.</div>
          )}
          <div className="family-note">
            Moves the selected files into the reversible Quarantine Vault. Nothing is deleted, and the family can be restored together from the Quarantine tab.
          </div>
          <div className="modal-actions">
            <button className="btn btn-secondary btn-sm" onClick={() => setFamilyOpen(false)}>
              Cancel
            </button>
            <button
              className="btn btn-danger btn-sm"
              disabled={busy || (selfQuarantined && selectedPaths.length === 0)}
              onClick={confirmFamily}
            >
              <Archive size={13} />
              <span>{busy ? "Quarantining…" : "Quarantine " + (selectedPaths.length + (selfQuarantined ? 0 : 1)) + " file(s)"}</span>
            </button>
          </div>
        </div>
      </Collapse>

      <Collapse open={open}>
        <div className="family-panel">
          <div className="family-summary">{g.summary}</div>
          <div className="family-rows">
            {rows.map((r, i) => {
              const jump = r.node.role === "self" ? undefined : detectionForNode(r.node);
              const q = isQuarantined(r.node);
              return (
                <div
                  key={r.node.id + "-" + i}
                  className={"family-row list-in" + (r.node.role === "self" ? " is-self" : "")}
                  style={{ paddingLeft: 8 + r.depth * 18 }}
                >
                  <span className="family-branch">{r.depth > 0 ? "└" : ""}</span>
                  <span className={"family-kind family-kind-" + r.node.kind}>{r.node.kind}</span>
                  {jump ? (
                    <button className="family-link" onClick={() => onJumpToDetection(jump.id)} title="Jump to this detection">
                      {r.node.label}
                    </button>
                  ) : (
                    <span className="family-label">{r.node.label}</span>
                  )}
                  {r.node.role === "self" && <span className="badge badge-low">this file</span>}
                  {r.incoming && r.edge && (
                    <span className="badge badge-low">
                      {r.edge.relation === "dropped" ? "likely dropped by" : "started by"}
                    </span>
                  )}
                  {!r.incoming && r.edge && (
                    <span className="family-rel">
                      {relationLabel(r.edge.relation)} · {r.edge.confidence}%
                    </span>
                  )}
                  {r.edge && <span className="family-src">{sourceLabel(r.edge.source)}</span>}
                  {q && <span className="badge badge-quarantined">Quarantined</span>}
                  {r.edge && (
                    <span className="family-reason" title={r.edge.reason}>
                      {r.edge.reason}
                    </span>
                  )}
                </div>
              );
            })}
          </div>
          {g.dropper_indicators.length > 0 && (
            <div className="family-indicators">
              <span className="meta-label">Can deploy:</span> {g.dropper_indicators.join(" · ")}
            </div>
          )}
        </div>
      </Collapse>
    </div>
  );
}
