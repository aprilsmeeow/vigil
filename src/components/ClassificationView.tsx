import { Pager, usePaged, orEmpty } from "./Pager";
import { useMemo, useState } from "react";
import { ShieldOff, Crosshair, Package, ShieldCheck, Eye } from "lucide-react";
import type { ClassificationKind, Detection, ScanRecord } from "../types";

interface ClassificationViewProps {
  activeScan: ScanRecord | null;
  onInspectResources: (detection: Detection) => void;
}

const CATEGORIES: {
  kind: ClassificationKind;
  title: string;
  subtitle: string;
  icon: typeof ShieldOff;
}[] = [
  {
    kind: "malicious",
    title: "Malicious",
    subtitle: "Viruses, trojans, credential stealers, droppers, ransomware, and EICAR test signatures.",
    icon: ShieldOff,
  },
  {
    kind: "cheat_loader",
    title: "Cheat Loader",
    subtitle: "DLL injectors, manual mappers, game-memory trainers, and anti-cheat bypass loaders.",
    icon: Crosshair,
  },
  {
    kind: "obfuscated_packed",
    title: "Obfuscated / Packed",
    subtitle: "Themida, WinLicense, VMProtect, UPX, Enigma, or high-entropy packed PE binaries.",
    icon: Package,
  },
];

export function ClassificationView({
  activeScan,
  onInspectResources,
}: ClassificationViewProps) {
  const [filter, setFilter] = useState<ClassificationKind | "all">("all");
  const detections = orEmpty(activeScan?.detections);
  const counts = useMemo(() => {
    const c: Record<ClassificationKind, number> = { malicious: 0, cheat_loader: 0, obfuscated_packed: 0 };
    for (const d of detections) c[d.classification.kind]++;
    return c;
  }, [detections]);
  const filtered = useMemo(
    () => (filter === "all" ? detections : detections.filter((d) => d.classification.kind === filter)),
    [detections, filter]
  );
  const paged = usePaged(filtered, 20, (activeScan?.id ?? "") + filter);

  return (
    <div className="view-stack">
      <div className="view-header">
        <div>
          <h1 className="view-title">Classification</h1>
          <p className="view-subtitle">
            Every detection is labeled with its category, family, confidence level, and matched static indicators.
          </p>
        </div>
      </div>

      <div className="policy-banner">
        <ShieldCheck size={16} />
        <span>
          <strong>Never auto-deleted:</strong> Nothing is ever deleted automatically. Quarantine is reversible, and a file is deleted permanently only when you click Delete permanently in Threats and confirm.
        </span>
      </div>

      {/* 3 Category Filter Cards */}
      <div className="category-grid">
        {CATEGORIES.map(({ kind, title, subtitle, icon: Icon }) => {
          const isSelected = filter === kind;
          return (
            <button
              key={kind}
              className={
                isSelected
                  ? `card category-card category-card-${kind} active`
                  : `card category-card category-card-${kind}`
              }
              onClick={() => setFilter(isSelected ? "all" : kind)}
            >
              <div className="category-card-top">
                <span className={`cat-icon cat-icon-${kind}`}>
                  <Icon size={18} />
                </span>
                <span className="cat-count">{counts[kind]}</span>
              </div>
              <div className="cat-title">{title}</div>
              <p className="cat-sub">{subtitle}</p>
            </button>
          );
        })}
      </div>

      <div className="filter-row">
        <span className="filter-label">
          Showing <strong>{filtered.length}</strong> of {detections.length} detections
          {filter !== "all" ? ` in ${CATEGORIES.find((c) => c.kind === filter)?.title}` : ""}
        </span>
        {filter !== "all" && (
          <button className="btn btn-secondary btn-sm" onClick={() => setFilter("all")}>
            Show All Categories
          </button>
        )}
      </div>

      {filtered.length === 0 ? (
        <div className="card empty-state">
          {detections.length === 0
            ? "No detections in the selected scan. Run a scan from the Dashboard to classify files."
            : "No detections matched this category filter."}
        </div>
      ) : (
        <div className="threat-list">
          <Pager paged={paged} />
          {paged.items.map((det) => (
            <article key={det.id} className="card class-card">
              <div className="threat-top">
                <div className="threat-badges">
                  <span className={`badge badge-class-${det.classification.kind}`}>
                    {CATEGORIES.find((c) => c.kind === det.classification.kind)?.title}
                    {det.classification.family ? ` · ${det.classification.family}` : ""}
                  </span>
                  <span className={`badge badge-${det.severity}`}>
                    {det.severity.toUpperCase()}
                  </span>
                  {det.lineage?.is_dropper && (
                    <span className="badge badge-high" title={det.lineage.summary}>
                      Dropper
                    </span>
                  )}
                  {det.lineage?.is_self_replicating && (
                    <span className="badge badge-medium" title="Identical copies of this file exist on disk, or it copies itself to a drop folder">
                      Self-replicating
                    </span>
                  )}
                </div>
                <button
                  className="btn btn-secondary btn-sm"
                  onClick={() => onInspectResources(det)}
                >
                  <Eye size={14} />
                  <span>Resource Access</span>
                </button>
              </div>

              <div className="class-file-row">
                <div className="class-file-name">{det.file_name}</div>
                <div className="mono-path">{det.file_path}</div>
              </div>

              <div className="confidence-row">
                <div className="confidence-meta">
                  <span>Confidence</span>
                  <strong>
                    {det.classification.confidence}% ({det.classification.confidence_band})
                  </strong>
                </div>
                <div className="confidence-track">
                  <div
                    className={`confidence-fill confidence-${det.classification.kind}`}
                    style={{ width: `${det.classification.confidence}%` }}
                  />
                </div>
              </div>

              <div className="indicator-list">
                <div className="indicator-heading">Matched Indicators</div>
                <ul>
                  {det.classification.matched_indicators.map((ind, i) => (
                    <li key={i}>{ind}</li>
                  ))}
                </ul>
              </div>
            </article>
          ))}
          <Pager paged={paged} anchor />
        </div>
      )}
    </div>
  );
}
