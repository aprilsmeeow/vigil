/** Lightweight placeholder shown while a section's data loads. */
export function Skeleton({ rows = 3, label = "Loading" }: { rows?: number; label?: string }) {
  return (
    <div className="skeleton" role="status" aria-label={label}>
      {Array.from({ length: rows }, (_, i) => (
        <div key={i} className="skeleton-row" style={{ width: i === rows - 1 ? "62%" : "100%" }} />
      ))}
    </div>
  );
}

/** Shows a tab's title immediately while its first data is still on the way. */
export function ViewSkeleton({ title }: { title: string }) {
  return (
    <div className="view-stack">
      <div className="view-header">
        <div>
          <h1 className="view-title">{title}</h1>
        </div>
      </div>
      <section className="card">
        <Skeleton rows={4} label={"Loading " + title} />
      </section>
    </div>
  );
}
