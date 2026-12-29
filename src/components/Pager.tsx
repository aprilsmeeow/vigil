import { useState } from "react";

const NONE: never[] = [];
export function orEmpty<T>(v: T[] | null | undefined): T[] {
  return v ?? NONE;
}

/** Keeps long lists cheap by rendering one page at a time. */
export function usePaged<T>(items: T[], size: number, resetKey?: unknown) {
  const [state, setState] = useState<{ key: unknown; page: number }>({ key: resetKey, page: 0 });
  const pages = Math.max(1, Math.ceil(items.length / size));
  const page = state.key === resetKey ? Math.min(state.page, pages - 1) : 0;
  const start = page * size;
  return {
    items: pages === 1 ? items : items.slice(start, start + size),
    page,
    pages,
    size,
    start,
    total: items.length,
    go: (p: number) => setState({ key: resetKey, page: Math.max(0, Math.min(p, pages - 1)) }),
  };
}

type Paged = Omit<ReturnType<typeof usePaged<unknown>>, "items">;

export function Pager({ paged, anchor }: { paged: Paged; anchor?: boolean }) {
  if (paged.pages <= 1) return null;
  const go = (p: number, el: HTMLElement) => {
    paged.go(p);
    if (anchor) {
      const top = el.closest("section, .threat-list, .view-stack");
      requestAnimationFrame(() => top?.scrollIntoView({ block: "start" }));
    }
  };
  const btn = (label: string, to: number, off: boolean) => (
    <button className="btn btn-secondary btn-sm" disabled={off} onClick={(e) => go(to, e.currentTarget)}>
      {label}
    </button>
  );
  return (
    <nav className="pager" aria-label="Pages">
      <span className="pager-info">
        {(paged.start + 1).toLocaleString()}–{Math.min(paged.start + paged.size, paged.total).toLocaleString()} of{" "}
        {paged.total.toLocaleString()}
      </span>
      {btn("First", 0, paged.page === 0)}
      {btn("Prev", paged.page - 1, paged.page === 0)}
      <span className="pager-info">
        {paged.page + 1} / {paged.pages}
      </span>
      {btn("Next", paged.page + 1, paged.page >= paged.pages - 1)}
      {btn("Last", paged.pages - 1, paged.page >= paged.pages - 1)}
    </nav>
  );
}
