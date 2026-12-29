import { useEffect, useRef, useState, type ReactNode } from "react";

/** Shared motion timing (ms). Keep in sync with --dur-* CSS variables. */
export const DUR = { fast: 120, med: 180, slow: 260 } as const;

export function prefersReducedMotion(): boolean {
  return typeof window !== "undefined" && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
}

/**
 * Keeps an overlay mounted while its exit animation plays.
 * Returns whether to render, and whether the "open" visual state is active.
 */
export function usePresence(open: boolean, exitMs: number = DUR.slow) {
  const [mounted, setMounted] = useState(open);
  const [shown, setShown] = useState(false);

  useEffect(() => {
    if (open) {
      setMounted(true);
      let raf2 = 0;
      const raf1 = requestAnimationFrame(() => {
        raf2 = requestAnimationFrame(() => setShown(true));
      });
      return () => {
        cancelAnimationFrame(raf1);
        cancelAnimationFrame(raf2);
      };
    }
    setShown(false);
    const t = window.setTimeout(() => setMounted(false), prefersReducedMotion() ? 1 : exitMs + 20);
    return () => window.clearTimeout(t);
  }, [open, exitMs]);

  return { mounted, shown };
}

/** Remembers the last non-null value so exit animations can still render content. */
export function useRetained<T>(value: T | null): T | null {
  const ref = useRef<T | null>(value);
  if (value !== null) ref.current = value;
  return value ?? ref.current;
}

/** Smooth collapsible using grid-template-rows 0fr -> 1fr plus opacity. */
export function Collapse({
  open,
  children,
  className,
}: {
  open: boolean;
  children: ReactNode;
  className?: string;
}) {
  return (
    <div className={`collapse ${open ? "is-open" : ""} ${className ?? ""}`} aria-hidden={!open} inert={!open}>
      <div className="collapse-inner">
        <div className="collapse-content">{children}</div>
      </div>
    </div>
  );
}
