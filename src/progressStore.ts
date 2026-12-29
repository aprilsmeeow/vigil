import { useSyncExternalStore } from "react";
import type { ScanProgress } from "./types";

/** Scan progress lives outside React state so ticks only re-render the progress panel. */
let current: ScanProgress | null = null;
let pending: ScanProgress | null = null;
let timer = 0;
let lastEmit = 0;
const subs = new Set<() => void>();
const MIN_GAP_MS = 200;

function emit(p: ScanProgress | null) {
  current = p;
  lastEmit = Date.now();
  subs.forEach((f) => f());
}

export function setProgress(next: ScanProgress | null | ((prev: ScanProgress | null) => ScanProgress | null)) {
  if (timer) window.clearTimeout(timer);
  timer = 0;
  const base = pending ?? current;
  pending = null;
  emit(typeof next === "function" ? next(base) : next);
}

/** Throttled update for the stream of progress events. */
export function pushProgress(p: ScanProgress) {
  const wait = MIN_GAP_MS - (Date.now() - lastEmit);
  if (!current || current.scan_id !== p.scan_id || current.phase !== p.phase || wait <= 0) {
    setProgress(p);
    return;
  }
  pending = p;
  if (!timer) {
    timer = window.setTimeout(() => {
      timer = 0;
      const n = pending;
      pending = null;
      if (n) emit(n);
    }, wait);
  }
}

const subscribe = (f: () => void) => {
  subs.add(f);
  return () => {
    subs.delete(f);
  };
};

export function useScanProgress(): ScanProgress | null {
  return useSyncExternalStore(subscribe, () => current);
}
