/** Coalesces identical in-flight reads and remembers the latest value of each. */
export function createRequestCache() {
  const inflight = new Map<string, Promise<unknown>>();
  const latest = new Map<string, unknown>();
  let generation = 0;

  function read<T>(key: string, fetcher: () => Promise<T>): Promise<T> {
    const existing = inflight.get(key);
    if (existing) return existing as Promise<T>;
    const gen = generation;
    const p = fetcher()
      .then((value) => {
        if (gen === generation) latest.set(key, value);
        return value;
      })
      .finally(() => {
        if (inflight.get(key) === p) inflight.delete(key);
      });
    inflight.set(key, p);
    return p;
  }

  /** Called around mutations so later reads never join a request started earlier. */
  function invalidate() {
    generation++;
    inflight.clear();
  }

  function peek<T>(key: string): T | undefined {
    return latest.get(key) as T | undefined;
  }

  return { read, invalidate, peek };
}
