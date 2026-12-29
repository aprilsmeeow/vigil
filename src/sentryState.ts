export interface SavedSentrySettings {
  watch_mode_enabled?: boolean;
  watch_paused?: boolean;
}

export interface SentryState {
  enabled: boolean;
  paused: boolean;
  active: boolean;
}

/** Only the user's saved setting determines whether Sentry is on. */
export function deriveSentryState(saved?: SavedSentrySettings | null): SentryState {
  const enabled = saved?.watch_mode_enabled === true;
  const paused = enabled && saved?.watch_paused === true;
  return { enabled, paused, active: enabled && !paused };
}

export interface SentrySnapshot extends SentryState {
  pending: boolean;
}

export interface SentryApi<S extends { enabled: boolean; paused: boolean }> {
  loadSaved: () => Promise<SavedSentrySettings>;
  setMode: (enabled: boolean) => Promise<S>;
}

export function createSentryController<S extends { enabled: boolean; paused: boolean }>(
  api: SentryApi<S>
) {
  let snapshot: SentrySnapshot = { ...deriveSentryState(null), pending: false };
  let revision = 0;
  const listeners = new Set<() => void>();

  const publish = (state: SentryState, pending = snapshot.pending) => {
    snapshot = { ...state, pending };
    listeners.forEach((listener) => listener());
  };

  const refresh = async (): Promise<void> => {
    if (snapshot.pending) return;
    const current = ++revision;
    try {
      const saved = await api.loadSaved();
      if (current === revision && !snapshot.pending) {
        publish(deriveSentryState(saved));
      }
    } catch {
      // Keep the last known state if the saved settings cannot be read.
    }
  };

  const setEnabled = async (enabled: boolean): Promise<S | null> => {
    if (snapshot.pending) return null;
    const previous: SentryState = {
      enabled: snapshot.enabled,
      paused: snapshot.paused,
      active: snapshot.active,
    };
    ++revision;
    publish(
      deriveSentryState({
        watch_mode_enabled: enabled,
        watch_paused: enabled && previous.enabled && previous.paused,
      }),
      true
    );
    try {
      const response = await api.setMode(enabled);
      const confirmed = deriveSentryState(await api.loadSaved());
      if (confirmed.enabled !== enabled) {
        throw new Error("The saved Sentry setting does not match the requested change.");
      }
      publish(confirmed, false);
      return {
        ...response,
        enabled: confirmed.enabled,
        paused: confirmed.paused,
      };
    } catch (error) {
      let restored = previous;
      try {
        restored = deriveSentryState(await api.loadSaved());
      } catch {
        // The backend is unavailable; restore the previous displayed state.
      }
      publish(restored, false);
      throw error;
    }
  };

  return {
    getSnapshot: () => snapshot,
    subscribe: (listener: () => void) => {
      listeners.add(listener);
      return () => {
        listeners.delete(listener);
      };
    },
    refresh,
    setEnabled,
  };
}
