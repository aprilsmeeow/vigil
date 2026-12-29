import { useSyncExternalStore } from "react";
import { getSettings, setWatchMode } from "./api";
import { createSentryController } from "./sentryState";

export const sentryController = createSentryController({
  loadSaved: getSettings,
  setMode: setWatchMode,
});

export function useSentry() {
  return useSyncExternalStore(
    sentryController.subscribe,
    sentryController.getSnapshot,
    sentryController.getSnapshot
  );
}
