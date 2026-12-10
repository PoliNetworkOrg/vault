import { useSyncExternalStore } from "react"

import { type ClearDelay, getClearDelay, subscribeClearDelay } from "@/lib/clipboard"

/** The clipboard clearing preference, kept in sync across components. */
export function useClearDelay(): ClearDelay {
  return useSyncExternalStore(subscribeClearDelay, getClearDelay)
}
