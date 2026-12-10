import { useBlocker } from "@tanstack/react-router"
import { useRef } from "react"

import { getStatus } from "@/lib/session"

/**
 * Asks before leaving a form with unsaved changes: in-app navigation shows the returned blocker's dialog, closing or
 * reloading the tab shows the browser's own prompt. Locking and signing out are never held up: they discard the
 * draft, which lives only in the form's state.
 */
export function useUnsavedChanges(dirty: boolean) {
  const dirtyRef = useRef(dirty)
  dirtyRef.current = dirty
  return useBlocker({
    shouldBlockFn: () => dirtyRef.current && getStatus() === "unlocked",
    enableBeforeUnload: () => dirtyRef.current && getStatus() === "unlocked",
    withResolver: true,
  })
}
