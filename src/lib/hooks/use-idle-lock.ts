import { useEffect } from "react"

import { lock } from "@/lib/session"

/** Locks the vault after this long without a key press, click or touch. */
export const IDLE_LOCK_MS = 15 * 60 * 1000

/**
 * Locks the vault after 15 minutes idle. Compares wall-clock time rather than waiting on one long timer: timers pause
 * while the computer sleeps, so a laptop closed with the vault open must lock as soon as it wakes, not 15 minutes of
 * awake time later. Used by every page that shows the unlocked vault.
 */
export function useIdleLock() {
  useEffect(() => {
    let lastActivity = Date.now()
    const activity = () => {
      lastActivity = Date.now()
    }
    const check = () => {
      if (Date.now() - lastActivity >= IDLE_LOCK_MS) lock()
    }
    const interval = setInterval(check, 10_000)
    const events = ["pointerdown", "keydown", "wheel", "touchstart"] as const
    for (const event of events) window.addEventListener(event, activity, { passive: true })
    document.addEventListener("visibilitychange", check)
    window.addEventListener("focus", check)
    return () => {
      clearInterval(interval)
      for (const event of events) window.removeEventListener(event, activity)
      document.removeEventListener("visibilitychange", check)
      window.removeEventListener("focus", check)
    }
  }, [])
}
