import { useSyncExternalStore } from "react"

/**
 * Per-browser preferences that aren't secrets, in localStorage. The clipboard delay lives with the clipboard code
 * (`clipboard.ts`) and the theme in `theme.ts`.
 */

const SHORTCUTS_KEY = "single-key-shortcuts"

/** Whether shortcuts made of one character key (`/`, `?`) are on. Off helps speech input and screen-reader users. */
export function parseSingleKeyShortcuts(raw: string | null): boolean {
  return raw !== "off"
}

function read(): boolean {
  try {
    return parseSingleKeyShortcuts(localStorage.getItem(SHORTCUTS_KEY))
  } catch {
    return true
  }
}

let singleKeyShortcuts = typeof window !== "undefined" ? read() : true
const listeners = new Set<() => void>()

export function getSingleKeyShortcuts(): boolean {
  return singleKeyShortcuts
}

export function setSingleKeyShortcuts(on: boolean): void {
  singleKeyShortcuts = on
  try {
    localStorage.setItem(SHORTCUTS_KEY, on ? "on" : "off")
  } catch (error) {
    console.error(error)
  }
  for (const listener of listeners) listener()
}

export function useSingleKeyShortcuts(): boolean {
  return useSyncExternalStore((listener) => {
    listeners.add(listener)
    return () => listeners.delete(listener)
  }, getSingleKeyShortcuts)
}

/** A key press that a single-key shortcut may claim: not typed into a field, and without modifiers. */
export function isPlainKeyOutsideField(event: KeyboardEvent): boolean {
  if (event.metaKey || event.ctrlKey || event.altKey || event.defaultPrevented) return false
  const target = event.target
  return !(target instanceof Element && target.closest("input, textarea, select, [contenteditable]"))
}
