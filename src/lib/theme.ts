import { useSyncExternalStore } from "react"

/** What the user chose. "system" follows the operating system's light or dark setting, and is the default. */
export type ThemePreference = "system" | "light" | "dark"
/** What the page is painted in. */
export type Theme = "light" | "dark"

export const THEME_PREFERENCES: readonly ThemePreference[] = ["system", "light", "dark"]

const STORAGE_KEY = "theme"
const DARK_QUERY = "(prefers-color-scheme: dark)"

/** Reads a stored preference; anything unknown (or nothing stored) follows the system. */
export function parseThemePreference(raw: string | null): ThemePreference {
  return raw === "light" || raw === "dark" ? raw : "system"
}

export function resolveTheme(preference: ThemePreference, systemDark: boolean): Theme {
  if (preference === "system") return systemDark ? "dark" : "light"
  return preference
}

function readPreference(): ThemePreference {
  try {
    return parseThemePreference(localStorage.getItem(STORAGE_KEY))
  } catch {
    return "system"
  }
}

const media = typeof window !== "undefined" && "matchMedia" in window ? window.matchMedia(DARK_QUERY) : null
let preference: ThemePreference = typeof window !== "undefined" ? readPreference() : "system"
const listeners = new Set<() => void>()

function apply(): void {
  const theme = resolveTheme(preference, media?.matches ?? false)
  document.documentElement.classList.toggle("dark", theme === "dark")
  for (const listener of listeners) listener()
}

let started = false

/**
 * Applies the stored preference and, while it is "system", repaints the page as soon as the system setting changes.
 * Called once at startup, so the sign-in and lock screens follow the system too.
 */
export function startThemeSync(): void {
  if (started) return
  started = true
  apply()
  media?.addEventListener("change", () => {
    if (preference === "system") apply()
  })
}

export function getThemePreference(): ThemePreference {
  return preference
}

export function setThemePreference(next: ThemePreference): void {
  preference = next
  try {
    // "system" is stored as nothing, so `theme-init.js` and this module agree on the default.
    if (next === "system") localStorage.removeItem(STORAGE_KEY)
    else localStorage.setItem(STORAGE_KEY, next)
  } catch (error) {
    console.error(error)
  }
  apply()
}

function subscribe(listener: () => void): () => void {
  listeners.add(listener)
  return () => listeners.delete(listener)
}

function currentTheme(): Theme {
  return document.documentElement.classList.contains("dark") ? "dark" : "light"
}

export function useThemePreference(): ThemePreference {
  return useSyncExternalStore(subscribe, getThemePreference)
}

export function useTheme(): Theme {
  return useSyncExternalStore(subscribe, currentTheme)
}

export const themeLabels: Record<ThemePreference, string> = { system: "System", light: "Light", dark: "Dark" }
