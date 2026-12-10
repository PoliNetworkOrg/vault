import { useSyncExternalStore } from "react"

import type { Vault } from "@/lib/vault/decrypt"
import { type VaultFilter, parseFilter } from "@/lib/vault/filter"

import { filterExists } from "./nav"

/**
 * What the navigation remembers on this device, in localStorage: the last filter per account and which nested
 * places are expanded. Ids and flags only, never a name or anything decrypted: filters are not secret.
 */

const filterKey = (userId: string) => `vault-filter:${userId}`
const EXPANDED_KEY = "vault-nav-expanded"

function read(key: string): string | null {
  try {
    return globalThis.localStorage?.getItem(key) ?? null
  } catch (error) {
    console.error(error)
    return null
  }
}

function write(key: string, value: string): void {
  try {
    globalThis.localStorage?.setItem(key, value)
  } catch (error) {
    console.error(error)
  }
}

export function rememberFilter(userId: string, filter: VaultFilter): void {
  write(filterKey(userId), filter)
}

/**
 * Where the vault opens when the URL doesn't say: the filter last used on this device, if it still exists;
 * otherwise the organization, for a member of exactly one, or All items.
 */
export function landingFilter(vault: Vault): VaultFilter {
  const stored = read(filterKey(vault.userId))
  if (stored) {
    const parsed = parseFilter(stored)
    if ((parsed !== "all" || stored === "all") && filterExists(vault, parsed)) return parsed
  }
  const only = vault.organizations.length === 1 ? vault.organizations[0] : undefined
  return only ? `org:${only.id}` : "all"
}

// Expanded places: a small external store, so the sidebar and the drawer agree.
let expanded: Record<string, boolean> = (() => {
  try {
    const parsed: unknown = JSON.parse(read(EXPANDED_KEY) ?? "{}")
    return parsed && typeof parsed === "object" ? (parsed as Record<string, boolean>) : {}
  } catch (error) {
    console.error(error)
    return {}
  }
})()
const listeners = new Set<() => void>()

function subscribe(listener: () => void) {
  listeners.add(listener)
  return () => listeners.delete(listener)
}

export function setExpanded(value: VaultFilter, open: boolean): void {
  expanded = { ...expanded, [value]: open }
  write(EXPANDED_KEY, JSON.stringify(expanded))
  for (const listener of listeners) listener()
}

/** The user's explicit choices; places they never toggled follow their defaults. */
export function useExpandedPlaces(): Readonly<Record<string, boolean>> {
  return useSyncExternalStore(subscribe, () => expanded)
}
