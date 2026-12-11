import type { QueryClient } from "@tanstack/react-query"

import { ApiError } from "@/lib/api/client"
import { authedFetch, getStatus, signOut } from "@/lib/session"

import type { Vault } from "./decrypt"

/** How often the unlocked vault asks the server whether anything changed, while the tab is visible. */
export const REVISION_POLL_MS = 90 * 1000

/**
 * The account's revision date on the server, in milliseconds: Vaultwarden moves it on every change to the account's
 * items, folders, organizations and memberships, and on a security stamp reset. Null when the answer isn't a number.
 */
export async function fetchRevision(): Promise<number | null> {
  const revision = await authedFetch<unknown>("/api/accounts/revision-date")
  return typeof revision === "number" && Number.isFinite(revision) ? revision : null
}

export type RevisionCheck = "unchanged" | "changed" | "signed-out"

/**
 * Compares the server's revision with the one the vault was synced at. A session the server no longer accepts (signed
 * out everywhere, password changed, device removed) ends here: a refused refresh token signs out in `authedFetch`, and
 * a 401 that survives a fresh token does too.
 */
export async function checkRevision(known: number | null | undefined): Promise<RevisionCheck> {
  try {
    const revision = await fetchRevision()
    return revision !== null && revision === known ? "unchanged" : "changed"
  } catch (error) {
    // A refused refresh token (400 or 401) has already signed out in `authedFetch`.
    if (getStatus() === "signed-out") return "signed-out"
    if (error instanceof ApiError && error.status === 401) {
      console.error(error)
      signOut()
      return "signed-out"
    }
    throw error
  }
}

/**
 * Drops the cached history and activity of items the vault no longer has: an organization the account was removed
 * from, or an item deleted elsewhere, leaves nothing decrypted behind in the query cache.
 */
export function pruneDetachedQueries(queryClient: QueryClient, vault: Pick<Vault, "items">): void {
  const ids = new Set(vault.items.map((item) => item.id))
  queryClient.removeQueries({
    predicate: ({ queryKey: [kind, id] }) =>
      (kind === "item-history" || kind === "item-activity") && typeof id === "string" && !ids.has(id),
  })
}
