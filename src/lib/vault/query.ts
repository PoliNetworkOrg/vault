import { queryOptions } from "@tanstack/react-query"

import type { SyncResponse } from "@/lib/api/types"
import { authedFetch, getKeys } from "@/lib/session"

import { type Vault, decryptVault } from "./decrypt"
import { fetchRevision } from "./revision"

/**
 * The decrypted vault, held only in the query cache in memory. It never goes stale on its own: Sync refetches it, the
 * vault page syncs again when the server's revision moves (`revision.ts`), and locking or signing out clears the cache
 * (`main.tsx`).
 */
export const vaultQuery = queryOptions({
  queryKey: ["vault"],
  queryFn: async (): Promise<Vault> => {
    // The revision first: a change between the two calls is in the sync, and the next check syncs once more at most.
    const revision = await fetchRevision()
    const sync = await authedFetch<SyncResponse>("/api/sync?excludeDomains=true")
    return { ...(await decryptVault(sync, getKeys())), revision }
  },
  staleTime: Number.POSITIVE_INFINITY,
  gcTime: Number.POSITIVE_INFINITY,
  retry: false,
})
