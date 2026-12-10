import { queryOptions } from "@tanstack/react-query"

import type { SyncResponse } from "@/lib/api/types"
import { authedFetch, getKeys } from "@/lib/session"

import { decryptVault } from "./decrypt"

/**
 * The decrypted vault, held only in the query cache in memory. It never goes stale on its own: Sync refetches it,
 * and locking or signing out clears the cache (`main.tsx`).
 */
export const vaultQuery = queryOptions({
  queryKey: ["vault"],
  queryFn: async () => decryptVault(await authedFetch<SyncResponse>("/api/sync?excludeDomains=true"), getKeys()),
  staleTime: Number.POSITIVE_INFINITY,
  gcTime: Number.POSITIVE_INFINITY,
  retry: false,
})
