import { createFileRoute } from "@tanstack/react-router"

import { VaultPage } from "@/features/vault/vault-page"
import { VaultSkeleton } from "@/features/vault/vault-skeleton"
import { parseResume, requireStatus } from "@/lib/guards"
import { type CreatableType, isCreatableType } from "@/lib/vault/draft"
import { type VaultFilter, parseFilter } from "@/lib/vault/filter"
import { vaultQuery } from "@/lib/vault/query"

export interface VaultSearch {
  filter?: VaultFilter
  item?: string
  /** The selected item is open for editing. Only this flag is in the URL, never what is typed into the form. */
  edit?: true
  /** A new item of this type is being created. */
  create?: CreatableType
}

export const Route = createFileRoute("/vault")({
  validateSearch: (search: Record<string, unknown>): VaultSearch => ({
    ...parseResume(search, parseFilter),
    // Kept as given, "all" included: no filter at all means "open where this device last was" (`nav-memory.ts`).
    filter: search.filter === undefined ? undefined : parseFilter(search.filter),
    edit: search.edit === true ? true : undefined,
    create: isCreatableType(search.create) ? search.create : undefined,
  }),
  // Locking keeps the open item and the filter (ids, already in the URL), so unlocking reopens them. The editing and
  // creating flags are dropped: the draft is gone with the lock.
  beforeLoad: ({ search }) => requireStatus("unlocked", { item: search.item, filter: search.filter }),
  // Returns nothing on purpose: loader data stays in the router's match cache after leaving the page, where the
  // query cache's clearing on lock wouldn't reach it. The page reads the vault from the query cache instead.
  loader: async ({ context }) => {
    await context.queryClient.ensureQueryData(vaultQuery)
  },
  gcTime: 0,
  pendingComponent: VaultSkeleton,
  component: VaultPage,
})
