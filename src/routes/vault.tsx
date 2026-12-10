import { createFileRoute } from "@tanstack/react-router"

import { Spinner } from "@/components/ui/spinner"
import { VaultPage } from "@/features/vault/vault-page"
import { requireStatus } from "@/lib/guards"
import { type VaultFilter, parseFilter } from "@/lib/vault/filter"
import { vaultQuery } from "@/lib/vault/query"

export interface VaultSearch {
  filter?: VaultFilter
  item?: string
}

export const Route = createFileRoute("/vault")({
  validateSearch: (search: Record<string, unknown>): VaultSearch => {
    const filter = parseFilter(search.filter)
    return {
      filter: filter === "all" ? undefined : filter,
      item: typeof search.item === "string" && search.item ? search.item : undefined,
    }
  },
  beforeLoad: () => requireStatus("unlocked"),
  // Returns nothing on purpose: loader data stays in the router's match cache after leaving the page, where the
  // query cache's clearing on lock wouldn't reach it. The page reads the vault from the query cache instead.
  loader: async ({ context }) => {
    await context.queryClient.ensureQueryData(vaultQuery)
  },
  gcTime: 0,
  pendingComponent: () => (
    <main className="grid min-h-dvh place-items-center">
      <p className="flex items-center gap-2 text-fg-muted">
        <Spinner /> Decrypting your vault…
      </p>
    </main>
  ),
  component: VaultPage,
})
