import { createFileRoute } from "@tanstack/react-router"

import { Spinner } from "@/components/ui/spinner"
import { VaultPage } from "@/features/vault/vault-page"
import { requireStatus } from "@/lib/guards"
import { type VaultFilter, parseFilter } from "@/lib/vault/filter"
import { vaultQuery } from "@/lib/vault/query"

export interface VaultSearch {
  q?: string
  filter?: VaultFilter
  item?: string
}

export const Route = createFileRoute("/vault")({
  validateSearch: (search: Record<string, unknown>): VaultSearch => {
    const filter = parseFilter(search.filter)
    return {
      q: typeof search.q === "string" && search.q ? search.q : undefined,
      filter: filter === "all" ? undefined : filter,
      item: typeof search.item === "string" && search.item ? search.item : undefined,
    }
  },
  beforeLoad: () => requireStatus("unlocked"),
  loader: ({ context }) => context.queryClient.ensureQueryData(vaultQuery),
  pendingComponent: () => (
    <main className="grid min-h-dvh place-items-center">
      <p className="flex items-center gap-2 text-fg-muted">
        <Spinner /> Decrypting your vault…
      </p>
    </main>
  ),
  component: VaultPage,
})
