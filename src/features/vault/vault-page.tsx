import { useQueryClient, useSuspenseQuery } from "@tanstack/react-query"
import { getRouteApi } from "@tanstack/react-router"
import { useDeferredValue, useEffect, useMemo, useState } from "react"

import { cn } from "@/lib/cn"
import { lock } from "@/lib/session"
import { matchesFilter, matchesQuery } from "@/lib/vault/filter"
import { vaultQuery } from "@/lib/vault/query"

import { ItemDetail } from "./item-detail"
import { ItemList } from "./item-list"
import { MobileTopBar, Sidebar } from "./sidebar"

const route = getRouteApi("/vault")

/** Locks the vault after this long without a key press, click or touch. */
const IDLE_LOCK_MS = 15 * 60 * 1000

/**
 * Compares wall-clock time rather than waiting on one long timer: timers pause while the computer sleeps, so a laptop
 * closed with the vault open must lock as soon as it wakes, not 15 minutes of awake time later.
 */
function useIdleLock() {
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

export function VaultPage() {
  useIdleLock()
  const { data: vault, isFetching, error, refetch } = useSuspenseQuery(vaultQuery)
  const queryClient = useQueryClient()
  const { filter = "all", item: selectedId } = route.useSearch()
  // Kept out of the URL, so searches don't land in the browser's history; gone when the vault locks.
  const [search, setSearch] = useState("")
  const query = useDeferredValue(search)

  const items = useMemo(
    () => vault.items.filter((item) => matchesFilter(item, filter) && matchesQuery(item, query)),
    [vault.items, filter, query]
  )
  const selected = selectedId ? vault.items.find((item) => item.id === selectedId) : undefined

  const sync = () => {
    refetch().catch((caught: unknown) => console.error(caught))
  }

  // A failed sync keeps the last decrypted vault on screen; say so instead of replacing the page.
  const syncError = error && queryClient.getQueryState(vaultQuery.queryKey)?.data ? error : null

  return (
    <div className="flex h-dvh overflow-hidden">
      <Sidebar vault={vault} filter={filter} className="hidden shell:flex" />
      <div className="flex min-w-0 flex-1 flex-col">
        <MobileTopBar className="shell:hidden" />
        {syncError && (
          <p role="alert" className="border-b bg-danger-bg px-4 py-2 text-[13px] text-danger">
            Sync failed: {syncError.message}
          </p>
        )}
        <div className="flex min-h-0 flex-1">
          <ItemList
            vault={vault}
            items={items}
            filter={filter}
            query={search}
            onQueryChange={setSearch}
            selectedId={selected?.id}
            syncing={isFetching}
            onSync={sync}
            className={cn("w-full wide:w-[400px] wide:shrink-0 wide:border-r", selected && "max-wide:hidden")}
          />
          <section
            aria-label="Item"
            className={cn("min-w-0 flex-1 overflow-y-auto bg-surface", selected ? "flex" : "hidden wide:flex")}
          >
            {selected ? (
              <ItemDetail key={selected.id} item={selected} vault={vault} />
            ) : (
              <div className="grid flex-1 place-items-center p-6 text-center text-fg-muted">
                {selectedId ? "This item is no longer in your vault." : "Select an item to see its details."}
              </div>
            )}
          </section>
        </div>
      </div>
    </div>
  )
}
