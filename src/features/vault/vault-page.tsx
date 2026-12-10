import { useQueryClient, useSuspenseQuery } from "@tanstack/react-query"
import { getRouteApi } from "@tanstack/react-router"
import { useDeferredValue, useEffect, useMemo, useState } from "react"

import { cn } from "@/lib/cn"
import { lock } from "@/lib/session"
import type { CreatableType } from "@/lib/vault/draft"
import { NO_FOLDER, matchesFilter, matchesQuery } from "@/lib/vault/filter"
import { vaultQuery } from "@/lib/vault/query"

import { ItemActions } from "./item-actions"
import { ItemDetail } from "./item-detail"
import { ItemForm } from "./item-form/item-form"
import { ItemList } from "./item-list"
import { RepromptGate } from "./reprompt-gate"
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
  const { filter = "all", item: selectedId, edit, create } = route.useSearch()
  const navigate = route.useNavigate()
  // Kept out of the URL, so searches don't land in the browser's history; gone when the vault locks.
  const [search, setSearch] = useState("")
  const query = useDeferredValue(search)

  const items = useMemo(
    () => vault.items.filter((item) => matchesFilter(item, filter) && matchesQuery(item, query)),
    [vault.items, filter, query]
  )
  const selected = selectedId ? vault.items.find((item) => item.id === selectedId) : undefined
  // Only the "editing" flag is in the URL; whether the item may be edited is decided here, from the server's answer.
  const editing =
    edit && selected && selected.canEdit && !selected.broken && !selected.deletedDate ? selected : undefined
  const paneOpen = Boolean(selected) || create !== undefined
  // A new item goes into the folder being looked at.
  const folderFilter = filter.startsWith("folder:") ? filter.slice("folder:".length) : null
  const createFolderId =
    folderFilter && folderFilter !== NO_FOLDER && vault.folders.some((folder) => folder.id === folderFilter)
      ? folderFilter
      : null

  const go = (
    patch: { item?: string; edit?: true; create?: CreatableType },
    options: { ignoreBlocker?: boolean } = {}
  ) => {
    navigate({
      search: (prev) => ({ ...prev, item: undefined, edit: undefined, create: undefined, ...patch }),
      ...options,
    }).catch((caught: unknown) => console.error(caught))
  }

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
            onCreate={(type) => go({ create: type })}
            className={cn("w-full wide:w-[400px] wide:shrink-0 wide:border-r", paneOpen && "max-wide:hidden")}
          />
          <section
            aria-label="Item"
            className={cn("min-w-0 flex-1 overflow-y-auto bg-surface", paneOpen ? "flex" : "hidden wide:flex")}
          >
            {create !== undefined ? (
              <ItemForm
                key={`create-${create}`}
                target={{ kind: "create", type: create, folderId: createFolderId }}
                vault={vault}
                onSaved={(id) => go({ item: id }, { ignoreBlocker: true })}
                onCancel={() => go({})}
              />
            ) : editing ? (
              <RepromptGate
                key={editing.id}
                required={editing.reprompt}
                message="This item is protected. Enter your master password to edit it."
                action="Edit item"
                className="mx-4 my-4 h-fit w-full max-w-2xl self-start shell:mx-auto shell:my-8"
              >
                <ItemForm
                  target={{ kind: "edit", item: editing }}
                  vault={vault}
                  onSaved={(id) => go({ item: id }, { ignoreBlocker: true })}
                  onCancel={() => go({ item: editing.id })}
                />
              </RepromptGate>
            ) : selected ? (
              <ItemDetail
                key={selected.id}
                item={selected}
                vault={vault}
                actions={
                  <ItemActions
                    item={selected}
                    onEdit={() => go({ item: selected.id, edit: true })}
                    onDeleted={() => go({}, { ignoreBlocker: true })}
                  />
                }
              />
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
