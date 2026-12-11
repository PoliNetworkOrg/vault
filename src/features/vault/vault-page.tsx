import { useQueryClient, useSuspenseQuery } from "@tanstack/react-query"
import { getRouteApi } from "@tanstack/react-router"
import { SearchX } from "lucide-react"
import { Suspense, lazy, useCallback, useDeferredValue, useEffect, useMemo, useRef, useState } from "react"

import { Button } from "@/components/ui/button"
import { EmptyState } from "@/components/ui/empty-state"
import { InlineAlert } from "@/components/ui/inline-alert"
import { Kbd } from "@/components/ui/kbd"
import { Spinner } from "@/components/ui/spinner"
import { cn } from "@/lib/cn"
import { formatTime } from "@/lib/format"
import { useIdleLock } from "@/lib/hooks/use-idle-lock"
import { SIDE_BY_SIDE, useMediaQuery } from "@/lib/hooks/use-media-query"
import { isPlainKeyOutsideField, useSingleKeyShortcuts } from "@/lib/preferences"
import { toast } from "@/lib/toast"
import type { CreatableType } from "@/lib/vault/draft"
import { NO_FOLDER, type VaultFilter, filterPredicate, matchesQuery } from "@/lib/vault/filter"
import { canEditHere, defaultOwner } from "@/lib/vault/organizations"
import { vaultQuery } from "@/lib/vault/query"
import { REVISION_POLL_MS, checkRevision, pruneDetachedQueries } from "@/lib/vault/revision"

import { ItemDetail } from "./item-detail"
import { ItemList, type OpenedBy } from "./item-list"
import { rememberVaultLocation } from "./last-location"
import { filterLabel } from "./nav"
import { landingFilter, rememberFilter } from "./nav-memory"
import { OrgKeyDialog } from "./org-fingerprint"
import { OrgKeyAlerts, OrgWriteConfirmHost } from "./org-key"
import { RepromptGate } from "./reprompt-gate"
import { VaultShellContext } from "./shell-context"
import { ShortcutsDialog } from "./shortcuts-dialog"
import { NavDrawer, Rail, Sidebar, TopBar, modKey } from "./sidebar"

// The editor and the command palette load when first opened, so the vault opens on a smaller bundle.
const ItemForm = lazy(() => import("./item-form/item-form").then((module) => ({ default: module.ItemForm })))
const CommandPalette = lazy(() => import("./command-palette").then((module) => ({ default: module.CommandPalette })))

const route = getRouteApi("/vault")

/** A sync older than this runs again when the window gets focus back. */
const FOCUS_SYNC_MS = 5 * 60 * 1000

function PaneLoading({ label }: { label: string }) {
  return (
    <p role="status" className="flex items-center gap-2 p-8 text-fg-muted">
      <Spinner /> {label}
    </p>
  )
}

function NoSelection() {
  return (
    <div className="flex flex-1 flex-col items-center justify-center gap-1.5 p-8 text-center">
      <p className="text-[15px] font-semibold">Select an item</p>
      <p className="flex flex-wrap items-center justify-center gap-x-1.5 gap-y-1 text-[13px] text-fg-muted pointer-coarse:hidden">
        <Kbd>↑</Kbd>
        <Kbd>↓</Kbd> to move through the list · <Kbd>/</Kbd> to search · <Kbd>{modKey}</Kbd>
        <Kbd>K</Kbd> for everything
      </p>
    </div>
  )
}

export function VaultPage() {
  useIdleLock()
  const { data: vault, isFetching, error, refetch, dataUpdatedAt } = useSuspenseQuery(vaultQuery)
  const { filter: urlFilter, item: selectedId, edit, create } = route.useSearch()
  // Without a filter in the URL, the vault opens where it last was on this device (or on the only organization).
  const [landing] = useState(() => landingFilter(vault))
  const filter = urlFilter ?? landing
  const navigate = route.useNavigate()
  const sideBySide = useMediaQuery(SIDE_BY_SIDE)
  const singleKey = useSingleKeyShortcuts()
  // Kept out of the URL, so searches don't land in the browser's history; gone when the vault locks.
  const [search, setSearch] = useState("")
  const query = useDeferredValue(search)
  // The search looks in the filter, unless the user widens it to everything; a new filter narrows it again.
  const [widened, setWidened] = useState<{ filter: VaultFilter; on: boolean }>({ filter, on: false })
  const searchEverywhere = widened.on && widened.filter === filter
  const [paletteOpen, setPaletteOpen] = useState(false)
  const [shortcutsOpen, setShortcutsOpen] = useState(false)
  const [orgKeyId, setOrgKeyId] = useState<string | null>(null)
  const [navOpen, setNavOpen] = useState(false)
  const [openedBy, setOpenedBy] = useState<OpenedBy | null>(null)
  const listRef = useRef<HTMLUListElement>(null)
  const paneRef = useRef<HTMLElement>(null)

  const inFilter = useMemo(
    () => vault.items.filter(filterPredicate(filter, vault.collections)),
    [vault.items, vault.collections, filter]
  )
  const scoped = filter !== "all" && filter !== "trash"
  const everywhere = useMemo(
    () => (query && scoped ? vault.items.filter((item) => item.deletedDate === null && matchesQuery(item, query)) : []),
    [vault.items, query, scoped]
  )
  const items = useMemo(
    () => (searchEverywhere && query ? everywhere : inFilter.filter((item) => matchesQuery(item, query))),
    [inFilter, query, searchEverywhere, everywhere]
  )
  const selected = selectedId ? vault.items.find((item) => item.id === selectedId) : undefined
  // Only the "editing" flag is in the URL; whether the item may be edited is decided here, from the server's answer
  // and the organization's policies.
  const editing = edit && selected && canEditHere(selected, vault) ? selected : undefined
  const owner = useMemo(() => defaultOwner(vault, filter), [vault, filter])
  const scopeOrganizationId = filter.startsWith("org:")
    ? filter.slice("org:".length)
    : filter.startsWith("collection:")
      ? (vault.collections.find((collection) => `collection:${collection.id}` === filter)?.organizationId ?? null)
      : null
  const paneOpen = Boolean(selectedId) || create !== undefined
  // A new item goes into the folder being looked at.
  const folderFilter = filter.startsWith("folder:") ? filter.slice("folder:".length) : null
  const createFolderId =
    folderFilter && folderFilter !== NO_FOLDER && vault.folders.some((folder) => folder.id === folderFilter)
      ? folderFilter
      : null

  // The drawer belongs to the phone layout: widening the window past it closes the drawer.
  useEffect(() => {
    if (sideBySide) setNavOpen(false)
  }, [sideBySide])

  useEffect(
    () => rememberVaultLocation({ item: selectedId, filter: filter === "all" ? undefined : filter }),
    [selectedId, filter]
  )
  useEffect(() => rememberFilter(vault.userId, filter), [vault.userId, filter])

  const go = useCallback(
    (
      patch: { item?: string; edit?: true; create?: CreatableType },
      options: { ignoreBlocker?: boolean; replace?: boolean } = {}
    ) =>
      navigate({
        search: (prev) => ({ ...prev, item: undefined, edit: undefined, create: undefined, ...patch }),
        ...options,
      }).catch((caught: unknown) => console.error(caught)),
    [navigate]
  )

  /** Moves focus into the open item: its re-prompt field, else its first value, else its title. */
  const focusPane = () =>
    requestAnimationFrame(() => {
      const pane = paneRef.current
      const target =
        pane?.querySelector<HTMLElement>("[data-gate-input]") ??
        pane?.querySelector<HTMLElement>("[data-field-value]") ??
        pane?.querySelector<HTMLElement>("[data-item-title]")
      target?.focus()
    })

  // Arriving with nothing focused (after unlocking, or from a link), the list takes focus when it is on screen,
  // so ↑/↓ work at once; on a phone showing one item, its first value does.
  useEffect(() => {
    if (document.activeElement !== document.body) return
    if (sideBySide || !selectedId) listRef.current?.focus({ preventScroll: true })
    else focusPane()
  }, [])

  const open = (id: string, by: OpenedBy) => {
    setOpenedBy(by)
    if (id === selectedId && !edit && create === undefined) {
      if (by === "enter") focusPane()
      return
    }
    void go({ item: id }, { replace: by === "arrow" }).then(() => {
      if (by === "enter" || (by === "click" && !sideBySide)) focusPane()
    })
  }

  const backToList = () => {
    const refocus = () => requestAnimationFrame(() => listRef.current?.focus())
    if (sideBySide) refocus()
    else void go({}).then(refocus)
  }

  const sync = useCallback(() => {
    refetch().then(
      (result) => {
        if (!result.error) toast({ id: "sync", title: "Vault synced." })
      },
      (caught: unknown) => console.error(caught)
    )
  }, [refetch])

  // A vault synced more than 5 minutes ago syncs again when the window gets focus, unless a form is open.
  const latest = useRef({ dataUpdatedAt, busy: false })
  latest.current = { dataUpdatedAt, busy: isFetching || Boolean(edit) || create !== undefined }
  useEffect(() => {
    const onFocus = () => {
      const { dataUpdatedAt: syncedAt, busy } = latest.current
      if (!busy && Date.now() - syncedAt > FOCUS_SYNC_MS) refetch().catch((caught: unknown) => console.error(caught))
    }
    window.addEventListener("focus", onFocus)
    return () => window.removeEventListener("focus", onFocus)
  }, [refetch])

  // While the tab is visible, the server is asked every 90 seconds whether anything changed: a newer revision syncs
  // (once no form is open), and a session the server ended signs out (`revision.ts`). So removal from an organization,
  // or "Sign out everywhere" on another device, reaches a tab that stays in front.
  const revision = useRef(vault.revision)
  revision.current = vault.revision
  useEffect(() => {
    let lastCheck = Date.now()
    let running = false
    const check = () => {
      if (running || document.visibilityState !== "visible") return
      running = true
      lastCheck = Date.now()
      checkRevision(revision.current)
        .then((result) => {
          if (result === "changed" && !latest.current.busy) return refetch()
        })
        .catch((caught: unknown) => console.error(caught))
        .finally(() => {
          running = false
        })
    }
    const timer = window.setInterval(check, REVISION_POLL_MS)
    const onVisible = () => {
      if (Date.now() - lastCheck >= REVISION_POLL_MS) check()
    }
    document.addEventListener("visibilitychange", onVisible)
    return () => {
      window.clearInterval(timer)
      document.removeEventListener("visibilitychange", onVisible)
    }
  }, [refetch])

  // What a sync took away (an organization the account left, an item deleted elsewhere) leaves no history behind.
  const queryClient = useQueryClient()
  useEffect(() => pruneDetachedQueries(queryClient, vault), [queryClient, vault])

  // ⌘K / Ctrl+K opens the palette from anywhere; `?` opens the shortcuts outside a field.
  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if ((event.metaKey || event.ctrlKey) && !event.altKey && event.key.toLowerCase() === "k") {
        if (document.querySelector("dialog[open]") && !paletteOpen) return
        event.preventDefault()
        setPaletteOpen((current) => !current)
      } else if (
        singleKey &&
        event.key === "?" &&
        isPlainKeyOutsideField(event) &&
        !document.querySelector("dialog[open]")
      ) {
        event.preventDefault()
        setShortcutsOpen(true)
      }
    }
    window.addEventListener("keydown", onKeyDown)
    return () => window.removeEventListener("keydown", onKeyDown)
  }, [singleKey, paletteOpen])

  // A failed sync keeps the last decrypted vault on screen; say so instead of replacing the page.
  const syncError = error ? (
    <InlineAlert
      tone="warning"
      action={
        <Button size="sm" variant="ghost" loading={isFetching} onClick={sync} className="text-warning">
          Retry
        </Button>
      }
    >
      Couldn't sync. Showing the vault from {formatTime(dataUpdatedAt)}.
    </InlineAlert>
  ) : null
  const syncAlert = (
    <>
      <OrgKeyAlerts vault={vault} />
      {syncError}
    </>
  )

  const shell = useMemo(
    () => ({
      openPalette: () => setPaletteOpen(true),
      openNav: () => setNavOpen(true),
      openShortcuts: () => setShortcutsOpen(true),
      openOrgKey: (organizationId: string) => setOrgKeyId(organizationId),
      sync,
      syncing: isFetching,
      syncedAt: dataUpdatedAt,
    }),
    [sync, isFetching, dataUpdatedAt]
  )

  const backLabel = filterLabel(vault, filter)
  let pane = null
  if (create !== undefined) {
    pane = (
      <Suspense fallback={<PaneLoading label="Opening the editor…" />}>
        <ItemForm
          key={`create-${create}`}
          target={{ kind: "create", type: create, folderId: createFolderId, owner }}
          vault={vault}
          onSaved={(id) => void go({ item: id }, { ignoreBlocker: true })}
          onCancel={() => void go({})}
        />
      </Suspense>
    )
  } else if (editing) {
    pane = (
      <RepromptGate
        key={editing.id}
        required={editing.reprompt}
        message="Enter your master password to edit it."
        action="Edit item"
        autoFocus
        className="m-4 h-fit w-full max-w-[720px] shell:m-6 wide:m-8"
      >
        <Suspense fallback={<PaneLoading label="Opening the editor…" />}>
          <ItemForm
            target={{ kind: "edit", item: editing }}
            vault={vault}
            onSaved={(id) => void go({ item: id }, { ignoreBlocker: true })}
            onCancel={() => void go({ item: editing.id })}
          />
        </Suspense>
      </RepromptGate>
    )
  } else if (selected) {
    pane = (
      <ItemDetail
        key={selected.id}
        item={selected}
        vault={vault}
        onEdit={() => void go({ item: selected.id, edit: true })}
        onDeleted={() => void go({}, { ignoreBlocker: true })}
        backLabel={backLabel}
        onBack={backToList}
        stacked={!sideBySide}
        focusGate={openedBy === "click" || openedBy === "enter"}
        onEscape={backToList}
        preferredOrganizationId={scopeOrganizationId}
      />
    )
  } else if (selectedId) {
    pane = (
      <EmptyState
        icon={SearchX}
        title="This item is no longer in your vault"
        className="flex-1"
        action={
          <Button size="sm" onClick={backToList}>
            Back to {backLabel}
          </Button>
        }
      >
        It may have been deleted, or moved out of your reach, on another device.
      </EmptyState>
    )
  } else if (items.length > 0) {
    pane = <NoSelection />
  }

  return (
    <VaultShellContext.Provider value={shell}>
      <div className="flex h-dvh overflow-hidden">
        <Sidebar vault={vault} filter={filter} className="hidden wide:flex" />
        <Rail vault={vault} filter={filter} className="hidden shell:flex wide:hidden" />
        <div className="flex min-w-0 flex-1 flex-col">
          <TopBar className={cn("shell:hidden", paneOpen && "hidden")} />
          <div className="flex min-h-0 flex-1">
            <ItemList
              vault={vault}
              items={items}
              total={
                searchEverywhere && query
                  ? vault.items.filter((item) => item.deletedDate === null).length
                  : inFilter.length
              }
              filter={filter}
              query={search}
              onQueryChange={setSearch}
              selectedId={selected?.id}
              onOpen={open}
              onCreate={(type) => void go({ create: type })}
              sideBySide={sideBySide}
              canCreate={owner !== null}
              searchScope={
                scoped
                  ? {
                      label: backLabel,
                      widened: searchEverywhere,
                      everywhere: everywhere.length,
                      onWiden: (on) => setWidened({ filter, on }),
                    }
                  : null
              }
              syncAlert={syncAlert}
              listRef={listRef}
              className={cn(
                "w-full shell:w-72 shell:shrink-0 shell:border-r lg:w-80 wide:w-[360px] desk:w-[400px]",
                paneOpen && "max-shell:hidden"
              )}
            />
            <section
              ref={paneRef}
              aria-label="Item"
              className={cn(
                "@container min-w-0 flex-1 flex-col overflow-y-auto bg-bg",
                paneOpen ? "flex" : "hidden shell:flex"
              )}
            >
              {pane}
            </section>
          </div>
        </div>
      </div>
      {paletteOpen && (
        <Suspense fallback={null}>
          <CommandPalette
            vault={vault}
            onClose={() => setPaletteOpen(false)}
            onOpenItem={(id) => {
              setPaletteOpen(false)
              open(id, "enter")
            }}
          />
        </Suspense>
      )}
      <NavDrawer vault={vault} filter={filter} open={navOpen} onClose={() => setNavOpen(false)} />
      <ShortcutsDialog open={shortcutsOpen} onClose={() => setShortcutsOpen(false)} />
      <OrgKeyDialog vault={vault} organizationId={orgKeyId} onClose={() => setOrgKeyId(null)} />
      <OrgWriteConfirmHost />
    </VaultShellContext.Provider>
  )
}
