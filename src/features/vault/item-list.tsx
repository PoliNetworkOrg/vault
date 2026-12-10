import { Link, getRouteApi } from "@tanstack/react-router"
import { RefreshCw, Search, Star } from "lucide-react"
import { useEffect, useRef, useState } from "react"

import { IconButton } from "@/components/ui/button"
import { cn } from "@/lib/cn"
import type { Vault, VaultItem } from "@/lib/vault/decrypt"
import { type VaultFilter, itemSubtitle, parseFilter } from "@/lib/vault/filter"

import { ItemIcon } from "./item-icon"
import { filterGroups, filterLabel } from "./sidebar"

const route = getRouteApi("/vault")

interface ItemListProps {
  vault: Vault
  items: VaultItem[]
  filter: VaultFilter
  query: string
  selectedId: string | undefined
  syncing: boolean
  onSync: () => void
  className?: string
}

export function ItemList({ vault, items, filter, query, selectedId, syncing, onSync, className }: ItemListProps) {
  const navigate = route.useNavigate()
  const searchRef = useRef<HTMLInputElement>(null)
  // The field keeps its own value so typing never waits on navigation; the URL follows it, and back/forward lead it.
  const [search, setSearchValue] = useState(query)
  useEffect(() => setSearchValue(query), [query])

  // `/` focuses the search from anywhere outside a text field.
  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      const target = event.target as HTMLElement
      if (event.key !== "/" || target.closest("input, textarea, select, [contenteditable]")) return
      event.preventDefault()
      searchRef.current?.focus()
    }
    window.addEventListener("keydown", onKeyDown)
    return () => window.removeEventListener("keydown", onKeyDown)
  }, [])

  const setSearch = (patch: { q?: string; filter?: VaultFilter; item?: undefined }) => {
    const filterPatch = patch.filter === "all" ? { filter: undefined } : {}
    navigate({ search: (prev) => ({ ...prev, ...patch, ...filterPatch }), replace: true }).catch((error: unknown) =>
      console.error(error)
    )
  }

  return (
    <section aria-label="Items" className={cn("flex min-h-0 flex-col bg-bg", className)}>
      <div className="flex shrink-0 flex-col gap-3 border-b px-4 pt-4 pb-3">
        <div className="flex items-center gap-2">
          <label className="relative flex-1">
            <span className="sr-only">Search the vault</span>
            <Search
              aria-hidden
              className="pointer-events-none absolute top-1/2 left-3 size-4 -translate-y-1/2 text-fg-subtle"
            />
            <input
              ref={searchRef}
              type="search"
              value={search}
              placeholder="Search"
              autoComplete="off"
              spellCheck={false}
              onChange={(event) => {
                setSearchValue(event.target.value)
                setSearch({ q: event.target.value || undefined })
              }}
              onKeyDown={(event) => {
                if (event.key === "Escape" && query) setSearch({ q: undefined })
              }}
              className="h-10 w-full rounded-lg border border-line-strong bg-surface pr-9 pl-9 text-base text-fg placeholder:text-fg-subtle shell:text-sm [&::-webkit-search-cancel-button]:hidden"
            />
            <kbd className="pointer-events-none absolute top-1/2 right-3 hidden -translate-y-1/2 rounded border px-1.5 font-mono text-[11px] text-fg-subtle shell:block">
              /
            </kbd>
          </label>
          <IconButton label={syncing ? "Syncing…" : "Sync"} onClick={onSync} disabled={syncing}>
            <RefreshCw className={cn(syncing && "animate-spin")} />
          </IconButton>
        </div>
        <div className="flex items-center justify-between gap-3">
          {/* Below the sidebar breakpoint, the filters are a native select. */}
          <select
            aria-label="Filter"
            value={filter}
            onChange={(event) => setSearch({ filter: parseFilter(event.target.value), item: undefined })}
            className="h-8 min-w-0 rounded-lg border border-line-strong bg-surface px-2 text-[13px] font-medium shell:hidden"
          >
            {filterGroups(vault).map((group, index) => (
              <optgroup key={group.title ?? index} label={group.title ?? "—"}>
                {group.options.map((option) => (
                  <option key={option.value} value={option.value}>
                    {option.label}
                  </option>
                ))}
              </optgroup>
            ))}
          </select>
          <h1 className="hidden truncate text-[15px] font-semibold shell:block">{filterLabel(vault, filter)}</h1>
          <p className="shrink-0 text-[13px] text-fg-muted tabular-nums">
            {items.length} {items.length === 1 ? "item" : "items"}
          </p>
        </div>
      </div>

      {items.length === 0 ? (
        <p className="p-6 text-center text-fg-muted">
          {query ? `Nothing matches “${query}”.` : filter === "trash" ? "The trash is empty." : "No items here yet."}
        </p>
      ) : (
        <ul className="min-h-0 flex-1 overflow-y-auto p-2">
          {items.map((item) => (
            <li key={item.id} className="[contain-intrinsic-size:auto_56px] [content-visibility:auto]">
              <Link
                to="/vault"
                search={(prev) => ({ ...prev, item: item.id })}
                aria-current={item.id === selectedId ? "true" : undefined}
                className={cn(
                  "flex h-14 items-center gap-3 rounded-lg px-3 transition-colors duration-100",
                  item.id === selectedId ? "bg-accent-soft" : "hover:bg-hover"
                )}
              >
                <ItemIcon item={item} />
                <span className="flex min-w-0 flex-1 flex-col">
                  <span className={cn("truncate font-medium", item.broken && "text-danger")}>{item.name}</span>
                  {itemSubtitle(item) && (
                    <span className="truncate text-[13px] text-fg-muted">{itemSubtitle(item)}</span>
                  )}
                </span>
                {item.favorite && (
                  <Star aria-label="Favorite" className="size-3.5 shrink-0 fill-current text-fg-subtle" />
                )}
              </Link>
            </li>
          ))}
        </ul>
      )}
    </section>
  )
}
