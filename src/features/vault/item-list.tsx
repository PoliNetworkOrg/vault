import { Link, getRouteApi } from "@tanstack/react-router"
import { Plus, RefreshCw, Search, Star } from "lucide-react"
import { useEffect, useRef } from "react"

import { IconButton } from "@/components/ui/button"
import { MenuButton } from "@/components/ui/menu"
import { cn } from "@/lib/cn"
import type { Vault, VaultItem } from "@/lib/vault/decrypt"
import { type CreatableType, creatableTypes } from "@/lib/vault/draft"
import { type VaultFilter, itemSubtitle, parseFilter, typeLabels } from "@/lib/vault/filter"

import { ItemIcon } from "./item-icon"
import { filterGroups, filterLabel, typeIcons } from "./sidebar"

const route = getRouteApi("/vault")

interface ItemListProps {
  vault: Vault
  items: VaultItem[]
  filter: VaultFilter
  query: string
  onQueryChange: (query: string) => void
  selectedId: string | undefined
  syncing: boolean
  onSync: () => void
  onCreate: (type: CreatableType) => void
  className?: string
}

export function ItemList({
  vault,
  items,
  filter,
  query,
  onQueryChange,
  selectedId,
  syncing,
  onSync,
  onCreate,
  className,
}: ItemListProps) {
  const navigate = route.useNavigate()
  const searchRef = useRef<HTMLInputElement>(null)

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

  const setSearch = (patch: { filter?: VaultFilter; item?: undefined; create?: undefined }) => {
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
              value={query}
              placeholder="Search"
              autoComplete="off"
              spellCheck={false}
              onChange={(event) => onQueryChange(event.target.value)}
              onKeyDown={(event) => {
                if (event.key === "Escape" && query) onQueryChange("")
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
          <MenuButton
            label="New item"
            items={creatableTypes.map((type) => {
              const Icon = typeIcons[type]
              return { label: typeLabels[type].singular, icon: <Icon aria-hidden />, onSelect: () => onCreate(type) }
            })}
            className="inline-flex size-10 shrink-0 items-center justify-center rounded-lg bg-accent-solid text-accent-solid-fg transition-colors duration-100 hover:bg-accent-solid-hover [&_svg]:size-4"
          >
            <Plus aria-hidden />
          </MenuButton>
        </div>
        <div className="flex items-center justify-between gap-3">
          {/* Below the sidebar breakpoint, the filters are a native select. */}
          <select
            aria-label="Filter"
            value={filter}
            onChange={(event) =>
              setSearch({ filter: parseFilter(event.target.value), item: undefined, create: undefined })
            }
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
                search={(prev) => ({ ...prev, item: item.id, edit: undefined, create: undefined })}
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
