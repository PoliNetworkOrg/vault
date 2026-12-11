import { Link, getRouteApi } from "@tanstack/react-router"
import { ChevronDown, FolderTree, Inbox, Lock, Plus, Search, SearchX, Star, Trash2 } from "lucide-react"
import { type ReactNode, type RefObject, useEffect, useId, useRef, useState } from "react"

import { Button } from "@/components/ui/button"
import { EmptyState } from "@/components/ui/empty-state"
import { Kbd } from "@/components/ui/kbd"
import { MenuButton } from "@/components/ui/menu"
import { cn } from "@/lib/cn"
import { formatCount, trashAge } from "@/lib/format"
import { isPlainKeyOutsideField, useSingleKeyShortcuts } from "@/lib/preferences"
import type { Vault, VaultItem } from "@/lib/vault/decrypt"
import { type CreatableType, creatableTypes } from "@/lib/vault/draft"
import { type VaultFilter, itemSubtitle, typeLabels } from "@/lib/vault/filter"
import { activeIndex, listKeyTarget } from "@/lib/vault/list-navigation"
import { itemLocation } from "@/lib/vault/organizations"

import { ItemIcon } from "./item-icon"
import { filterGroups, filterOption, flattenOptions, topPlaces, typeIcons } from "./nav"
import { needsComparison } from "./org-fingerprint"
import { useVaultShell } from "./shell-context"
import { filterSearch } from "./sidebar"

/** How an item was opened, which decides where the focus goes (`vault-page.tsx`). */
export type OpenedBy = "arrow" | "click" | "enter"

interface ItemListProps {
  vault: Vault
  /** The items to show: the filter and the search applied. */
  items: VaultItem[]
  /** How many items the filter holds before the search. */
  total: number
  filter: VaultFilter
  query: string
  onQueryChange: (query: string) => void
  selectedId: string | undefined
  /** Opens an item. Arrow keys replace the history entry; clicks and Enter push one. */
  onOpen: (id: string, by: OpenedBy) => void
  onCreate: (type: CreatableType) => void
  /** List and item side by side (from 760px): moving through the list shows each item. */
  sideBySide: boolean
  /** While searching a narrowed list: what it is narrowed to, and how to search everything instead. */
  searchScope: SearchScope | null
  /** New items can be created somewhere (a policy may forbid personal items, with no collection to add to). */
  canCreate: boolean
  syncAlert?: ReactNode
  listRef: RefObject<HTMLUListElement | null>
  className?: string
}

const route = getRouteApi("/vault")

export interface SearchScope {
  /** The filter's name ("Social", "PoliNetwork"). */
  label: string
  /** The search covers every item, not only the filter's. */
  widened: boolean
  /** How many items match the search anywhere in the vault (the trash aside). */
  everywhere: number
  onWiden: (widened: boolean) => void
}

/** Under the search: where it looks, and a one-tap switch between the filter and the whole vault. */
function ScopeLine({ scope, shown }: { scope: SearchScope; shown: number }) {
  const button =
    "rounded-pn-2 font-medium text-accent underline-offset-2 hover:underline pointer-coarse:inline-flex pointer-coarse:min-h-11 pointer-coarse:items-center"
  return (
    <p className="flex flex-wrap items-center gap-x-1.5 text-[13px] text-fg-muted" aria-live="polite">
      {scope.widened ? (
        <>
          <span>Searching all items.</span>
          <button type="button" className={button} onClick={() => scope.onWiden(false)}>
            Only {scope.label}
          </button>
        </>
      ) : (
        <>
          <span className="min-w-0 truncate">Searching {scope.label}.</span>
          {scope.everywhere > shown && (
            <button type="button" className={button} onClick={() => scope.onWiden(true)}>
              Search all items ({scope.everywhere})
            </button>
          )}
        </>
      )}
    </p>
  )
}

export const optionId = (id: string) => `item-option-${id}`

const newItemTypes = (onCreate: (type: CreatableType) => void) =>
  creatableTypes.map((type) => {
    const Icon = typeIcons[type]
    return { label: typeLabels[type].singular, icon: <Icon aria-hidden />, onSelect: () => onCreate(type) }
  })

/** The list header's New item (from 760px); on phones it is the floating button instead, within the thumb's reach. */
function NewItemButton({ onCreate }: { onCreate: (type: CreatableType) => void }) {
  return (
    <MenuButton
      label="New item"
      tooltip={false}
      items={newItemTypes(onCreate)}
      className="hidden h-9 shrink-0 items-center gap-1.5 rounded-pn-3 bg-accent-solid pr-3 pl-2.5 text-[13px] font-medium text-accent-solid-fg transition-colors duration-[120ms] hover:bg-accent-solid-hover active:translate-y-px shell:inline-flex pointer-coarse:h-11 [&_svg]:size-4"
    >
      <Plus aria-hidden /> New item
    </MenuButton>
  )
}

/** Phone: New item as a floating button at the bottom right, over the list, clear of the home indicator. */
function NewItemFab({ onCreate }: { onCreate: (type: CreatableType) => void }) {
  return (
    <MenuButton
      label="New item"
      tooltip={false}
      items={newItemTypes(onCreate)}
      className="fixed right-[max(1rem,env(safe-area-inset-right))] bottom-[calc(1rem+env(safe-area-inset-bottom))] z-20 grid size-14 place-items-center rounded-full bg-accent-solid text-accent-solid-fg shadow-float transition-colors duration-[120ms] hover:bg-accent-solid-hover shell:hidden [&_svg]:size-6"
    >
      <Plus aria-hidden />
    </MenuButton>
  )
}

/** Tablet: the list title is a menu of every filter, with counts. */
function FilterMenu({ vault, filter, label }: { vault: Vault; filter: VaultFilter; label: string }) {
  const navigate = route.useNavigate()
  return (
    <MenuButton
      label="Choose what to show"
      tooltip={false}
      align="start"
      aria-label={`${label}, choose what to show`}
      sections={filterGroups(vault, filter).map((group) => ({
        title: group.title,
        items: flattenOptions(group.options).map((option) => ({
          label: option.title ?? option.label,
          icon: <option.icon aria-hidden />,
          hint: option.count > 0 ? String(option.count) : undefined,
          checked: option.value === filter,
          onSelect: () => {
            navigate({ search: filterSearch(option.value) }).catch((error: unknown) => console.error(error))
          },
        })),
      }))}
      className="-ml-2 inline-flex h-9 max-w-full min-w-0 items-center gap-1 rounded-pn-3 px-2 text-left transition-colors duration-[120ms] hover:bg-hover aria-expanded:bg-hover"
    >
      <span className="truncate">{label}</span>
      <ChevronDown aria-hidden className="size-4 shrink-0 text-fg-muted" />
    </MenuButton>
  )
}

/**
 * Phone: the vaults (organizations, My vault), All, Favorites and the types as pills; More opens the drawer with
 * collections, folders and Trash.
 */
function FilterPills({ vault, filter }: { vault: Vault; filter: VaultFilter }) {
  const shell = useVaultShell()
  const types = filterGroups(vault, filter).find((group) => group.title === "Types")?.options ?? []
  const pillOptions = [...topPlaces(vault, filter), ...types]
  const inMore = !pillOptions.some((option) => option.value === filter)
  const current = filterOption(vault, filter)
  const rowRef = useRef<HTMLDivElement>(null)

  // The current pill stays in view.
  useEffect(() => {
    rowRef.current
      ?.querySelector<HTMLElement>('[aria-current="page"]')
      ?.scrollIntoView({ inline: "nearest", block: "nearest" })
  }, [filter])

  const pill =
    "inline-flex h-9 shrink-0 items-center gap-1.5 rounded-full border px-3 text-[13px] font-medium transition-colors duration-[120ms] pointer-coarse:h-11"
  const pillState = (active: boolean) =>
    active
      ? "border-transparent bg-accent-soft text-accent"
      : "border-line-strong text-fg-muted hover:bg-hover hover:text-fg"

  return (
    <nav aria-label="Filters" className="-mx-4 shell:hidden">
      <div ref={rowRef} className="flex gap-2 overflow-x-auto overscroll-x-contain px-4 pb-0.5 [scrollbar-width:none]">
        {pillOptions.map((option) => {
          const active = option.value === filter
          return (
            <Link
              key={option.value}
              to="/vault"
              search={filterSearch(option.value)}
              aria-current={active ? "page" : undefined}
              className={cn(pill, pillState(active))}
            >
              {option.value === "favorites" && <Star aria-hidden className="size-3.5" />}
              {option.label}
            </Link>
          )
        })}
        <button
          type="button"
          aria-haspopup="dialog"
          aria-current={inMore ? "page" : undefined}
          onClick={shell.openNav}
          className={cn(pill, pillState(inMore))}
        >
          {inMore && current ? (current.title ?? current.label) : "More"}
          <ChevronDown aria-hidden className="size-3.5" />
        </button>
      </div>
    </nav>
  )
}

/**
 * Where an organization's item lives, for its row: the collection (or "+n" more), else the organization. Left out
 * when the list is one collection already, where it would say the same thing on every row.
 */
function rowLocation(item: VaultItem, vault: Vault, filter: VaultFilter): string | null {
  const location = itemLocation(item, vault)
  if (!location) return null
  const [first, ...rest] = location.collections
  if (filter.startsWith("collection:") && location.collections.length <= 1) return null
  if (!first) return location.organization
  return rest.length > 0 ? `${first} +${rest.length}` : first
}

/** In the trash, a row says how long the item has been there instead of its username. */
function deletedSubtitle(deletedDate: string): string {
  const age = trashAge(deletedDate, Date.now())
  return `Deleted ${age === "today" || age === "yesterday" ? age : `${age} ago`}`
}

function ItemRow({ item, selected, location }: { item: VaultItem; selected: boolean; location: string | null }) {
  const subtitle = item.broken
    ? "Couldn't decrypt"
    : item.deletedDate
      ? deletedSubtitle(item.deletedDate)
      : itemSubtitle(item)
  return (
    <div
      className={cn(
        "pn-row relative flex h-14 cursor-pointer items-center gap-3 rounded-pn-3 px-3 transition-colors duration-[120ms]",
        selected ? "bg-row-selected" : "hover:bg-hover"
      )}
    >
      {selected && <span aria-hidden className="absolute inset-y-2 left-0 w-[3px] rounded-r-full bg-accent" />}
      <ItemIcon item={item} />
      <span className="flex min-w-0 flex-1 flex-col">
        <span title={item.name} className={cn("truncate text-sm font-medium", item.broken && "text-danger")}>
          {item.name}
        </span>
        {(subtitle || location) && (
          <span className="flex min-w-0 items-center gap-2 text-[13px] text-fg-muted">
            {subtitle && (
              <span title={subtitle} className="min-w-0 truncate">
                {subtitle}
              </span>
            )}
            {location && (
              <span
                title={location}
                className="ml-auto flex max-w-[55%] min-w-0 shrink-0 items-center gap-1 text-[12px] first:ml-0"
              >
                <FolderTree aria-hidden className="size-3 shrink-0" />
                <span className="sr-only">, in </span>
                <span className="truncate">{location}</span>
              </span>
            )}
          </span>
        )}
      </span>
      {(item.reprompt || item.favorite) && (
        <span className="flex shrink-0 items-center gap-1.5 text-fg-muted">
          {item.reprompt && (
            <>
              <Lock aria-hidden className="size-3.5" />
              <span className="sr-only">, protected</span>
            </>
          )}
          {item.favorite && (
            <>
              <Star aria-hidden className="size-3.5 fill-current" />
              <span className="sr-only">, favorite</span>
            </>
          )}
        </span>
      )}
    </div>
  )
}

function emptyState(filter: VaultFilter, query: string, label: string, onClear: () => void, scope: SearchScope | null) {
  if (query) {
    const widen = scope && !scope.widened && scope.everywhere > 0
    return (
      <EmptyState
        icon={SearchX}
        title={widen ? `No items in ${label} match “${query}”` : `No items match “${query}”`}
        action={
          widen ? (
            <Button variant="ghost" size="sm" onClick={() => scope.onWiden(true)}>
              Search all items ({scope.everywhere})
            </Button>
          ) : (
            <Button variant="ghost" size="sm" onClick={onClear}>
              Clear search
            </Button>
          )
        }
      >
        Search looks at names, usernames, websites, card brands and identity names.
      </EmptyState>
    )
  }
  if (filter === "trash") {
    return (
      <EmptyState icon={Trash2} title="Trash is empty">
        Deleted items stay here until you delete them for good.
      </EmptyState>
    )
  }
  if (filter === "favorites") {
    return (
      <EmptyState icon={Star} title="No favorites yet">
        Star an item to keep it here.
      </EmptyState>
    )
  }
  if (filter === "all") {
    return (
      <EmptyState icon={Inbox} title="No items yet">
        Items you add here, or in any Bitwarden app, appear after a sync.
      </EmptyState>
    )
  }
  return (
    <EmptyState icon={Inbox} title={`Nothing in ${label}`}>
      {filter.startsWith("folder:")
        ? "Move an item into this folder from its edit form."
        : filter.startsWith("collection:") || filter.startsWith("org:")
          ? "Items you add here, or that others share with you, appear after a sync."
          : filter === "my-vault"
            ? "Items only you can see. Add one, or keep everything in your organization."
            : "Items of this type appear here when you add one."}
    </EmptyState>
  )
}

/** On an organization's list, until its key's phrase is compared on this device: a quiet link to compare it. */
function KeyNudge({ vault, filter }: { vault: Vault; filter: VaultFilter }) {
  const shell = useVaultShell()
  const organization = filter.startsWith("org:")
    ? vault.organizations.find((candidate) => `org:${candidate.id}` === filter)
    : undefined
  if (!organization || !needsComparison(organization)) return null
  return (
    <>
      <span aria-hidden>·</span>
      <button
        type="button"
        onClick={() => shell.openOrgKey(organization.id)}
        className="relative rounded-pn-2 text-fg-muted underline decoration-line-strong underline-offset-2 hover:text-fg hover:decoration-current pointer-coarse:before:absolute pointer-coarse:before:-inset-x-2 pointer-coarse:before:-inset-y-3 pointer-coarse:before:content-['']"
      >
        Key not compared yet
      </button>
    </>
  )
}

/**
 * The searchable list of items. The list is one tab stop (`role="listbox"` with `aria-activedescendant`): ↑/↓,
 * Home/End and PageUp/PageDown move through it; side by side with the item, the item follows. Enter moves focus into
 * the item. Rows keep `content-visibility: auto`, so thousands of rows scroll smoothly; the focus ring is drawn inside
 * the active row, where the containment can't clip it.
 */
export function ItemList({
  vault,
  items,
  total,
  filter,
  query,
  onQueryChange,
  selectedId,
  onOpen,
  onCreate,
  sideBySide,
  searchScope,
  canCreate,
  syncAlert,
  listRef,
  className,
}: ItemListProps) {
  const searchRef = useRef<HTMLInputElement>(null)
  const headingId = useId()
  const singleKey = useSingleKeyShortcuts()
  // The keyboard cursor when it isn't on the selected item (nothing selected, or on a phone before Enter).
  const [cursorId, setCursorId] = useState<string | null>(null)
  const ids = items.map((item) => item.id)
  const active = activeIndex(ids, selectedId, cursorId)
  const activeId = active >= 0 ? ids[active] : undefined
  const option = filterOption(vault, filter)
  const label = option?.title ?? option?.label ?? "All items"

  // `/` focuses the search from anywhere outside a text field, unless single-key shortcuts are off.
  useEffect(() => {
    if (!singleKey) return
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key !== "/" || !isPlainKeyOutsideField(event)) return
      if (document.querySelector("dialog[open]")) return
      event.preventDefault()
      searchRef.current?.focus()
      searchRef.current?.select()
    }
    window.addEventListener("keydown", onKeyDown)
    return () => window.removeEventListener("keydown", onKeyDown)
  }, [singleKey])

  // The active row stays in view: on load (a deep link), after a search and while moving with the keyboard.
  useEffect(() => {
    if (activeId) document.getElementById(optionId(activeId))?.scrollIntoView({ block: "nearest" })
  }, [activeId, items.length])

  const moveTo = (index: number, by: OpenedBy) => {
    const id = ids[index]
    if (!id) return
    setCursorId(id)
    if (sideBySide || by === "enter") onOpen(id, by)
  }

  return (
    <section aria-labelledby={headingId} className={cn("flex min-h-0 flex-col bg-surface", className)}>
      <div className="flex shrink-0 flex-col gap-3 border-b px-4 pt-4 pb-3">
        <div className="flex items-start justify-between gap-3">
          <div className="flex min-w-0 flex-1 flex-col">
            <h1 id={headingId} className="min-w-0 text-[22px] leading-9 font-semibold shell:text-lg">
              <span className="block truncate shell:max-wide:hidden">{label}</span>
              <span className="hidden shell:max-wide:flex">
                <FilterMenu vault={vault} filter={filter} label={label} />
              </span>
            </h1>
            <p className="flex flex-wrap items-center gap-x-1.5 text-[13px] text-fg-muted">
              <span className="tabular-nums">{formatCount(items.length, total)}</span>
              <KeyNudge vault={vault} filter={filter} />
            </p>
          </div>
          {filter !== "trash" && canCreate && <NewItemButton onCreate={onCreate} />}
        </div>
        <div className="relative">
          <Search
            aria-hidden
            className="pointer-events-none absolute top-1/2 left-3 size-4 -translate-y-1/2 text-fg-muted"
          />
          <input
            ref={searchRef}
            type="search"
            aria-label="Search items"
            aria-keyshortcuts={singleKey ? "/" : undefined}
            value={query}
            placeholder={filter === "all" ? "Search items" : `Search ${label}`}
            autoComplete="off"
            spellCheck={false}
            onChange={(event) => {
              onQueryChange(event.target.value)
              setCursorId(null)
            }}
            onKeyDown={(event) => {
              if (event.key === "Escape" && query) {
                event.preventDefault()
                onQueryChange("")
              } else if (event.key === "ArrowDown" && ids.length > 0) {
                event.preventDefault()
                listRef.current?.focus()
                if (active < 0) moveTo(0, "arrow")
              }
            }}
            className="h-10 w-full rounded-pn-3 border border-line-strong bg-surface pr-9 pl-9 text-base text-fg transition-[border-color,box-shadow] duration-[120ms] placeholder:text-fg-subtle hover:border-hover-line pointer-fine:text-sm pointer-coarse:h-11 [&::-webkit-search-cancel-button]:hidden"
          />
          {singleKey && <Kbd className="absolute top-1/2 right-3 -translate-y-1/2">/</Kbd>}
        </div>
        {query && searchScope && <ScopeLine scope={searchScope} shown={items.length} />}
        <FilterPills vault={vault} filter={filter} />
        {syncAlert}
      </div>

      {items.length === 0 ? (
        <div className="min-h-0 flex-1 overflow-y-auto">
          {emptyState(
            filter,
            query,
            label,
            () => {
              onQueryChange("")
              searchRef.current?.focus()
            },
            searchScope
          )}
        </div>
      ) : (
        <ul
          ref={listRef}
          role="listbox"
          aria-labelledby={headingId}
          aria-activedescendant={activeId ? optionId(activeId) : undefined}
          tabIndex={0}
          data-focus-ring="none"
          onFocus={(event) => {
            if (event.target === event.currentTarget && active < 0 && ids[0]) setCursorId(ids[0])
          }}
          onKeyDown={(event) => {
            if (event.key === "Enter") {
              event.preventDefault()
              if (activeId) onOpen(activeId, "enter")
              return
            }
            const next = listKeyTarget(event.key, active, ids.length)
            if (next === null) return
            event.preventDefault()
            moveTo(next, "arrow")
          }}
          className={cn(
            "pn-listbox min-h-0 flex-1 overflow-y-auto p-2 pb-[calc(0.5rem+env(safe-area-inset-bottom))] outline-none",
            // Phone: the last row scrolls clear of the floating New item button.
            filter !== "trash" && canCreate && "max-shell:pb-[calc(5.5rem+env(safe-area-inset-bottom))]"
          )}
        >
          {items.map((item) => (
            <li
              key={item.id}
              id={optionId(item.id)}
              role="option"
              aria-selected={item.id === selectedId}
              data-active={item.id === activeId || undefined}
              onClick={() => {
                setCursorId(item.id)
                onOpen(item.id, "click")
              }}
              className="[contain-intrinsic-size:auto_56px] [content-visibility:auto]"
            >
              <ItemRow item={item} selected={item.id === selectedId} location={rowLocation(item, vault, filter)} />
            </li>
          ))}
        </ul>
      )}
      {filter !== "trash" && canCreate && <NewItemFab onCreate={onCreate} />}
    </section>
  )
}
