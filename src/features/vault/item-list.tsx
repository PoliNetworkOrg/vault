import { Link, getRouteApi } from "@tanstack/react-router"
import { ChevronDown, Inbox, Lock, Plus, Search, SearchX, Star, Trash2 } from "lucide-react"
import { type ReactNode, type RefObject, useEffect, useId, useRef, useState } from "react"

import { Button } from "@/components/ui/button"
import { Dialog } from "@/components/ui/dialog"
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

import { ItemIcon } from "./item-icon"
import { filterGroups, filterOption, typeIcons } from "./nav"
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
  syncAlert?: ReactNode
  listRef: RefObject<HTMLUListElement | null>
  className?: string
}

const route = getRouteApi("/vault")

export const optionId = (id: string) => `item-option-${id}`

function NewItemButton({ onCreate }: { onCreate: (type: CreatableType) => void }) {
  return (
    <MenuButton
      label="New item"
      tooltip={false}
      items={creatableTypes.map((type) => {
        const Icon = typeIcons[type]
        return { label: typeLabels[type].singular, icon: <Icon aria-hidden />, onSelect: () => onCreate(type) }
      })}
      className="inline-flex h-9 shrink-0 items-center gap-1.5 rounded-pn-3 bg-accent-solid pr-3 pl-2.5 text-[13px] font-medium text-accent-solid-fg transition-colors duration-[120ms] hover:bg-accent-solid-hover active:translate-y-px pointer-coarse:h-11 [&_svg]:size-4"
    >
      <Plus aria-hidden /> New item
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
        items: group.options.map((option) => ({
          label: option.label,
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

/** Phone: All, Favorites and the types as pills; folders, collections and Trash behind More. */
function FilterPills({ vault, filter }: { vault: Vault; filter: VaultFilter }) {
  const [moreOpen, setMoreOpen] = useState(false)
  const groups = filterGroups(vault, filter)
  const pills = groups.filter((group) => !group.title || group.title === "Types").flatMap((group) => group.options)
  const pillOptions = pills.filter((option) => option.value !== "trash")
  const moreGroups = groups.filter((group) => group.title && group.title !== "Types")
  const trash = groups.at(-1)?.options.find((option) => option.value === "trash")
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
    "inline-flex h-9 shrink-0 items-center gap-1.5 rounded-full border px-3 text-[13px] font-medium transition-colors duration-[120ms] pointer-coarse:h-10"
  const pillState = (active: boolean) =>
    active
      ? "border-transparent bg-accent-soft text-accent"
      : "border-line-strong text-fg-muted hover:bg-hover hover:text-fg"

  return (
    <>
      <nav aria-label="Filters" className="-mx-4 shell:hidden">
        <div ref={rowRef} className="flex gap-2 overflow-x-auto px-4 pb-0.5 [scrollbar-width:none]">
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
            onClick={() => setMoreOpen(true)}
            className={cn(pill, pillState(inMore))}
          >
            {inMore && current ? current.label : "More"}
            <ChevronDown aria-hidden className="size-3.5" />
          </button>
        </div>
      </nav>
      <Dialog open={moreOpen} onClose={() => setMoreOpen(false)} title="Show" closeButton>
        <nav aria-label="More filters" className="-mx-2 flex flex-col gap-4">
          {[...moreGroups, ...(trash ? [{ title: undefined, options: [trash] }] : [])].map((group, index) => (
            <div key={group.title ?? index} className="flex flex-col">
              {group.title && (
                <h3 className="px-3 pb-1 text-[11px] font-medium tracking-[0.04em] text-fg-muted uppercase">
                  {group.title}
                </h3>
              )}
              {group.options.map((option) => {
                const active = option.value === filter
                return (
                  <Link
                    key={option.value}
                    to="/vault"
                    search={filterSearch(option.value)}
                    aria-current={active ? "page" : undefined}
                    onClick={() => setMoreOpen(false)}
                    className={cn(
                      "flex h-11 items-center gap-3 rounded-pn-3 px-3 font-medium",
                      active ? "bg-nav-active text-fg" : "text-fg-muted hover:bg-hover hover:text-fg"
                    )}
                  >
                    <option.icon aria-hidden className={cn("size-4", active && "text-accent")} />
                    <span className="min-w-0 flex-1 truncate">{option.label}</span>
                    <span className="font-mono text-[12px] text-fg-muted tabular-nums">{option.count || ""}</span>
                  </Link>
                )
              })}
            </div>
          ))}
        </nav>
      </Dialog>
    </>
  )
}

/** In the trash, a row says how long the item has been there instead of its username. */
function deletedSubtitle(deletedDate: string): string {
  const age = trashAge(deletedDate, Date.now())
  return `Deleted ${age === "today" || age === "yesterday" ? age : `${age} ago`}`
}

function ItemRow({ item, selected }: { item: VaultItem; selected: boolean }) {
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
        {subtitle && (
          <span title={subtitle} className="truncate text-[13px] text-fg-muted">
            {subtitle}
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

function emptyState(filter: VaultFilter, query: string, label: string, onClear: () => void) {
  if (query) {
    return (
      <EmptyState
        icon={SearchX}
        title={`No items match “${query}”`}
        action={
          <Button variant="ghost" size="sm" onClick={onClear}>
            Clear search
          </Button>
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
        : filter.startsWith("collection:")
          ? "Items shared with this collection appear here after a sync."
          : "Items of this type appear here when you add one."}
    </EmptyState>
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
  const label = option?.label ?? "All items"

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
            <p className="text-[13px] text-fg-muted tabular-nums">{formatCount(items.length, total)}</p>
          </div>
          {filter !== "trash" && <NewItemButton onCreate={onCreate} />}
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
            placeholder="Search items"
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
        <FilterPills vault={vault} filter={filter} />
        {syncAlert}
      </div>

      {items.length === 0 ? (
        <div className="min-h-0 flex-1 overflow-y-auto">
          {emptyState(filter, query, label, () => {
            onQueryChange("")
            searchRef.current?.focus()
          })}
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
          className="pn-listbox min-h-0 flex-1 overflow-y-auto p-2 pb-[calc(0.5rem+env(safe-area-inset-bottom))] outline-none"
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
              <ItemRow item={item} selected={item.id === selectedId} />
            </li>
          ))}
        </ul>
      )}
    </section>
  )
}
