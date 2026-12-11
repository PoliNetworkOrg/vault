import { getRouteApi, useNavigate } from "@tanstack/react-router"
import {
  ArrowLeft,
  ChevronRight,
  Clipboard,
  ExternalLink,
  KeyRound,
  Keyboard,
  Lock,
  LogOut,
  type LucideIcon,
  Monitor,
  Moon,
  PanelRightOpen,
  RefreshCw,
  Search,
  Settings,
  Sun,
  User,
} from "lucide-react"
import { type ReactNode, useEffect, useId, useMemo, useRef, useState } from "react"
import { createPortal } from "react-dom"

import { Kbd } from "@/components/ui/kbd"
import { cn } from "@/lib/cn"
import { copyValue } from "@/lib/copy"
import { generateTotp } from "@/lib/crypto/totp"
import { lock, signOut } from "@/lib/session"
import { setThemePreference } from "@/lib/theme"
import type { Vault, VaultItem } from "@/lib/vault/decrypt"
import { itemSubtitle, matchesQuery } from "@/lib/vault/filter"
import { safeHref } from "@/lib/vault/validate"

import { ItemIcon } from "./item-icon"
import { filterGroups, flattenOptions } from "./nav"
import { useVaultShell } from "./shell-context"
import { filterSearch } from "./sidebar"
import { parseTotpSafely } from "./totp-code"

const route = getRouteApi("/vault")
const MAX_ITEMS = 8

interface Entry {
  id: string
  section: "Items" | "Filters" | "Actions" | "Item"
  label: string
  hint?: string
  icon: ReactNode
  item?: VaultItem
  run: () => void
}

/** The actions on one item, reached with → or Tab. Protected items only open: nothing is copied before the password. */
function itemActions(item: VaultItem, openItem: () => void, close: () => void): Entry[] {
  const entries: Entry[] = [
    { id: "open", section: "Item", label: "Open item", icon: <PanelRightOpen aria-hidden />, run: openItem },
  ]
  if (item.reprompt || item.broken) return entries
  const copy = (value: string, label: string) => () => {
    close()
    void copyValue(value, label)
  }
  const login = item.login
  if (login?.username) {
    entries.push({
      id: "username",
      section: "Item",
      label: "Copy username",
      icon: <User aria-hidden />,
      run: copy(login.username, "Username"),
    })
  }
  if (login?.password && item.viewPassword) {
    entries.push({
      id: "password",
      section: "Item",
      label: "Copy password",
      icon: <KeyRound aria-hidden />,
      run: copy(login.password, "Password"),
    })
  }
  const totp = login?.totp && item.viewPassword ? parseTotpSafely(login.totp) : null
  if (totp) {
    entries.push({
      id: "totp",
      section: "Item",
      label: "Copy verification code",
      icon: <Clipboard aria-hidden />,
      run: () => {
        close()
        generateTotp(totp, Date.now()).then(
          (code) => void copyValue(code, "Verification code"),
          (error: unknown) => console.error(error)
        )
      },
    })
  }
  const href = login?.uris.map(safeHref).find(Boolean)
  if (href) {
    entries.push({
      id: "website",
      section: "Item",
      label: "Open website",
      icon: <ExternalLink aria-hidden />,
      run: () => {
        close()
        window.open(href, "_blank", "noopener,noreferrer")
      },
    })
  }
  if (item.card?.number && item.viewPassword) {
    entries.push({
      id: "number",
      section: "Item",
      label: "Copy card number",
      icon: <Clipboard aria-hidden />,
      run: copy(item.card.number, "Card number"),
    })
  }
  return entries
}

const themeIcons: Record<"system" | "light" | "dark", LucideIcon> = { system: Monitor, light: Sun, dark: Moon }

/**
 * One keyboard entry point for items, filters and app actions (⌘K / Ctrl+K). Items match like the list's search; an
 * item's actions (copy username, password or code, open the website) open with → or Tab and close with ← or Esc. The
 * palette never shows a secret value. Loaded only when first opened.
 */
export function CommandPalette({
  vault,
  onClose,
  onOpenItem,
}: {
  vault: Vault
  onClose: () => void
  onOpenItem: (id: string) => void
}) {
  const dialogRef = useRef<HTMLDialogElement>(null)
  const inputRef = useRef<HTMLInputElement>(null)
  const listId = useId()
  const [query, setQuery] = useState("")
  const [active, setActive] = useState(0)
  const [focusItem, setFocusItem] = useState<VaultItem | null>(null)
  const shell = useVaultShell()
  const navigate = useNavigate()
  const vaultNavigate = route.useNavigate()

  useEffect(() => {
    const dialog = dialogRef.current
    if (dialog && !dialog.open) dialog.showModal()
    return () => dialog?.close()
  }, [])

  const entries = useMemo<Entry[]>(() => {
    if (focusItem) return itemActions(focusItem, () => onOpenItem(focusItem.id), onClose)
    const text = query.trim().toLowerCase()
    const matches = (label: string) => !text || text.split(/\s+/).every((word) => label.toLowerCase().includes(word))
    const items = text
      ? vault.items
          .filter((item) => item.deletedDate === null && matchesQuery(item, text))
          .slice(0, MAX_ITEMS)
          .map<Entry>((item) => ({
            id: `item-${item.id}`,
            section: "Items",
            label: item.name,
            hint: itemSubtitle(item) ?? undefined,
            icon: <ItemIcon item={item} size="sm" />,
            item,
            run: () => onOpenItem(item.id),
          }))
      : []
    const filters = filterGroups(vault)
      .flatMap((group) => flattenOptions(group.options))
      .filter((option) => matches(`go to ${option.title ?? option.label}`))
      .map<Entry>((option) => ({
        id: `filter-${option.value}`,
        section: "Filters",
        label: `Go to ${option.title ?? option.label}`,
        hint: option.count ? String(option.count) : undefined,
        icon: <option.icon aria-hidden />,
        run: () => {
          onClose()
          void vaultNavigate({ search: filterSearch(option.value) })
        },
      }))
    const allActions: Entry[] = [
      { id: "lock", section: "Actions", label: "Lock the vault", icon: <Lock aria-hidden />, run: lock },
      {
        id: "sync",
        section: "Actions",
        label: "Sync now",
        icon: <RefreshCw aria-hidden />,
        run: () => {
          onClose()
          shell.sync()
        },
      },
      {
        id: "settings",
        section: "Actions",
        label: "Open settings",
        icon: <Settings aria-hidden />,
        run: () => {
          onClose()
          void navigate({ to: "/settings" })
        },
      },
      {
        id: "shortcuts",
        section: "Actions",
        label: "Show keyboard shortcuts",
        icon: <Keyboard aria-hidden />,
        run: () => {
          onClose()
          shell.openShortcuts()
        },
      },
      ...(["system", "light", "dark"] as const).map<Entry>((theme) => {
        const Icon = themeIcons[theme]
        return {
          id: `theme-${theme}`,
          section: "Actions",
          label: theme === "system" ? "Use the system theme" : `Use the ${theme} theme`,
          icon: <Icon aria-hidden />,
          run: () => {
            setThemePreference(theme)
            onClose()
          },
        }
      }),
      { id: "sign-out", section: "Actions", label: "Sign out", icon: <LogOut aria-hidden />, run: signOut },
    ]
    const actions = allActions.filter((action) => matches(action.label))
    return [...items, ...(text ? filters.slice(0, 6) : filters.slice(0, 4)), ...actions]
  }, [vault, query, focusItem, onClose, onOpenItem, shell, navigate, vaultNavigate])

  const current = Math.min(active, Math.max(0, entries.length - 1))
  const optionId = (entry: Entry) => `${listId}-${entry.id}`

  useEffect(() => {
    const entry = entries[current]
    if (entry) document.getElementById(optionId(entry))?.scrollIntoView({ block: "nearest" })
  })

  const enterItem = (item: VaultItem) => {
    setFocusItem(item)
    setActive(0)
  }

  return createPortal(
    <dialog
      ref={dialogRef}
      aria-label="Command palette"
      onCancel={(event) => {
        event.preventDefault()
        if (focusItem) setFocusItem(null)
        else if (query) setQuery("")
        else onClose()
      }}
      onClick={(event) => {
        if (event.target === event.currentTarget) onClose()
      }}
      className="pn-dialog m-0 h-dvh max-h-none w-full max-w-none overflow-hidden bg-surface-raised p-0 text-fg backdrop:bg-scrim shell:mx-auto shell:mt-[15dvh] shell:h-auto shell:max-h-[min(70dvh,560px)] shell:w-[calc(100%-2rem)] shell:max-w-[560px] shell:rounded-pn-6 shell:border shell:shadow-modal"
    >
      <div className="flex h-full max-h-[inherit] flex-col pt-[env(safe-area-inset-top)] shell:pt-0">
        <div className="flex h-[52px] shrink-0 items-center gap-2 border-b px-4 pointer-coarse:h-14">
          {focusItem ? (
            <button
              type="button"
              aria-label="Back to the results"
              onClick={() => setFocusItem(null)}
              className="-ml-1 grid size-8 shrink-0 place-items-center rounded-pn-2 text-fg-muted hover:bg-hover hover:text-fg pointer-coarse:-ml-2.5 pointer-coarse:size-11"
            >
              <ArrowLeft aria-hidden className="size-4" />
            </button>
          ) : (
            <Search aria-hidden className="size-4 shrink-0 text-fg-muted" />
          )}
          <input
            ref={inputRef}
            autoFocus
            role="combobox"
            aria-expanded="true"
            aria-controls={listId}
            aria-autocomplete="list"
            aria-activedescendant={entries[current] ? optionId(entries[current]) : undefined}
            aria-label={focusItem ? `Actions for ${focusItem.name}` : "Search items, folders and actions"}
            placeholder={focusItem ? focusItem.name : "Search items, folders and actions"}
            readOnly={focusItem !== null}
            value={focusItem ? "" : query}
            autoComplete="off"
            spellCheck={false}
            onChange={(event) => {
              setQuery(event.target.value)
              setActive(0)
            }}
            onKeyDown={(event) => {
              const entry = entries[current]
              if (event.key === "ArrowDown") setActive((current + 1) % Math.max(1, entries.length))
              else if (event.key === "ArrowUp") setActive((current - 1 + entries.length) % Math.max(1, entries.length))
              else if (event.key === "Enter") entry?.run()
              else if ((event.key === "ArrowRight" || event.key === "Tab") && entry?.item && !event.shiftKey)
                enterItem(entry.item)
              else if ((event.key === "ArrowLeft" || (event.key === "Backspace" && focusItem)) && focusItem)
                setFocusItem(null)
              else return
              event.preventDefault()
            }}
            className="h-full min-w-0 flex-1 bg-transparent text-base outline-none placeholder:text-fg-subtle read-only:placeholder:text-fg pointer-fine:text-[15px] focus-visible:shadow-none"
          />
          <button
            type="button"
            onClick={onClose}
            className="-mr-2 h-11 shrink-0 rounded-pn-2 px-3 text-sm font-medium text-accent hover:bg-hover pointer-fine:hidden"
          >
            Cancel
          </button>
          <Kbd className="pointer-coarse:hidden">Esc</Kbd>
        </div>
        <ul id={listId} role="listbox" aria-label="Results" className="min-h-0 flex-1 overflow-y-auto p-2">
          {entries.length === 0 && (
            <li role="presentation" className="px-3 py-8 text-center text-[13px] text-fg-muted">
              No items or actions match
            </li>
          )}
          {entries.map((entry, index) => {
            const heading = index === 0 || entries[index - 1]?.section !== entry.section
            return (
              <li key={entry.id} role="presentation">
                {heading && entry.section !== "Item" && (
                  <div role="presentation" className="px-3 pt-2 pb-1 text-[12px] font-medium text-fg-muted">
                    {entry.section}
                  </div>
                )}
                <div
                  id={optionId(entry)}
                  role="option"
                  aria-selected={index === current}
                  onPointerMove={() => setActive(index)}
                  onClick={() => entry.run()}
                  className={cn(
                    "flex min-h-11 cursor-pointer items-center gap-3 rounded-pn-3 px-3 text-sm [&_svg]:size-4 [&_svg]:shrink-0 [&_svg]:text-fg-muted",
                    index === current && "bg-hover"
                  )}
                >
                  <span className="grid w-6 shrink-0 place-items-center">{entry.icon}</span>
                  <span className="min-w-0 flex-1 truncate font-medium">{entry.label}</span>
                  {entry.hint && (
                    <span className="max-w-[40%] shrink-0 truncate text-[13px] text-fg-muted">{entry.hint}</span>
                  )}
                  {entry.item && (
                    <button
                      type="button"
                      tabIndex={-1}
                      aria-label={`Actions for ${entry.label}`}
                      onClick={(event) => {
                        event.stopPropagation()
                        enterItem(entry.item!)
                        inputRef.current?.focus()
                      }}
                      className="-mr-1 grid size-8 place-items-center rounded-pn-2 hover:bg-surface pointer-coarse:-mr-3 pointer-coarse:size-11"
                    >
                      <ChevronRight aria-hidden />
                    </button>
                  )}
                </div>
              </li>
            )
          })}
        </ul>
        <div className="hidden shrink-0 items-center gap-4 border-t px-4 py-2 text-[12px] text-fg-muted pointer-fine:flex">
          <span className="flex items-center gap-1">
            <Kbd>↑</Kbd>
            <Kbd>↓</Kbd> move
          </span>
          <span className="flex items-center gap-1">
            <Kbd>Enter</Kbd> open
          </span>
          <span className="flex items-center gap-1">
            <Kbd>→</Kbd> item actions
          </span>
        </div>
      </div>
    </dialog>,
    document.body
  )
}
