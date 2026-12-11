import { Link } from "@tanstack/react-router"
import {
  ChevronRight,
  Command,
  FingerprintPattern,
  Lock,
  Menu,
  Search,
  ShieldQuestionMark,
  TriangleAlert,
  X,
} from "lucide-react"
import { useEffect, useId, useRef } from "react"
import { createPortal } from "react-dom"

import { IconButton } from "@/components/ui/button"
import { Kbd } from "@/components/ui/kbd"
import { cn } from "@/lib/cn"
import { lock } from "@/lib/session"
import type { Vault } from "@/lib/vault/decrypt"
import type { VaultFilter } from "@/lib/vault/filter"

import { AccountMenu } from "./account-menu"
import { Brand, Logo } from "./brand"
import { type FilterOption, filterGroups, flattenOptions, topPlaces } from "./nav"
import { setExpanded, useExpandedPlaces } from "./nav-memory"
import { needsComparison } from "./org-fingerprint"
import { useVaultShell } from "./shell-context"

/**
 * The search for a filter link: changing the filter closes the open item and any form. The filter is always
 * explicit, "all" included: a URL without one opens where the vault last was on this device (`nav-memory.ts`).
 */
export function filterSearch(value: VaultFilter) {
  return (prev: Record<string, unknown>) => ({
    ...prev,
    filter: value,
    item: undefined,
    edit: undefined,
    create: undefined,
  })
}

/** The 3px accent bar on the active place, on the edge of the sidebar or the rail. */
function ActiveBar() {
  return <span aria-hidden className="absolute inset-y-2 left-0 w-[3px] rounded-r-full bg-accent" />
}

const isMac = typeof navigator !== "undefined" && /Mac|iPhone|iPad/.test(navigator.platform)
export const modKey = isMac ? "⌘" : "Ctrl"

/** Whether a nested place shows its children: the user's choice, else open for organizations and for the branch
 * holding the current filter. */
function isExpanded(option: FilterOption, filter: VaultFilter, choices: Readonly<Record<string, boolean>>): boolean {
  const chosen = choices[option.value]
  if (chosen !== undefined) return chosen
  if (option.value.startsWith("org:")) return true
  return flattenOptions(option.children ?? []).some((child) => child.value === filter)
}

function NavLink({
  option,
  filter,
  depth,
  vault,
  onNavigate,
  expandable,
}: {
  option: FilterOption
  filter: VaultFilter
  depth: number
  vault: Vault
  onNavigate?: () => void
  /** The group has nested places: rows without children keep the toggle's space, so icons line up. */
  expandable: boolean
}) {
  const choices = useExpandedPlaces()
  const active = option.value === filter
  const children = option.children ?? []
  const open = children.length > 0 && isExpanded(option, filter, choices)
  const groupId = useId()
  const shell = useVaultShell()
  const organization = option.value.startsWith("org:")
    ? vault.organizations.find((candidate) => `org:${candidate.id}` === option.value)
    : undefined
  const changedKey = organization?.trust.status === "changed"
  const nudge = organization !== undefined && needsComparison(organization)
  return (
    <>
      <div
        className={cn(
          "group/place relative flex h-9 shrink-0 items-center rounded-pn-3 text-[13px] font-medium transition-colors duration-[120ms] pointer-coarse:h-11 pointer-coarse:text-sm",
          active ? "bg-nav-active text-fg" : "text-fg-muted hover:bg-hover hover:text-fg"
        )}
        style={{ paddingLeft: depth * 16 }}
      >
        {active && <ActiveBar />}
        {children.length > 0 ? (
          <button
            type="button"
            aria-expanded={open}
            aria-controls={groupId}
            aria-label={`${open ? "Collapse" : "Expand"} ${option.title ?? option.label}`}
            onClick={() => setExpanded(option.value, !open)}
            className="grid h-full w-7 shrink-0 place-items-center rounded-pn-3 text-fg-muted hover:text-fg pointer-coarse:w-9"
          >
            <ChevronRight
              aria-hidden
              className={cn("size-3.5 transition-transform duration-[120ms]", open && "rotate-90")}
            />
          </button>
        ) : (
          expandable && <span aria-hidden className="w-7 shrink-0 pointer-coarse:w-9" />
        )}
        <Link
          to="/vault"
          search={filterSearch(option.value)}
          aria-current={active ? "page" : undefined}
          title={option.title}
          onClick={onNavigate}
          className={cn("flex h-full min-w-0 flex-1 items-center gap-2.5 rounded-pn-3 pr-3", !expandable && "pl-3")}
        >
          <option.icon aria-hidden className={cn("size-4 shrink-0", active && "text-accent")} />
          <span className="min-w-0 flex-1 truncate">{option.label}</span>
          {changedKey && (
            <>
              <TriangleAlert aria-hidden className="size-3.5 shrink-0 text-danger" />
              <span className="sr-only">, its key changed</span>
            </>
          )}
          {option.count > 0 && (
            <span className="font-mono text-[12px] font-normal text-fg-muted tabular-nums">
              <span className="sr-only">, </span>
              {option.count}
              <span className="sr-only"> {option.count === 1 ? "item" : "items"}</span>
            </span>
          )}
        </Link>
        {organization && organization.trust.status !== "unavailable" && (
          // The key's fingerprint phrase. Until it is compared on this device the button stays visible, the nudge;
          // afterwards it shows on hover and focus only (always on touch).
          <button
            type="button"
            onClick={() => shell.openOrgKey(organization.id)}
            aria-label={`${organization.name}'s key fingerprint${nudge ? ", not compared yet" : ""}`}
            data-tooltip={nudge ? "Key not compared yet" : "Key fingerprint"}
            className={cn(
              "-ml-1 grid h-full w-7 shrink-0 place-items-center rounded-pn-3 text-fg-muted transition-[color,opacity] duration-[120ms] hover:text-fg pointer-coarse:w-9",
              !nudge &&
                "can-hover:opacity-0 can-hover:group-hover/place:opacity-100 can-hover:group-focus-within/place:opacity-100"
            )}
          >
            {nudge ? (
              <ShieldQuestionMark aria-hidden className="size-3.5" />
            ) : (
              <FingerprintPattern aria-hidden className="size-3.5" />
            )}
          </button>
        )}
      </div>
      {open && (
        <div id={groupId} role="group" aria-label={option.title ?? option.label} className="flex flex-col">
          {children.map((child) => (
            <NavLink
              key={child.value}
              option={child}
              filter={filter}
              depth={depth + 1}
              vault={vault}
              onNavigate={onNavigate}
              expandable
            />
          ))}
        </div>
      )}
    </>
  )
}

/**
 * Every place to look, grouped as in `filterGroups`, with counts: the desktop sidebar and the phone's drawer. An
 * organization holds its collections, nested by name and collapsible. Trash sits at the bottom. `onNavigate` runs
 * after a link is followed (the drawer closes).
 */
function NavGroups({
  vault,
  filter,
  onNavigate,
  className,
}: {
  vault: Vault
  filter: VaultFilter
  onNavigate?: () => void
  className?: string
}) {
  const groups = filterGroups(vault, filter)
  const idPrefix = useId()
  return (
    <nav aria-label="Vault" className={cn("flex min-h-0 flex-1 flex-col gap-4 overflow-y-auto", className)}>
      {groups.map((group, index) => {
        const isTrash = group.options.length === 1 && group.options[0]?.value === "trash"
        const titleId = `${idPrefix}-group-${index}`
        const expandable = group.options.some((option) => option.children)
        return (
          <div
            key={group.title ?? index}
            role="group"
            aria-labelledby={group.title ? titleId : undefined}
            className={cn("flex flex-col", isTrash && "mt-auto border-t pt-3")}
          >
            {group.title && (
              <h2
                id={titleId}
                className="truncate px-3 pt-1 pb-1.5 text-[11px] font-medium tracking-[0.04em] text-fg-muted uppercase"
              >
                {group.title}
              </h2>
            )}
            {group.options.map((option) => (
              <NavLink
                key={option.value}
                option={option}
                filter={filter}
                depth={0}
                vault={vault}
                onNavigate={onNavigate}
                expandable={expandable}
              />
            ))}
          </div>
        )
      })}
    </nav>
  )
}

/** Desktop (from 1100px): places with counts, then the account and Lock. */
export function Sidebar({ vault, filter, className }: { vault: Vault; filter: VaultFilter; className?: string }) {
  const shell = useVaultShell()
  return (
    <aside className={cn("w-60 shrink-0 flex-col border-r bg-panel", className)}>
      <div className="flex h-16 shrink-0 items-center justify-between pr-3 pl-5">
        <Brand />
        <button
          type="button"
          onClick={shell.openPalette}
          aria-label="Search everything"
          aria-keyshortcuts="Meta+K Control+K"
          data-tooltip={`Search everything (${modKey} K)`}
          className="inline-flex h-8 items-center gap-1 rounded-pn-3 px-2 text-fg-muted transition-colors duration-[120ms] hover:bg-hover hover:text-fg"
        >
          <Search aria-hidden className="size-4" />
          <Kbd className="h-[18px] border-line">{isMac ? <Command className="size-3" /> : "Ctrl"}</Kbd>
          <Kbd className="h-[18px] border-line">K</Kbd>
        </button>
      </div>
      <NavGroups vault={vault} filter={filter} className="px-3 pb-4" />
      <div className="flex shrink-0 items-center gap-1 border-t p-2">
        <AccountMenu variant="sidebar" />
        <IconButton label="Lock" onClick={lock}>
          <Lock />
        </IconButton>
      </div>
    </aside>
  )
}

/** Tablet (760–1099px): a 64px rail. Folders, types and the rest are in the list title's menu. */
export function Rail({ vault, filter, className }: { vault: Vault; filter: VaultFilter; className?: string }) {
  const shell = useVaultShell()
  const places = topPlaces(vault, filter)
  return (
    <nav aria-label="Vault" className={cn("w-16 shrink-0 flex-col items-center gap-1 border-r bg-nav py-3", className)}>
      <Link
        to="/vault"
        search={filterSearch("all")}
        aria-label="All items"
        data-tooltip="All items"
        data-tooltip-side="right"
        className="mb-1 grid size-10 place-items-center rounded-pn-3 hover:bg-hover"
      >
        <Logo />
      </Link>
      <IconButton
        label={`Search everything (${modKey} K)`}
        tooltipSide="right"
        aria-keyshortcuts="Meta+K Control+K"
        onClick={shell.openPalette}
        className="[&_svg]:size-5"
      >
        <Search />
      </IconButton>
      <span aria-hidden className="my-1 h-px w-8 bg-line" />
      {places.map((option) => {
        const active = option.value === filter
        return (
          <Link
            key={option.value}
            to="/vault"
            search={filterSearch(option.value)}
            aria-label={option.label}
            aria-current={active ? "page" : undefined}
            data-tooltip={option.label}
            data-tooltip-side="right"
            className={cn(
              "relative grid size-10 place-items-center rounded-pn-3 transition-colors duration-[120ms]",
              active ? "bg-nav-active text-accent" : "text-fg-muted hover:bg-hover hover:text-fg"
            )}
          >
            {active && <span aria-hidden className="absolute inset-y-2 -left-3 w-[3px] rounded-r-full bg-accent" />}
            <option.icon aria-hidden className="size-5" />
          </Link>
        )
      })}
      <div className="mt-auto flex flex-col items-center gap-1">
        <IconButton label="Lock" tooltipSide="right" onClick={lock} className="[&_svg]:size-5">
          <Lock />
        </IconButton>
        <AccountMenu variant="avatar" />
      </div>
    </nav>
  )
}

/** Phone (below 760px): the drawer's button and the logo, then search, Lock and the account. */
export function TopBar({ className }: { className?: string }) {
  const shell = useVaultShell()
  return (
    <header
      className={cn(
        "box-content flex h-14 shrink-0 items-center gap-1 border-b bg-nav px-2 pt-[env(safe-area-inset-top)]",
        className
      )}
    >
      <IconButton label="Open navigation" aria-haspopup="dialog" onClick={shell.openNav} className="[&_svg]:size-5">
        <Menu />
      </IconButton>
      <Brand />
      <div className="ml-auto flex items-center gap-0.5">
        <IconButton label="Search everything" onClick={shell.openPalette} className="[&_svg]:size-5">
          <Search />
        </IconButton>
        <IconButton label="Lock" onClick={lock} className="[&_svg]:size-5">
          <Lock />
        </IconButton>
        <AccountMenu variant="avatar" />
      </div>
    </header>
  )
}

/**
 * Phone: the sidebar as a drawer from the left, opened from the top bar's menu button or the More pill. A native
 * modal `<dialog>`, so focus is trapped, the page behind is inert, Esc closes it and focus returns to the button that
 * opened it. Following a link closes it; so does a click on the scrim.
 */
export function NavDrawer({
  vault,
  filter,
  open,
  onClose,
}: {
  vault: Vault
  filter: VaultFilter
  open: boolean
  onClose: () => void
}) {
  const ref = useRef<HTMLDialogElement>(null)
  const titleId = useId()

  useEffect(() => {
    const dialog = ref.current
    if (!dialog) return
    if (open && !dialog.open) {
      dialog.showModal()
      // Start where the user is: on the current place, not on the close button.
      dialog.querySelector<HTMLElement>('[aria-current="page"]')?.focus()
    } else if (!open && dialog.open) dialog.close()
  }, [open])

  return createPortal(
    <dialog
      ref={ref}
      aria-labelledby={titleId}
      onCancel={(event) => {
        event.preventDefault()
        onClose()
      }}
      onClick={(event) => {
        if (event.target === event.currentTarget) onClose()
      }}
      onKeyDown={(event) => event.stopPropagation()}
      className="pn-drawer m-0 h-dvh max-h-none w-[min(20rem,calc(100vw-3rem))] max-w-none border-r bg-panel p-0 text-fg shadow-modal backdrop:bg-scrim"
    >
      {open && (
        <div className="flex h-full flex-col pt-[env(safe-area-inset-top)] pb-[env(safe-area-inset-bottom)] pl-[env(safe-area-inset-left)]">
          <div className="flex h-14 shrink-0 items-center justify-between pr-2 pl-5">
            <h2 id={titleId}>
              <Brand />
            </h2>
            <IconButton label="Close navigation" onClick={onClose} className="[&_svg]:size-5">
              <X />
            </IconButton>
          </div>
          <NavGroups vault={vault} filter={filter} onNavigate={onClose} className="px-3 pb-4" />
        </div>
      )}
    </dialog>,
    document.body
  )
}
