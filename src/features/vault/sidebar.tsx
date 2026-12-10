import { Link } from "@tanstack/react-router"
import { Command, Lock, Search } from "lucide-react"

import { IconButton } from "@/components/ui/button"
import { Kbd } from "@/components/ui/kbd"
import { cn } from "@/lib/cn"
import { lock } from "@/lib/session"
import type { Vault } from "@/lib/vault/decrypt"
import type { VaultFilter } from "@/lib/vault/filter"

import { AccountMenu } from "./account-menu"
import { Brand, Logo } from "./brand"
import { filterGroups } from "./nav"
import { useVaultShell } from "./shell-context"

/** The search for a filter link: changing the filter closes the open item and any form. */
export function filterSearch(value: VaultFilter) {
  return (prev: Record<string, unknown>) => ({
    ...prev,
    filter: value === "all" ? undefined : value,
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

/** Desktop (from 1100px): places with counts, then the account and Lock. */
export function Sidebar({ vault, filter, className }: { vault: Vault; filter: VaultFilter; className?: string }) {
  const shell = useVaultShell()
  const groups = filterGroups(vault, filter)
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
      <nav aria-label="Vault" className="flex min-h-0 flex-1 flex-col gap-4 overflow-y-auto px-3 pb-4">
        {groups.map((group, index) => {
          const isTrash = group.options.length === 1 && group.options[0]?.value === "trash"
          return (
            <div
              key={group.title ?? index}
              role="group"
              aria-labelledby={group.title ? `nav-group-${index}` : undefined}
              className={cn("flex flex-col", isTrash && "mt-auto border-t pt-3")}
            >
              {group.title && (
                <h2
                  id={`nav-group-${index}`}
                  className="truncate px-3 pt-1 pb-1.5 text-[11px] font-medium tracking-[0.04em] text-fg-muted uppercase"
                >
                  {group.title}
                </h2>
              )}
              {group.options.map((option) => {
                const active = option.value === filter
                return (
                  <Link
                    key={option.value}
                    to="/vault"
                    search={filterSearch(option.value)}
                    aria-current={active ? "page" : undefined}
                    className={cn(
                      "relative flex h-9 shrink-0 items-center gap-2.5 rounded-pn-3 px-3 text-[13px] font-medium transition-colors duration-[120ms]",
                      active ? "bg-nav-active text-fg" : "text-fg-muted hover:bg-hover hover:text-fg"
                    )}
                  >
                    {active && <ActiveBar />}
                    <option.icon aria-hidden className={cn("size-4 shrink-0", active && "text-accent")} />
                    <span className="min-w-0 flex-1 truncate">{option.label}</span>
                    {option.count > 0 && (
                      <span className="font-mono text-[12px] font-normal text-fg-muted tabular-nums">
                        <span className="sr-only">, </span>
                        {option.count}
                        <span className="sr-only"> {option.count === 1 ? "item" : "items"}</span>
                      </span>
                    )}
                  </Link>
                )
              })}
            </div>
          )
        })}
      </nav>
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
  const places = filterGroups(vault, filter)[0]?.options ?? []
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

/** Phone (below 760px): logo, then search, Lock and the account. */
export function TopBar({ className }: { className?: string }) {
  const shell = useVaultShell()
  return (
    <header
      className={cn(
        "flex h-14 shrink-0 items-center gap-1 border-b bg-nav pr-2 pl-4 pt-[env(safe-area-inset-top)] box-content",
        className
      )}
    >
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
