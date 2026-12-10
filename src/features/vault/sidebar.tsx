import { Link } from "@tanstack/react-router"
import {
  CreditCard,
  Folder,
  FolderOpen,
  Globe,
  IdCard,
  KeyRound,
  Layers,
  Lock,
  LogOut,
  type LucideIcon,
  Moon,
  Settings,
  Star,
  StickyNote,
  Sun,
  Trash2,
  Users,
} from "lucide-react"
import { useState } from "react"

import logoUrl from "@/assets/logo.png"
import { IconButton } from "@/components/ui/button"
import { CipherType } from "@/lib/api/types"
import { cn } from "@/lib/cn"
import { getEmail, lock, signOut } from "@/lib/session"
import { setTheme, useTheme } from "@/lib/theme"
import type { Vault } from "@/lib/vault/decrypt"
import { NO_FOLDER, type VaultFilter, typeLabels } from "@/lib/vault/filter"

import { SettingsDialog } from "./settings-dialog"

interface FilterOption {
  value: VaultFilter
  label: string
  icon: LucideIcon
}

interface FilterGroup {
  title?: string
  options: FilterOption[]
}

export const typeIcons: Record<CipherType, LucideIcon> = {
  [CipherType.Login]: Globe,
  [CipherType.Card]: CreditCard,
  [CipherType.Identity]: IdCard,
  [CipherType.SecureNote]: StickyNote,
  [CipherType.SshKey]: KeyRound,
}

/** Every way to narrow the list, in sidebar order. Groups with nothing to show are left out. */
export function filterGroups(vault: Vault): FilterGroup[] {
  const groups: FilterGroup[] = [
    {
      options: [
        { value: "all", label: "All items", icon: Layers },
        { value: "favorites", label: "Favorites", icon: Star },
      ],
    },
    {
      title: "Types",
      options: Object.values(CipherType).map((type) => ({
        value: `type:${type}` as const,
        label: typeLabels[type].plural,
        icon: typeIcons[type],
      })),
    },
  ]

  if (vault.folders.length > 0) {
    groups.push({
      title: "Folders",
      options: [
        ...vault.folders.map((folder) => ({ value: `folder:${folder.id}` as const, label: folder.name, icon: Folder })),
        { value: `folder:${NO_FOLDER}`, label: "No folder", icon: FolderOpen },
      ],
    })
  }

  for (const organization of vault.organizations) {
    const collections = vault.collections.filter((collection) => collection.organizationId === organization.id)
    if (collections.length === 0) continue
    groups.push({
      title: organization.name,
      options: collections.map((collection) => ({
        value: `collection:${collection.id}` as const,
        label: collection.name,
        icon: Users,
      })),
    })
  }

  groups.push({ options: [{ value: "trash", label: "Trash", icon: Trash2 }] })
  return groups
}

export function filterLabel(vault: Vault, filter: VaultFilter): string {
  for (const group of filterGroups(vault)) {
    const option = group.options.find((candidate) => candidate.value === filter)
    if (option) return option.label
  }
  return "All items"
}

function ThemeButton() {
  const theme = useTheme()
  return (
    <IconButton
      label={theme === "dark" ? "Use light theme" : "Use dark theme"}
      onClick={() => setTheme(theme === "dark" ? "light" : "dark")}
    >
      {theme === "dark" ? <Sun /> : <Moon />}
    </IconButton>
  )
}

function SettingsButton() {
  const [open, setOpen] = useState(false)
  return (
    <>
      <IconButton label="Settings" aria-haspopup="dialog" onClick={() => setOpen(true)}>
        <Settings />
      </IconButton>
      <SettingsDialog open={open} onClose={() => setOpen(false)} />
    </>
  )
}

function SessionButtons() {
  return (
    <>
      <ThemeButton />
      <SettingsButton />
      <IconButton label="Lock" onClick={lock}>
        <Lock />
      </IconButton>
      <IconButton label="Sign out" onClick={signOut}>
        <LogOut />
      </IconButton>
    </>
  )
}

function Brand() {
  return (
    <div className="flex items-center gap-2.5">
      <img src={logoUrl} alt="" width={28} height={28} className="size-7 rounded-md" />
      <span className="text-[15px] font-semibold">Vault</span>
    </div>
  )
}

export function Sidebar({ vault, filter, className }: { vault: Vault; filter: VaultFilter; className?: string }) {
  return (
    <aside className={cn("w-60 shrink-0 flex-col border-r bg-panel", className)}>
      <div className="flex h-16 shrink-0 items-center px-5">
        <Brand />
      </div>
      <nav aria-label="Filters" className="flex min-h-0 flex-1 flex-col gap-4 overflow-y-auto px-3 pb-4">
        {filterGroups(vault).map((group, index) => (
          <div key={group.title ?? index} className="flex flex-col">
            {group.title && (
              <h2 className="truncate px-3 pt-1 pb-1.5 text-[11px] font-medium tracking-wide text-fg-subtle uppercase">
                {group.title}
              </h2>
            )}
            {group.options.map((option) => {
              const active = option.value === filter
              return (
                <Link
                  key={option.value}
                  to="/vault"
                  search={(prev) => ({
                    ...prev,
                    filter: option.value === "all" ? undefined : option.value,
                    item: undefined,
                    edit: undefined,
                    create: undefined,
                  })}
                  aria-current={active ? "page" : undefined}
                  className={cn(
                    "relative flex h-9 items-center gap-2.5 rounded-lg px-3 text-[13px] font-medium transition-colors duration-100",
                    active ? "bg-active text-fg" : "text-fg-muted hover:bg-hover hover:text-fg"
                  )}
                >
                  <option.icon aria-hidden className={cn("size-4 shrink-0", active && "text-accent")} />
                  <span className="truncate">{option.label}</span>
                </Link>
              )
            })}
          </div>
        ))}
      </nav>
      <div className="flex shrink-0 flex-col gap-1 border-t px-3 py-3">
        <p className="truncate px-2 text-[13px] text-fg-muted" title={getEmail() ?? undefined}>
          {getEmail()}
        </p>
        <div className="flex items-center">
          <SessionButtons />
        </div>
      </div>
    </aside>
  )
}

export function MobileTopBar({ className }: { className?: string }) {
  return (
    <header className={cn("flex h-14 shrink-0 items-center justify-between border-b bg-panel pr-1 pl-4", className)}>
      <Brand />
      <div className="flex items-center">
        <SessionButtons />
      </div>
    </header>
  )
}
