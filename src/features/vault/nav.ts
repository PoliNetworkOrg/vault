import {
  Building2,
  CreditCard,
  Folder,
  FolderOpen,
  FolderTree,
  Globe,
  IdCard,
  KeyRound,
  Layers,
  type LucideIcon,
  Star,
  StickyNote,
  Trash2,
  UserRound,
} from "lucide-react"

import { CipherType } from "@/lib/api/types"
import type { Vault } from "@/lib/vault/decrypt"
import { NO_FOLDER, type VaultFilter, filterCounts, typeLabels } from "@/lib/vault/filter"
import { type CollectionNode, collectionTree, personalOwnershipRestricted } from "@/lib/vault/organizations"

export interface FilterOption {
  value: VaultFilter
  /** The name shown in the sidebar: a nested collection shows the last part of its name. */
  label: string
  /** The full name, for titles, menus and the palette ("Admins/Servers"); the label when absent. */
  title?: string
  icon: LucideIcon
  count: number
  /** Nested places (an organization's collections, a collection's sub-collections), collapsible in the sidebar. */
  children?: FilterOption[]
}

export interface FilterGroup {
  /** Shown as a heading; groups without one are the top places (All items, Favorites) and Trash. */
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

/** The personal vault is listed when it holds items, or when a policy doesn't forbid personal items. */
function showsMyVault(vault: Vault, count: number): boolean {
  return count > 0 || !personalOwnershipRestricted(vault)
}

/**
 * Every way to narrow the list, in sidebar order. With organizations, the vaults come first: each organization with
 * its collections nested by name, then My vault; then All items and Favorites across them, the types that have
 * items, folders, and Trash, set apart. Without organizations, All items and Favorites lead. The current filter
 * always stays listed, even when it has emptied.
 */
export function filterGroups(vault: Vault, current: VaultFilter = "all"): FilterGroup[] {
  const counts = filterCounts(vault.items, vault.collections)
  const count = (value: VaultFilter) => counts.get(value) ?? 0
  const option = (value: VaultFilter, label: string, icon: LucideIcon): FilterOption => ({
    value,
    label,
    icon,
    count: count(value),
  })

  const groups: FilterGroup[] = []
  const everywhere = [option("all", "All items", Layers), option("favorites", "Favorites", Star)]

  if (vault.organizations.length > 0) {
    const vaults: FilterOption[] = vault.organizations.map((organization) => {
      const nodes = collectionTree(vault.collections.filter((entry) => entry.organizationId === organization.id))
      const toOption = (node: CollectionNode): FilterOption => ({
        ...option(`collection:${node.collection.id}`, node.label, FolderTree),
        title: node.collection.name,
        children: node.children.length > 0 ? node.children.map(toOption) : undefined,
      })
      return {
        ...option(`org:${organization.id}`, organization.name, Building2),
        children: nodes.length > 0 ? nodes.map(toOption) : undefined,
      }
    })
    if (showsMyVault(vault, count("my-vault")) || current === "my-vault") {
      vaults.push(option("my-vault", "My vault", UserRound))
    }
    groups.push({ title: "Vaults", options: vaults }, { title: "All vaults", options: everywhere })
  } else {
    groups.push({ options: everywhere })
  }

  const types = Object.values(CipherType)
    .map((type) => option(`type:${type}`, typeLabels[type].plural, typeIcons[type]))
    .filter((entry) => entry.count > 0 || entry.value === current)
  if (types.length > 0) groups.push({ title: "Types", options: types })

  if (vault.folders.length > 0) {
    groups.push({
      title: "Folders",
      options: [
        ...vault.folders.map((folder) => option(`folder:${folder.id}`, folder.name, Folder)),
        option(`folder:${NO_FOLDER}`, "No folder", FolderOpen),
      ],
    })
  }

  groups.push({ options: [option("trash", "Trash", Trash2)] })
  return groups
}

/** Every option of the groups, nested ones included, in display order. */
export function flattenOptions(options: readonly FilterOption[]): FilterOption[] {
  return options.flatMap((entry) => [entry, ...flattenOptions(entry.children ?? [])])
}

/**
 * The places in the tablet rail and the phone's pills: the vaults (organizations, My vault), then All items and
 * Favorites. Collections, types, folders and Trash are one step away (the list title's menu, the drawer).
 */
export function topPlaces(vault: Vault, current: VaultFilter = "all"): FilterOption[] {
  return filterGroups(vault, current)
    .filter((group) => group.title === "Vaults" || group.title === "All vaults" || !group.title)
    .flatMap((group) => group.options.map(({ children: _children, ...entry }) => entry))
    .filter((entry) => entry.value !== "trash")
}

export function filterOption(vault: Vault, filter: VaultFilter): FilterOption | undefined {
  for (const group of filterGroups(vault, filter)) {
    const found = flattenOptions(group.options).find((candidate) => candidate.value === filter)
    if (found) return found
  }
  return undefined
}

export function filterLabel(vault: Vault, filter: VaultFilter): string {
  const found = filterOption(vault, filter)
  return found?.title ?? found?.label ?? "All items"
}

/** Whether a filter still names something in the vault (a remembered collection may have been deleted). */
export function filterExists(vault: Vault, filter: VaultFilter): boolean {
  if (!filter.includes(":") || filter.startsWith("type:")) return true
  return filterOption(vault, filter) !== undefined
}
