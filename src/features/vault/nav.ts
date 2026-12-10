import {
  CreditCard,
  Folder,
  FolderOpen,
  Globe,
  IdCard,
  KeyRound,
  Layers,
  type LucideIcon,
  Star,
  StickyNote,
  Trash2,
  Users,
} from "lucide-react"

import { CipherType } from "@/lib/api/types"
import type { Vault } from "@/lib/vault/decrypt"
import { NO_FOLDER, type VaultFilter, filterCounts, typeLabels } from "@/lib/vault/filter"

export interface FilterOption {
  value: VaultFilter
  label: string
  icon: LucideIcon
  count: number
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

/**
 * Every way to narrow the list, in sidebar order: All items and Favorites, the types that have items, folders, one
 * group per organization with its collections, then Trash, set apart. The current filter always stays listed, even
 * when it has emptied.
 */
export function filterGroups(vault: Vault, current: VaultFilter = "all"): FilterGroup[] {
  const counts = filterCounts(vault.items)
  const count = (value: VaultFilter) => counts.get(value) ?? 0
  const option = (value: VaultFilter, label: string, icon: LucideIcon): FilterOption => ({
    value,
    label,
    icon,
    count: count(value),
  })

  const groups: FilterGroup[] = [
    { options: [option("all", "All items", Layers), option("favorites", "Favorites", Star)] },
  ]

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

  for (const organization of vault.organizations) {
    const collections = vault.collections.filter((collection) => collection.organizationId === organization.id)
    if (collections.length === 0) continue
    groups.push({
      title: organization.name,
      options: collections.map((collection) => option(`collection:${collection.id}`, collection.name, Users)),
    })
  }

  groups.push({ options: [option("trash", "Trash", Trash2)] })
  return groups
}

export function filterOption(vault: Vault, filter: VaultFilter): FilterOption | undefined {
  for (const group of filterGroups(vault, filter)) {
    const found = group.options.find((candidate) => candidate.value === filter)
    if (found) return found
  }
  return undefined
}

export function filterLabel(vault: Vault, filter: VaultFilter): string {
  return filterOption(vault, filter)?.label ?? "All items"
}
