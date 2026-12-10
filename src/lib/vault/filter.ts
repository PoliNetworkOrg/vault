import { CipherType } from "@/lib/api/types"

import type { VaultItem } from "./decrypt"

/** What the sidebar narrows the list to, kept in the URL as `?filter=`. */
export type VaultFilter =
  | "all"
  | "favorites"
  | "trash"
  | `type:${CipherType}`
  | `folder:${string}`
  | `collection:${string}`

/** `folder:none` lists the items in no folder. */
export const NO_FOLDER = "none"

export const typeLabels: Record<CipherType, { singular: string; plural: string }> = {
  [CipherType.Login]: { singular: "Login", plural: "Logins" },
  [CipherType.Card]: { singular: "Card", plural: "Cards" },
  [CipherType.Identity]: { singular: "Identity", plural: "Identities" },
  [CipherType.SecureNote]: { singular: "Secure note", plural: "Secure notes" },
  [CipherType.SshKey]: { singular: "SSH key", plural: "SSH keys" },
}

export function parseFilter(value: unknown): VaultFilter {
  if (typeof value !== "string") return "all"
  if (value === "favorites" || value === "trash") return value
  const [kind, id] = value.split(":", 2)
  if (kind === "type" && Number(id) in typeLabels) return `type:${Number(id) as CipherType}`
  if ((kind === "folder" || kind === "collection") && id) return `${kind}:${id}`
  return "all"
}

export function matchesFilter(item: VaultItem, filter: VaultFilter): boolean {
  if (filter === "trash") return item.deletedDate !== null
  if (item.deletedDate !== null) return false
  if (filter === "all") return true
  if (filter === "favorites") return item.favorite

  const [kind, id] = filter.split(":", 2)
  if (kind === "type") return item.type === Number(id)
  if (kind === "folder") return id === NO_FOLDER ? !item.folderId && !item.organizationId : item.folderId === id
  return item.collectionIds.includes(id ?? "")
}

/** How many items each filter shows, for the counts in the sidebar and the filter menus. */
export function filterCounts(items: readonly VaultItem[]): Map<VaultFilter, number> {
  const counts = new Map<VaultFilter, number>()
  const add = (filter: VaultFilter) => counts.set(filter, (counts.get(filter) ?? 0) + 1)
  for (const item of items) {
    if (item.deletedDate !== null) {
      add("trash")
      continue
    }
    add("all")
    if (item.favorite) add("favorites")
    add(`type:${item.type}`)
    if (item.folderId) add(`folder:${item.folderId}`)
    else if (!item.organizationId) add(`folder:${NO_FOLDER}`)
    for (const id of item.collectionIds) add(`collection:${id}`)
  }
  return counts
}

function hostOf(uri: string): string | null {
  try {
    return new URL(uri.includes("://") ? uri : `https://${uri}`).hostname || null
  } catch {
    return null
  }
}

/** The host of a login's first web address, for the list's subtitle. App URIs (`androidapp://`) have none. */
export function primaryHost(item: VaultItem): string | null {
  const uri = item.login?.uris[0]
  if (!uri || (uri.includes("://") && !/^https?:\/\//i.test(uri))) return null
  return hostOf(uri)
}

/** A registrable-looking domain name: dotted labels ending in an alphabetic TLD, so never an IP or a single word. */
const DOMAIN = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/

/** Every other decrypted value of the item, to check the website against. */
function otherValues(item: VaultItem): string[] {
  return [
    item.notes,
    item.login?.username,
    item.login?.password,
    item.login?.totp,
    ...Object.values(item.card ?? {}),
    ...Object.values(item.identity ?? {}),
    ...Object.values(item.sshKey ?? {}),
    ...item.fields.map((field) => field.value),
  ].filter((value): value is string => Boolean(value))
}

/**
 * The host to ask Vaultwarden's icon service for, or null. The request discloses the host to the server, and
 * EncStrings are not bound to the field they belong to: a malicious server could copy an item's encrypted password
 * into its website and read it back from the icon request. So only an unambiguous domain qualifies, and never one
 * that matches another value of the same item.
 */
export function iconHost(item: VaultItem): string | null {
  const uri = item.login?.uris[0]?.trim()
  if (!uri || /\s/.test(uri)) return null
  if (uri.includes("://") && !/^https?:\/\//i.test(uri)) return null
  const host = hostOf(uri)
  if (!host || !DOMAIN.test(host)) return null
  const lowerUri = uri.toLowerCase()
  const leaks = otherValues(item).some((value) => {
    const lower = value.trim().toLowerCase()
    return lower === lowerUri || lower === host || lower.includes(host)
  })
  return leaks ? null : host
}

/** Every word of the query must appear in the name, username, a website, the card brand or the identity's name. */
export function matchesQuery(item: VaultItem, query: string): boolean {
  const words = query.toLowerCase().split(/\s+/).filter(Boolean)
  if (words.length === 0) return true
  const haystack = [
    item.name,
    item.login?.username,
    ...(item.login?.uris ?? []).map((uri) => hostOf(uri) ?? uri),
    item.card?.brand,
    item.identity?.firstName,
    item.identity?.lastName,
    item.identity?.email,
  ]
    .filter(Boolean)
    .join("\n")
    .toLowerCase()
  return words.every((word) => haystack.includes(word))
}

/** The second line of a list row. */
export function itemSubtitle(item: VaultItem): string | null {
  switch (item.type) {
    case CipherType.Login:
      return item.login?.username || primaryHost(item)
    case CipherType.Card: {
      const last4 = item.card?.number?.slice(-4)
      return [item.card?.brand, last4 && `•••• ${last4}`].filter(Boolean).join(", ") || null
    }
    case CipherType.Identity:
      return (
        [item.identity?.firstName, item.identity?.lastName].filter(Boolean).join(" ") || item.identity?.email || null
      )
    case CipherType.SshKey:
      return item.sshKey?.fingerprint ?? null
    default:
      return null
  }
}
