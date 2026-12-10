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

function hostOf(uri: string): string | null {
  try {
    return new URL(uri.includes("://") ? uri : `https://${uri}`).hostname || null
  } catch {
    return null
  }
}

/** The host of a login's first web address, for its icon. App URIs (`androidapp://`) have none. */
export function primaryHost(item: VaultItem): string | null {
  const uri = item.login?.uris[0]
  if (!uri || (uri.includes("://") && !/^https?:\/\//i.test(uri))) return null
  return hostOf(uri)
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
