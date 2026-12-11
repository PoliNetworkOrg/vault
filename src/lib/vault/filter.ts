import { CipherType } from "@/lib/api/types"

import type { VaultItem } from "./decrypt"

/**
 * What the sidebar narrows the list to, kept in the URL as `?filter=`. `my-vault` is the personal vault (items no
 * organization owns); `org:` an organization's items; `collection:` a collection's, nested collections included.
 */
export type VaultFilter =
  | "all"
  | "favorites"
  | "trash"
  | "my-vault"
  | `type:${CipherType}`
  | `folder:${string}`
  | `collection:${string}`
  | `org:${string}`

/** The part of a collection the filters need: nesting comes from "/" in names, within one organization. */
export interface CollectionLike {
  id: string
  organizationId: string
  name: string
}

/** `folder:none` lists the items in no folder. */
export const NO_FOLDER = "none"

export const typeLabels: Record<CipherType, { singular: string; plural: string }> = {
  [CipherType.Login]: { singular: "Login", plural: "Logins" },
  [CipherType.Card]: { singular: "Card", plural: "Cards" },
  [CipherType.Identity]: { singular: "Identity", plural: "Identities" },
  [CipherType.SecureNote]: { singular: "Secure note", plural: "Secure notes" },
  [CipherType.SshKey]: { singular: "SSH key", plural: "SSH keys" },
}

/** What an item of a type this app doesn't show is called (`VaultItem.unsupported`). */
export const UNSUPPORTED_LABEL = "Unsupported item"

/** The item's type as the app names it. */
export function itemTypeLabel(item: Pick<VaultItem, "type" | "unsupported">): string {
  return item.unsupported ? UNSUPPORTED_LABEL : typeLabels[item.type].singular
}

export function parseFilter(value: unknown): VaultFilter {
  if (typeof value !== "string") return "all"
  if (value === "favorites" || value === "trash" || value === "my-vault") return value
  const [kind, id] = value.split(":", 2)
  if (kind === "type" && Number(id) in typeLabels) return `type:${Number(id) as CipherType}`
  if ((kind === "folder" || kind === "collection" || kind === "org") && id) return `${kind}:${id}`
  return "all"
}

/** Whether `ancestor` holds `collection`, nested by name ("Admins" holds "Admins/Servers"), in one organization. */
export function isNestedIn(collection: CollectionLike, ancestor: CollectionLike): boolean {
  return collection.organizationId === ancestor.organizationId && collection.name.startsWith(`${ancestor.name}/`)
}

/** The collections a collection filter shows: the collection itself and every collection nested in it. */
export function collectionScope(collections: readonly CollectionLike[], id: string): Set<string> {
  const self = collections.find((collection) => collection.id === id)
  const scope = new Set([id])
  if (!self) return scope
  for (const collection of collections) if (isNestedIn(collection, self)) scope.add(collection.id)
  return scope
}

/** The test for one filter, with what it needs worked out once for the whole list. */
export function filterPredicate(
  filter: VaultFilter,
  collections: readonly CollectionLike[] = []
): (item: VaultItem) => boolean {
  if (filter === "trash") return (item) => item.deletedDate !== null
  const live = (test: (item: VaultItem) => boolean) => (item: VaultItem) => item.deletedDate === null && test(item)
  if (filter === "all") return live(() => true)
  if (filter === "favorites") return live((item) => item.favorite)
  if (filter === "my-vault") return live((item) => !item.organizationId)

  const [kind, id = ""] = filter.split(":", 2)
  if (kind === "type") return live((item) => item.type === Number(id))
  if (kind === "folder") {
    return live((item) => (id === NO_FOLDER ? !item.folderId && !item.organizationId : item.folderId === id))
  }
  if (kind === "org") return live((item) => item.organizationId === id)
  const scope = collectionScope(collections, id)
  return live((item) => item.collectionIds.some((collection) => scope.has(collection)))
}

export function matchesFilter(item: VaultItem, filter: VaultFilter, collections: readonly CollectionLike[] = []) {
  return filterPredicate(filter, collections)(item)
}

/** How many items each filter shows, for the counts in the sidebar and the filter menus. */
export function filterCounts(
  items: readonly VaultItem[],
  collections: readonly CollectionLike[] = []
): Map<VaultFilter, number> {
  // Each collection counts its own items and those of the collections nested in it, each item once.
  const holders = new Map<string, string[]>()
  for (const collection of collections) {
    holders.set(collection.id, [
      collection.id,
      ...collections.filter((other) => isNestedIn(collection, other)).map((other) => other.id),
    ])
  }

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
    if (item.organizationId) add(`org:${item.organizationId}`)
    else add("my-vault")
    const inCollections = new Set(item.collectionIds.flatMap((id) => holders.get(id) ?? [id]))
    for (const id of inCollections) add(`collection:${id}`)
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
 * EncStrings are not bound to the field they belong to: a malicious server could copy or move an item's encrypted
 * password into its website and read it back from the icon request. So only a website whose checksum verified under
 * the item's key qualifies (`uri-checksum.ts`: the server can't forge one for a moved value), and of those only an
 * unambiguous domain that matches no other value of the same item.
 */
export function iconHost(item: VaultItem): string | null {
  if (!item.login?.uriVerified[0]) return null
  const uri = item.login.uris[0]?.trim()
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
  if (item.unsupported) return UNSUPPORTED_LABEL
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
