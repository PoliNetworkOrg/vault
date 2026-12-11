import { OrganizationRole, PolicyType } from "@/lib/api/types"

import { type Vault, type VaultCollection, type VaultItem, type VaultOrganization, collator } from "./decrypt"
import type { VaultFilter } from "./filter"

/** Owners and admins: full access to every collection, and exempt from policies (as Vaultwarden applies them). */
export function isAdminRole(role: number | null): boolean {
  return role === OrganizationRole.Owner || role === OrganizationRole.Admin
}

/**
 * The "Remove individual vault" policy (personal ownership) applies to this account: some organization it is a
 * member of has it on, and the account is a user or manager there. Vaultwarden then refuses new or changed personal
 * items (`enforce_personal_ownership_policy`), so the client doesn't offer them. An unknown role counts as bound.
 */
export function personalOwnershipRestricted(vault: Pick<Vault, "policies" | "organizations">): boolean {
  return vault.policies.some((policy) => {
    if (policy.type !== PolicyType.PersonalOwnership || !policy.enabled) return false
    const organization = vault.organizations.find((candidate) => candidate.id === policy.organizationId)
    return organization !== undefined && !isAdminRole(organization.role)
  })
}

export function organizationOf(vault: Pick<Vault, "organizations">, id: string | null | undefined) {
  return id ? vault.organizations.find((organization) => organization.id === id) : undefined
}

/**
 * The organization's collections this account may add items to: the ones it isn't read-only in. Owners, admins
 * and members with access to everything get `readOnly: false` on every collection (Vaultwarden's
 * `Collection::is_writable_by_user`).
 */
export function writableCollections(vault: Pick<Vault, "collections">, organizationId: string): VaultCollection[] {
  return vault.collections.filter((collection) => collection.organizationId === organizationId && !collection.readOnly)
}

/**
 * The organization may be written to, at least after the first-write confirmation: its key is usable and didn't
 * change, and it isn't a look-alike waiting for review (`org-trust.ts`).
 */
export function keyAllowsWrites(organization: VaultOrganization): boolean {
  return (
    (organization.trust.status === "trusted" || organization.trust.status === "unverified") && !organization.lookalike
  )
}

/** The user confirmed writing to the organization on this device, and its key and name raise no doubt. */
export function confirmedHere(organization: VaultOrganization): boolean {
  return organization.trust.status === "trusted" && organization.confirmed !== null && !organization.lookalike
}

/** Organizations a new item, or a personal one being moved, can go to: a writable collection and a usable key. */
export function targetOrganizations(vault: Pick<Vault, "organizations" | "collections">): VaultOrganization[] {
  return vault.organizations.filter((organization) => writableCollections(vault, organization.id).length > 0)
}

export interface ItemOwner {
  /** null: the personal vault; undefined: not chosen yet, the user has to pick an organization. */
  organizationId: string | null | undefined
  collectionIds: string[]
}

/**
 * Where a new item goes by default: the scope being looked at. A collection's or an organization's filter puts it
 * there (in the filtered collection, or the organization's only writable one); the personal vault's filters put it
 * there unless a policy forbids personal items. The policy comes from the server, unauthenticated, so it never picks
 * an organization by itself: the item goes to the one organization the user confirmed on this device if there is
 * exactly one, otherwise the user chooses (`organizationId: undefined`).
 */
export function defaultOwner(vault: Pick<Vault, "organizations" | "collections" | "policies">, filter: VaultFilter) {
  const restricted = personalOwnershipRestricted(vault)
  const targets = targetOrganizations(vault)
  const inOrganization = (organizationId: string, collectionId?: string): ItemOwner => {
    const writable = writableCollections(vault, organizationId)
    const filtered = writable.find((collection) => collection.id === collectionId)
    return {
      organizationId,
      collectionIds: filtered ? [filtered.id] : writable.length === 1 && writable[0] ? [writable[0].id] : [],
    }
  }

  if (filter.startsWith("collection:")) {
    const id = filter.slice("collection:".length)
    const collection = vault.collections.find((candidate) => candidate.id === id)
    if (collection && targets.some((organization) => organization.id === collection.organizationId)) {
      return inOrganization(collection.organizationId, collection.id)
    }
  }
  if (filter.startsWith("org:")) {
    const id = filter.slice("org:".length)
    if (targets.some((organization) => organization.id === id)) return inOrganization(id)
  }
  if (!restricted) return { organizationId: null, collectionIds: [] } satisfies ItemOwner
  if (targets.length === 0) return null
  const confirmed = targets.filter(confirmedHere)
  const only = confirmed.length === 1 ? confirmed[0] : undefined
  return only ? inOrganization(only.id) : ({ organizationId: undefined, collectionIds: [] } satisfies ItemOwner)
}

export interface ItemAccess {
  /** The item can't be changed: every collection it is in is read-only for this account. */
  readOnly: boolean
  /** Its password and hidden fields are withheld. */
  passwordHidden: boolean
  /** This account manages it: an owner or admin, or a collection of it with manage access. */
  manage: boolean
  /** The item's collections may be changed (Vaultwarden's `is_in_editable_collection_by_user`). */
  canEditCollections: boolean
}

export function itemCollections(item: VaultItem, vault: Pick<Vault, "collections">): VaultCollection[] {
  return vault.collections.filter((collection) => item.collectionIds.includes(collection.id))
}

/** What this account may do with an organization's item, from the server's flags and the collections' access. */
export function itemAccess(item: VaultItem, vault: Pick<Vault, "collections" | "organizations">): ItemAccess {
  const organization = organizationOf(vault, item.organizationId)
  const manage =
    organization !== undefined &&
    (isAdminRole(organization.role) || itemCollections(item, vault).some((collection) => collection.manage))
  return {
    readOnly: !item.canEdit,
    passwordHidden: !item.viewPassword,
    manage,
    canEditCollections:
      item.organizationId !== null && !item.unsupported && ((item.canEdit && item.viewPassword) || manage),
  }
}

/** A collection in the nested view: its last name part, under the collection its name continues. */
export interface CollectionNode {
  collection: VaultCollection
  /** The part of the name below the parent ("Servers" for "Admins/Servers" under "Admins"). */
  label: string
  depth: number
  children: CollectionNode[]
}

/**
 * Nests one organization's collections by the "/" in their names, the way Bitwarden clients do. A collection whose
 * parent doesn't exist sits under the nearest one that does, labelled with the rest of its name ("Admins/Servers"
 * at the top when there is no "Admins").
 */
export function collectionTree(collections: readonly VaultCollection[]): CollectionNode[] {
  const roots: CollectionNode[] = []
  const parts = (collection: VaultCollection) => collection.name.split("/")
  // Parents first, so every collection finds the one it continues.
  const ordered = [...collections].sort((a, b) => parts(a).length - parts(b).length || collator.compare(a.name, b.name))
  for (const collection of ordered) {
    const names = parts(collection)
    let level = roots
    let start = 0
    let depth = 0
    descend: while (start < names.length - 1) {
      for (let end = names.length - 1; end > start; end--) {
        const prefix = names.slice(start, end).join("/")
        const parent = level.find((node) => node.label === prefix)
        if (parent) {
          level = parent.children
          start = end
          depth += 1
          continue descend
        }
      }
      break
    }
    level.push({ collection, label: names.slice(start).join("/"), depth, children: [] })
  }
  const sort = (nodes: CollectionNode[]) => {
    nodes.sort((a, b) => collator.compare(a.label, b.label))
    for (const node of nodes) sort(node.children)
  }
  sort(roots)
  return roots
}

/** The tree flattened in display order, for lists of checkboxes and menus. */
export function flattenTree(nodes: readonly CollectionNode[]): CollectionNode[] {
  return nodes.flatMap((node) => [node, ...flattenTree(node.children)])
}

/** "PoliNetwork › Social, Board" for an organization's item; null for a personal one. */
export function itemLocation(item: VaultItem, vault: Pick<Vault, "organizations" | "collections">) {
  const organization = organizationOf(vault, item.organizationId)
  if (!item.organizationId) return null
  return {
    organization: organization?.name ?? "Organization",
    collections: itemCollections(item, vault).map((collection) => collection.name),
  }
}

/**
 * Whether the item can be edited from here: the server allows it, it is readable and not in the trash, and it isn't
 * a personal item under a policy that forbids personal items (Vaultwarden refuses those changes).
 */
export function canEditHere(item: VaultItem, vault: Pick<Vault, "policies" | "organizations">): boolean {
  if (!item.canEdit || item.broken || item.unsupported || item.deletedDate !== null) return false
  return item.organizationId !== null || !personalOwnershipRestricted(vault)
}

/** Whether a personal item can be moved into an organization: some organization takes new items. */
export function canShare(item: VaultItem, vault: Pick<Vault, "organizations" | "collections">): boolean {
  return (
    item.organizationId === null &&
    !item.broken &&
    !item.unsupported &&
    item.deletedDate === null &&
    targetOrganizations(vault).length > 0
  )
}
