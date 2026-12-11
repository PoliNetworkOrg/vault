import { ApiError } from "@/lib/api/client"
import type { Cipher } from "@/lib/api/types"
import { authedFetch, getKeys } from "@/lib/session"
import { UserFacingError } from "@/lib/user-error"

import type { Vault, VaultItem } from "./decrypt"
import type { ItemDraft } from "./draft"
import { ConflictError } from "./mutations"
import { orgWriteKey } from "./org-guard"
import { itemAccess, writableCollections } from "./organizations"
import { buildCipherRequest } from "./payload"
import { buildShareRequest } from "./share"

/**
 * Writes into organizations: creating an item there, moving a personal item there ("share"), and changing an
 * item's collections. Every one that encrypts gets the organization key from the guardrail (`org-guard.ts`), and the
 * organization always comes from the user's explicit choice, never from the item's data.
 */

const cipherPath = (id: string) => `/api/ciphers/${encodeURIComponent(id)}`

const jsonBody = (body: unknown): RequestInit => ({
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify(body),
})

/** The collections a write puts an item in: at least one, all of the organization, all writable for this account. */
function checkCollections(vault: Vault, organizationId: string, collectionIds: readonly string[]): string[] {
  const unique = [...new Set(collectionIds)]
  if (unique.length === 0) throw new UserFacingError("Choose at least one collection.")
  const writable = new Set(writableCollections(vault, organizationId).map((collection) => collection.id))
  if (unique.some((id) => !writable.has(id)))
    throw new UserFacingError("You can't add items to one of these collections.")
  return unique
}

/** A stale copy is refused exactly, before the server's own one-second tolerance (see `updateItem`). */
async function checkRevision(item: VaultItem): Promise<void> {
  const current = await authedFetch<Cipher>(cipherPath(item.id))
  if (current.revisionDate !== item.encrypted.revisionDate) throw new ConflictError()
}

function conflictOr(error: unknown): unknown {
  if (error instanceof ApiError && error.status === 400 && /out of date/i.test(error.message)) {
    return new ConflictError()
  }
  return error
}

/** Creates an item in an organization, in the chosen collections (`POST /api/ciphers/create`). */
export async function createOrgItem(
  draft: ItemDraft,
  vault: Vault,
  owner: { organizationId: string; collectionIds: readonly string[] }
): Promise<Cipher> {
  const collectionIds = checkCollections(vault, owner.organizationId, owner.collectionIds)
  const key = await orgWriteKey(vault, owner.organizationId)
  const cipher = await buildCipherRequest({
    draft,
    existing: null,
    key,
    userId: vault.userId,
    now: new Date(),
    newItemOrganizationId: owner.organizationId,
  })
  return authedFetch<Cipher>("/api/ciphers/create", { method: "POST", ...jsonBody({ cipher, collectionIds }) })
}

/**
 * Moves a personal item into an organization (`PUT /api/ciphers/{id}/share`): every value is encrypted again under
 * the organization key, keeping everything the item holds (`share.ts`). There is no way back to the personal vault,
 * as in every Bitwarden client.
 */
export async function shareItem(
  item: VaultItem,
  vault: Vault,
  owner: { organizationId: string; collectionIds: readonly string[] }
): Promise<Cipher> {
  if (item.organizationId) throw new UserFacingError("This item already belongs to an organization.")
  if (item.broken) throw new UserFacingError("This item couldn't be decrypted, so it can't be moved.")
  const collectionIds = checkCollections(vault, owner.organizationId, owner.collectionIds)
  const orgKey = await orgWriteKey(vault, owner.organizationId)
  await checkRevision(item)
  const body = await buildShareRequest({
    cipher: item.encrypted,
    userKey: getKeys().userKey,
    orgKey,
    organizationId: owner.organizationId,
    collectionIds,
    userId: vault.userId,
  })
  try {
    return await authedFetch<Cipher>(`${cipherPath(item.id)}/share`, { method: "PUT", ...jsonBody(body) })
  } catch (error) {
    throw conflictOr(error)
  }
}

/**
 * Changes which collections an organization's item is in (`PUT /api/ciphers/{id}/collections`). Nothing is
 * encrypted, but a changed or unconfirmed organization key still blocks it: all writes to such an organization wait
 * for the user. Collections this account can't write to keep the item as they had it (the server refuses changes
 * to them anyway).
 */
export async function updateItemCollections(item: VaultItem, vault: Vault, collectionIds: readonly string[]) {
  if (!item.organizationId) throw new UserFacingError("Only an organization's items are in collections.")
  if (!itemAccess(item, vault).canEditCollections)
    throw new UserFacingError("You can't change this item's collections.")
  const organizationId = item.organizationId
  const organization = vault.organizations.find((candidate) => candidate.id === organizationId)
  if (organization?.trust.status === "changed" || organization?.trust.status === "unavailable") {
    // The same check as an encrypting write, for its errors; the key itself isn't used.
    await orgWriteKey(vault, organizationId)
  }
  const writable = new Set(writableCollections(vault, organizationId).map((collection) => collection.id))
  const locked = item.collectionIds.filter((id) => !writable.has(id))
  const chosen = [...new Set(collectionIds)].filter((id) => writable.has(id))
  const next = [...new Set([...locked, ...chosen])]
  if (next.length === 0) throw new UserFacingError("Choose at least one collection.")
  return authedFetch<Cipher>(`${cipherPath(item.id)}/collections`, {
    method: "PUT",
    ...jsonBody({ collectionIds: next }),
  })
}
