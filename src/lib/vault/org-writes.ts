import { ApiError } from "@/lib/api/client"
import type { Cipher } from "@/lib/api/types"
import { authedFetch, getKeys } from "@/lib/session"
import { UserFacingError } from "@/lib/user-error"

import type { Vault, VaultItem } from "./decrypt"
import type { ItemDraft } from "./draft"
import { itemKeysEnabled, newItemKey } from "./item-key"
import { ConflictError } from "./mutations"
import { orgWriteKey } from "./org-guard"
import { itemAccess, writableCollections } from "./organizations"
import { buildCipherRequest } from "./payload"
import { ShareRefusedError, buildShareRequest } from "./share"
import { type AttachmentReader, shareObstacle } from "./share-guard"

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

/**
 * A stale copy is refused exactly, before the server's own one-second tolerance (see `updateItem`). Returns the item
 * as the server has it now, whose attachments may be newer than the vault's copy (they don't change the revision).
 */
async function checkRevision(item: VaultItem): Promise<Cipher> {
  const current = await authedFetch<Cipher>(cipherPath(item.id))
  if (current.revisionDate !== item.encrypted.revisionDate) throw new ConflictError()
  return current
}

/**
 * The item as the server has it now, after retrying the deletion of a history file a refused edit left behind
 * (`removeOrphanedHistory`), which would otherwise refuse the move as an attachment the guard can't check.
 */
async function currentForMove(item: VaultItem): Promise<Cipher> {
  const current = await checkRevision(item)
  const { removeOrphanedHistory } = await import("./history-store")
  return { ...current, attachments: await removeOrphanedHistory(item.id, current.attachments) }
}

function conflictOr(error: unknown): unknown {
  if (error instanceof ApiError && error.status === 400 && /out of date/i.test(error.message)) {
    return new ConflictError()
  }
  return error
}

/**
 * Creates an item in an organization, in the chosen collections (`POST /api/ciphers/create`), under an item key of
 * its own wrapped under the organization key where the server stores item keys (`item-key.ts`).
 */
export async function createOrgItem(
  draft: ItemDraft,
  vault: Vault,
  owner: { organizationId: string; collectionIds: readonly string[] }
): Promise<Cipher> {
  const collectionIds = checkCollections(vault, owner.organizationId, owner.collectionIds)
  const orgKey = await orgWriteKey(vault, owner.organizationId)
  const itemKey = (await itemKeysEnabled()) ? await newItemKey(orgKey) : null
  const cipher = await buildCipherRequest({
    draft,
    existing: null,
    key: itemKey?.key ?? orgKey,
    wrappedItemKey: itemKey?.wrapped ?? null,
    userId: vault.userId,
    now: new Date(),
    newItemOrganizationId: owner.organizationId,
  })
  return authedFetch<Cipher>("/api/ciphers/create", { method: "POST", ...jsonBody({ cipher, collectionIds }) })
}

/** `readAttachment`, keeping each download for the rest of one move (keyed by the attachment's id and wrapped key). */
function memoizedReader(): AttachmentReader {
  const read = new Map<string, ReturnType<AttachmentReader>>()
  return (cipherId, attachment, itemKey, limit) => {
    const id = `${attachment.id}\u0000${attachment.key ?? ""}`
    let pending = read.get(id)
    if (!pending) {
      pending = import("./history-store").then(({ readAttachment }) =>
        readAttachment(cipherId, attachment, itemKey, limit)
      )
      read.set(id, pending)
    }
    return pending
  }
}

/**
 * Moves a personal item into an organization (`PUT /api/ciphers/{id}/share`): the item gets a new item key wrapped
 * under the organization key, and every value is encrypted again under it, keeping everything the item holds
 * (`share.ts`). There is no way back to the personal vault, as in every Bitwarden client.
 */
export async function shareItem(
  item: VaultItem,
  vault: Vault,
  owner: { organizationId: string; collectionIds: readonly string[] }
): Promise<Cipher> {
  if (item.organizationId) throw new UserFacingError("This item already belongs to an organization.")
  if (item.broken) throw new UserFacingError("This item couldn't be decrypted, so it can't be moved.")
  if (item.unsupported) throw new UserFacingError("This app can't show this type of item, so it can't move it.")
  const collectionIds = checkCollections(vault, owner.organizationId, owner.collectionIds)
  // The guard downloads the item's history files once; the second check reads them from here.
  const readAttachment = memoizedReader()
  // A move the guard refuses stops before the first-write question: no phrase to compare, no confirmation recorded,
  // for a write that won't happen. It looks at the attachments the server lists now, which the vault's copy may
  // lack; `buildShareRequest` checks again, on the item it re-encrypts.
  const before = await currentForMove(item)
  const obstacle = await shareObstacle(
    { ...item.encrypted, attachments: before.attachments ?? null },
    getKeys().userKey,
    readAttachment
  )
  if (obstacle) throw new ShareRefusedError(obstacle)
  const orgKey = await orgWriteKey(vault, owner.organizationId)
  const current = await currentForMove(item)
  const itemKey = (await itemKeysEnabled()) ? await newItemKey(orgKey) : null
  const body = await buildShareRequest({
    cipher: { ...item.encrypted, attachments: current.attachments ?? null },
    userKey: getKeys().userKey,
    orgKey,
    organizationId: owner.organizationId,
    collectionIds,
    userId: vault.userId,
    itemKey,
    readAttachment,
  })
  try {
    return await authedFetch<Cipher>(`${cipherPath(item.id)}/share`, { method: "PUT", ...jsonBody(body) })
  } catch (error) {
    throw conflictOr(error)
  }
}

/**
 * Changes which collections an organization's item is in (`PUT /api/ciphers/{id}/collections`). Nothing is
 * encrypted, but it goes through the guardrail like every write: a changed key or a look-alike organization blocks
 * it, and the first write to the organization on this device asks first. Collections this account can't write to
 * keep the item as they had it (the server refuses changes to them anyway).
 */
export async function updateItemCollections(item: VaultItem, vault: Vault, collectionIds: readonly string[]) {
  if (!item.organizationId) throw new UserFacingError("Only an organization's items are in collections.")
  if (!itemAccess(item, vault).canEditCollections)
    throw new UserFacingError("You can't change this item's collections.")
  const organizationId = item.organizationId
  // The same guardrail as an encrypting write (a changed key, a look-alike, the first write's confirmation); the key
  // itself isn't used.
  await orgWriteKey(vault, organizationId)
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
