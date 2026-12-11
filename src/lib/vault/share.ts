import type { Cipher } from "@/lib/api/types"
import { DecryptionError, decryptBytes } from "@/lib/crypto/enc-string"
import { type SymmetricKey, takeAuthenticatedKey } from "@/lib/crypto/symmetric-key"

import {
  type NewItemKey,
  ShareRefusedError,
  reencryptTree,
  reencryptor,
  rekeyItem,
  rewrapAttachments,
  vouchedUris,
} from "./item-key"
import { type CipherRequest, responseOnly } from "./payload"
import { type AttachmentReader, inspectMove } from "./share-guard"

export { ShareRefusedError }

/** The server doesn't take item keys, and the item has one: moving it would hand that key over as it is. */
export class ItemKeyHandoverError extends ShareRefusedError {
  constructor() {
    super(
      "This item has a key of its own, and the server doesn't say it stores item keys, so the item can't be moved " +
        "without handing that key to the organization as it is. Nothing was moved. Try again once the server is updated."
    )
  }
}

export interface ShareRequest {
  cipher: CipherRequest
  collectionIds: string[]
}

export interface BuildShareOptions {
  /** The personal item as the server sent it. */
  cipher: Cipher
  /** The user key, which encrypts the item now. */
  userKey: SymmetricKey
  /** The organization's key, from the guardrail (`org-guard.ts`). */
  orgKey: SymmetricKey
  organizationId: string
  collectionIds: string[]
  userId: string
  /**
   * A fresh item key wrapped under `orgKey` (`newItemKey`), when the server stores item keys (`itemKeysEnabled`).
   * Null on older servers: an item without a key of its own is moved with its values under the organization key; one
   * with a key is refused (`ItemKeyHandoverError`).
   */
  itemKey: NewItemKey | null
  /** Downloads the item's attachments for the move guard; `readAttachment` unless a test passes its own. */
  readAttachment?: AttachmentReader
}

/**
 * Builds the body of `PUT /api/ciphers/{id}/share`, which moves a personal item into an organization. Like an edit,
 * it starts from the item as the server sent it, so everything the client doesn't model is kept; unlike an edit, the
 * key changes, so every encrypted value is encrypted again under the new one:
 *
 * - With `itemKey` (every server that stores item keys): the item gets a new item key, wrapped under the
 *   organization key. Every EncString in the item, each at a place the move guard classified (`share-guard.ts`), is
 *   decrypted with the key that encrypts it now (its old item key, else the user key; MAC verified) and encrypted
 *   under the new item key with a fresh IV. Attachment keys and names,
 *   the version history file's included, are wrapped again through `attachments2`; their files are encrypted with
 *   their own key and don't change. Only the item's version history files may go along (`share-guard.ts`).
 * - Without (older servers): an item without a key of its own has every value re-encrypted under the organization
 *   key, attachments as above. An item with one is refused (`ItemKeyHandoverError`): wrapping its key for the
 *   organization would hand over a key that also opens whatever else was ever encrypted under it, unseen (an
 *   attachment the server stopped listing, a value it removed from the item). Only re-keying moves such an item, so
 *   it waits for a server that stores item keys. The published image always re-keys (`VITE_REQUIRE_ITEM_KEYS`).
 *
 * Either way a website keeps a checksum only if its own verified (`vouchedUris`): the move never computes one, which
 * would vouch for a value the server may have moved into the website.
 *
 * Any attachment other than the item's own version history refuses the move (`share-guard.ts`).
 * Anything that can't be re-encrypted (a value that doesn't open, an asymmetric value) refuses the whole move rather
 * than send an item the organization can't read.
 */
export async function buildShareRequest({
  cipher,
  userKey,
  orgKey,
  organizationId,
  collectionIds,
  userId,
  itemKey,
  readAttachment,
}: BuildShareOptions): Promise<ShareRequest> {
  if (cipher.organizationId) throw new ShareRefusedError("This item already belongs to an organization.")
  if (cipher.deletedDate) throw new ShareRefusedError("Restore the item from the trash before moving it.")
  if (collectionIds.length === 0) throw new ShareRefusedError("Choose at least one collection.")
  if (!itemKey && cipher.key) throw new ItemKeyHandoverError()
  // Only what the user can see in the item, or what is checked to be what its place says, is moved: nothing planted
  // where the view doesn't show it (`share-guard.ts`). The attachments go as the guard checked them.
  const inspection = await inspectMove(cipher, userKey, readAttachment)
  if (inspection.obstacle !== null) throw new ShareRefusedError(inspection.obstacle)
  const { attachments } = inspection

  const base: Record<string, unknown> = Object.fromEntries(
    Object.entries(cipher).filter(([field]) => !responseOnly.has(field))
  )

  let oldItemKey: SymmetricKey | null = null
  if (cipher.key) {
    const raw = await decryptBytes(cipher.key, userKey).catch((error: unknown) => {
      if (error instanceof DecryptionError) {
        console.error(error)
        throw new ShareRefusedError("This item's key can't be opened with your key, so it can't be moved.")
      }
      throw error
    })
    if (raw.length !== 64) throw new ShareRefusedError("This item's key has an unexpected size.")
    oldItemKey = await takeAuthenticatedKey(raw)
  }

  let body: Record<string, unknown>
  if (itemKey) {
    body = await rekeyItem({
      body: base,
      attachments,
      from: oldItemKey ?? userKey,
      to: itemKey,
    })
  } else {
    const reencrypt = reencryptor(userKey, orgKey)
    body = (await reencryptTree(await vouchedUris(base, userKey), reencrypt, cipher.type)) as Record<string, unknown>
    if (attachments.length > 0) body.attachments2 = await rewrapAttachments(attachments, orgKey)
  }

  return {
    cipher: {
      ...body,
      type: cipher.type,
      // The organization the user chose in the move dialog: never from the item's data.
      organizationId,
      folderId: cipher.folderId,
      name: body.name as string,
      encryptedFor: userId,
      lastKnownRevisionDate: cipher.revisionDate,
    },
    collectionIds,
  }
}
