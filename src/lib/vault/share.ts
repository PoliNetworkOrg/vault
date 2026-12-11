import type { Cipher } from "@/lib/api/types"
import { DecryptionError, EncType, decryptBytes, encryptBytes, parseEncString } from "@/lib/crypto/enc-string"
import type { SymmetricKey } from "@/lib/crypto/symmetric-key"
import { UserFacingError } from "@/lib/user-error"

import { type CipherRequest, responseOnly } from "./payload"
import { shareObstacle } from "./share-guard"

/** Moving the item would lose part of it, so it isn't moved. The message says why, without any value. */
export class ShareRefusedError extends UserFacingError {}

/** A serialized EncString: `<type>.<base64>` parts joined by `|`. Dates, numbers and ids never look like this. */
const ENC_STRING = /^\d+\.[A-Za-z0-9+/]+={0,2}(\|[A-Za-z0-9+/]+={0,2})*$/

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
}

/**
 * Builds the body of `PUT /api/ciphers/{id}/share`, which moves a personal item into an organization. Like an edit,
 * it starts from the item as the server sent it, so everything the client doesn't model is kept; unlike an edit, the
 * key changes, so every encrypted value is encrypted again under the new one:
 *
 * - An item with its own key (cipher key encryption) keeps every value as it is: only its key is wrapped again,
 *   under the organization key. Attachments are encrypted under the item key too and stay as they are.
 * - Otherwise every EncString in the item, wherever it is (passkeys, password history, URI checksums and fields from
 *   newer servers included), is decrypted with the user key (MAC verified) and encrypted under the organization key
 *   with a fresh IV. Attachment keys and names are wrapped again through `attachments2`; their files are encrypted
 *   with their own key and don't change. An attachment from before attachment keys can't be moved without uploading
 *   it again, so such an item is refused.
 *
 * Anything that can't be re-encrypted (a value that doesn't open with the user key, an asymmetric value) refuses the
 * whole move rather than send an item the organization can't read.
 */
export async function buildShareRequest({
  cipher,
  userKey,
  orgKey,
  organizationId,
  collectionIds,
  userId,
}: BuildShareOptions): Promise<ShareRequest> {
  if (cipher.organizationId) throw new ShareRefusedError("This item already belongs to an organization.")
  if (cipher.deletedDate) throw new ShareRefusedError("Restore the item from the trash before moving it.")
  if (collectionIds.length === 0) throw new ShareRefusedError("Choose at least one collection.")
  // Only what the user can see in the item is moved: nothing planted outside the modelled fields (`share-guard.ts`).
  const obstacle = await shareObstacle(cipher, userKey)
  if (obstacle) throw new ShareRefusedError(obstacle)

  const reencrypt = async (value: string): Promise<string> => {
    const parsed = parseEncString(value)
    if (parsed.type !== EncType.AesCbc256HmacSha256 && parsed.type !== EncType.AesCbc256) {
      throw new ShareRefusedError("This item holds a value this app can't move. Move it with another Bitwarden app.")
    }
    try {
      return await encryptBytes(await decryptBytes(value, userKey), orgKey)
    } catch (error) {
      if (error instanceof DecryptionError) {
        console.error(error)
        throw new ShareRefusedError("Part of this item can't be opened with your key, so moving it would lose it.")
      }
      throw error
    }
  }

  const base: Record<string, unknown> = Object.fromEntries(
    Object.entries(cipher).filter(([field]) => !responseOnly.has(field))
  )
  let body: Record<string, unknown>
  const attachments = cipher.attachments ?? []

  if (cipher.key) {
    const itemKey = await decryptBytes(cipher.key, userKey).catch((error: unknown) => {
      if (error instanceof DecryptionError) {
        console.error(error)
        throw new ShareRefusedError("This item's key can't be opened with your key, so it can't be moved.")
      }
      throw error
    })
    if (itemKey.length !== 64) throw new ShareRefusedError("This item's key has an unexpected size.")
    body = { ...base, key: await encryptBytes(itemKey, orgKey) }
  } else {
    if (attachments.some((attachment) => !attachment.key)) {
      throw new ShareRefusedError(
        "This item has an attachment in an older format that would have to be uploaded again. Download it, " +
          "remove it from the item, move the item, then attach it again."
      )
    }
    body = (await reencryptTree(base, reencrypt)) as Record<string, unknown>
    if (attachments.length > 0) {
      const rewrapped = await Promise.all(
        attachments.map(async (attachment) => [
          attachment.id,
          {
            fileName: attachment.fileName ? await reencrypt(attachment.fileName) : null,
            key: await reencrypt(attachment.key as string),
          },
        ])
      )
      body.attachments2 = Object.fromEntries(rewrapped)
    }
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

/** Every string in `value` that is an EncString, re-encrypted; everything else as it was. */
async function reencryptTree(value: unknown, reencrypt: (value: string) => Promise<string>): Promise<unknown> {
  if (typeof value === "string") return ENC_STRING.test(value) ? reencrypt(value) : value
  if (Array.isArray(value)) return Promise.all(value.map((entry) => reencryptTree(entry, reencrypt)))
  if (value !== null && typeof value === "object") {
    const entries = await Promise.all(
      Object.entries(value).map(async ([key, entry]) => [key, await reencryptTree(entry, reencrypt)] as const)
    )
    return Object.fromEntries(entries)
  }
  return value
}
