/**
 * Item keys ("cipher key encryption"): each item encrypted under a random 64-byte key of its own, stored in the item's
 * `key` field wrapped (type 2 EncString, fresh IV) under its owner's key: the user key for a personal item, the
 * organization key for an organization's. Every value of the item, and the keys and names of its attachments (the
 * version history file included), are encrypted under the item key.
 *
 *   owner key ──wraps──▶ item key ──encrypts──▶ name, notes, login, card, identity, fields, passkeys, password history,
 *                                               URI checksums, attachment keys and names
 *
 * This is how current Bitwarden clients write every item: their SDK gives an item without a key a new one whenever it
 * encrypts it (a new item, an edit, a move into an organization). Older clients did so only with the server's
 * `enableCipherKeyEncryption` flag on a server from 2024.2.0, the first to store the field; current ones no longer
 * look at a flag. This client follows the server version: a server older than `ITEM_KEY_MIN_SERVER_VERSION`, or one
 * whose version can't be read, gets items without keys, which every client reads.
 */
import { apiFetch } from "@/lib/api/client"
import type { CipherAttachment } from "@/lib/api/types"
import {
  DecryptionError,
  EncType,
  decryptBytes,
  decryptString,
  encryptBytes,
  encryptString,
  parseEncString,
} from "@/lib/crypto/enc-string"
import { type SymmetricKey, importAuthenticatedKey } from "@/lib/crypto/symmetric-key"
import { UserFacingError } from "@/lib/user-error"

import { sha256Base64 } from "./uri-checksum"

export const ITEM_KEY_MIN_SERVER_VERSION = "2024.2.0"

/** Whether a server reporting `version` in `/api/config` stores item keys (Vaultwarden 1.37.5 reports 2026.6.0). */
export function serverStoresItemKeys(version: unknown): boolean {
  if (typeof version !== "string") return false
  const parse = (text: string) => /^(\d+)\.(\d+)\.(\d+)/.exec(text)?.slice(1).map(Number)
  const have = parse(version)
  const need = parse(ITEM_KEY_MIN_SERVER_VERSION) as number[]
  if (!have) return false
  for (let index = 0; index < need.length; index++) {
    const difference = (have[index] ?? 0) - (need[index] ?? 0)
    if (difference !== 0) return difference > 0
  }
  return true
}

let support: Promise<boolean> | null = null

/**
 * Whether new items, moves and edits give items their own key, from the server's version (`/api/config`, asked once
 * per page). When the server can't be asked, items are written without keys and the next write asks again.
 */
export function itemKeysEnabled(): Promise<boolean> {
  support ??= apiFetch<{ version?: unknown }>("/api/config").then(
    (config) => serverStoresItemKeys(config.version),
    (error: unknown) => {
      console.error(error)
      support = null
      return false
    }
  )
  return support
}

/** Forgets the server's answer (tests, or a client pointed at another server). */
export function resetItemKeySupport(): void {
  support = null
}

export interface NewItemKey {
  key: SymmetricKey
  /** The item key wrapped under the owner's key: the item's `key` field. */
  wrapped: string
}

/** A fresh item key: 64 random bytes, wrapped under `ownerKey` as a type 2 EncString with a fresh IV. */
export async function newItemKey(ownerKey: SymmetricKey): Promise<NewItemKey> {
  const raw = crypto.getRandomValues(new Uint8Array(64))
  const [key, wrapped] = await Promise.all([importAuthenticatedKey(raw), encryptBytes(raw, ownerKey)])
  return { key, wrapped }
}

/** Re-encrypting the item would lose part of it, so it isn't done. The message says why, without any value. */
export class ShareRefusedError extends UserFacingError {}

/** A serialized EncString: `<type>.<base64>` parts joined by `|`. Dates, numbers and ids never look like this. */
const ENC_STRING = /^\d+\.[A-Za-z0-9+/]+={0,2}(\|[A-Za-z0-9+/]+={0,2})*$/

/** Every string in `value` that is an EncString, re-encrypted; everything else as it was. */
export async function reencryptTree(value: unknown, reencrypt: (value: string) => Promise<string>): Promise<unknown> {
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

/** Decrypts with `from` (MAC verified) and encrypts under `to` with a fresh IV; refuses what can't be done faithfully. */
export function reencryptor(from: SymmetricKey, to: SymmetricKey) {
  return async (value: string): Promise<string> => {
    const parsed = parseEncString(value)
    if (parsed.type !== EncType.AesCbc256HmacSha256 && parsed.type !== EncType.AesCbc256) {
      throw new ShareRefusedError(
        "This item holds a value this app can't re-encrypt. Move it with another Bitwarden app."
      )
    }
    try {
      return await encryptBytes(await decryptBytes(value, from), to)
    } catch (error) {
      if (error instanceof DecryptionError) {
        console.error(error)
        throw new ShareRefusedError(
          "Part of this item can't be opened with its key, so re-encrypting it would lose it."
        )
      }
      throw error
    }
  }
}

/** Attachment keys and names re-encrypted for `attachments2`; their files are encrypted with their own keys. */
export async function rewrapAttachments(
  attachments: readonly CipherAttachment[],
  reencrypt: (value: string) => Promise<string>
): Promise<Record<string, { fileName: string; key: string }>> {
  if (attachments.some((attachment) => !attachment.key)) {
    throw new ShareRefusedError(
      "This item has an attachment in an older format that would have to be uploaded again. Download it, " +
        "remove it from the item, move the item, then attach it again."
    )
  }
  if (attachments.some((attachment) => !attachment.fileName)) {
    throw new ShareRefusedError("This item has a damaged attachment without a name. Remove it first.")
  }
  const entries = await Promise.all(
    attachments.map(
      async (attachment) =>
        [
          attachment.id,
          {
            fileName: await reencrypt(attachment.fileName as string),
            key: await reencrypt(attachment.key as string),
          },
        ] as const
    )
  )
  return Object.fromEntries(entries)
}

export interface RekeyOptions {
  /** The item's fields as a request body, every value encrypted under `from`. Its `key` field is replaced. */
  body: Record<string, unknown>
  /** The item's attachments as the server listed them, keys and names under `from`. */
  attachments: readonly CipherAttachment[]
  /** The key the item's values are encrypted with now: its item key, or its owner's key for an item without one. */
  from: SymmetricKey
  /** The new item key. */
  to: NewItemKey
  /**
   * Compute every URI checksum again from the decrypted URI. For an item that had no key of its own: Bitwarden
   * clients check checksums only for items with a key, and drop a URI whose checksum is missing or wrong, so the
   * stored ones (possibly missing or stale) can't be carried over. An item that already had a key keeps its checksums
   * as they were, re-encrypted, valid or not.
   */
  regenerateChecksums: boolean
}

/**
 * The item encrypted again under a new item key: every EncString in the body, wherever it is (passkeys, password
 * history, linked fields, fields from newer servers included), decrypted with `from` (MAC verified) and encrypted
 * under the new key with a fresh IV; attachments' keys and names re-wrapped through `attachments2`; `key` set to the
 * new key wrapped under the owner's key. Anything that can't be re-encrypted refuses the whole operation
 * (`ShareRefusedError`) rather than send an item that would lose part of itself.
 */
export async function rekeyItem({
  body,
  attachments,
  from,
  to,
  regenerateChecksums,
}: RekeyOptions): Promise<Record<string, unknown>> {
  const reencrypt = reencryptor(from, to.key)
  const { key: _previous, attachments2: _attachments2, ...values } = body
  const rekeyed = (await reencryptTree(values, reencrypt)) as Record<string, unknown>
  if (regenerateChecksums) await regenerateUriChecksums(rekeyed, to.key)
  if (attachments.length > 0) rekeyed.attachments2 = await rewrapAttachments(attachments, reencrypt)
  return { ...rekeyed, key: to.wrapped }
}

/** Sets each URI's checksum to base64(SHA-256(URI)) encrypted under `key`, the URI being decrypted with `key`. */
async function regenerateUriChecksums(body: Record<string, unknown>, key: SymmetricKey): Promise<void> {
  const login = body.login as { uris?: unknown } | null | undefined
  if (!login || !Array.isArray(login.uris)) return
  login.uris = await Promise.all(
    login.uris.map(async (entry: Record<string, unknown> | null) => {
      if (!entry || typeof entry.uri !== "string") return entry
      const uri = await decryptString(entry.uri, key)
      return { ...entry, uriChecksum: await encryptString(await sha256Base64(uri), key) }
    })
  )
}
