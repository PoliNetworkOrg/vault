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
 * look at a flag. This client follows the server version, but only upwards (`itemKeysEnabled`): once seen on a
 * device, or in a build that requires them, item keys are never dropped.
 */
import { apiFetch } from "@/lib/api/client"
import type { CipherLoginUri } from "@/lib/api/types"
import { REQUIRE_ITEM_KEYS } from "@/lib/build-config"
import {
  DecryptionError,
  EncType,
  decryptBytes,
  encryptBytes,
  encryptString,
  parseEncString,
} from "@/lib/crypto/enc-string"
import { type SymmetricKey, importAuthenticatedKey } from "@/lib/crypto/symmetric-key"
import { getKeys, getStatus } from "@/lib/session"
import { UserFacingError } from "@/lib/user-error"

import { itemKeySupportSeen, rememberItemKeySupport } from "./account-trust"
import { HISTORY_FILE_NAME } from "./history-file-name"
import { type TrustStore, trustStore } from "./org-trust-store"
import { ANOTHER_APP, ENC_STRING, ENTRY, type ItemPath, type MovableAttachment, mayReencryptAt } from "./share-guard"
import { decryptUri } from "./uri-checksum"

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

/** How long the server's answer is kept: a tab left open for days asks again, as a reload would. */
export const SERVER_SUPPORT_TTL_MS = 10 * 60_000

let support: { answer: Promise<boolean>; at: number } | null = null

/**
 * What the server says, kept for a while (`SERVER_SUPPORT_TTL_MS`) rather than for the page's life; a failure isn't
 * kept, so the next write asks again. Either stale answer is harmless: a cached yes keeps writing item keys, which
 * this device does from then on anyway (`itemKeys` in the trust book), and a cached no exists only in a build that
 * doesn't require them, where it means items without keys until the answer is asked again.
 */
function serverSupport(): Promise<boolean> {
  const now = Date.now()
  if (support && now - support.at < SERVER_SUPPORT_TTL_MS) return support.answer
  const asked = {
    at: now,
    answer: apiFetch<{ version?: unknown }>("/api/config").then(
      (config) => serverStoresItemKeys(config.version),
      (error: unknown) => {
        console.error(error)
        if (support === asked) support = null
        return false
      }
    ),
  }
  support = asked
  return asked.answer
}

/** A write that would give an item no key of its own, where this client doesn't allow that. Nothing was sent. */
export class ItemKeysRefusedError extends UserFacingError {}

export interface ItemKeyPolicy {
  /** Item keys are mandatory in this build (`REQUIRE_ITEM_KEYS`). */
  required: boolean
  /** The pin key of the unlocked account, for the trust book; null when locked. */
  pinKey: CryptoKey | null
  store?: TrustStore
}

const currentPolicy = (): ItemKeyPolicy => ({
  required: REQUIRE_ITEM_KEYS,
  pinKey: getStatus() === "unlocked" ? (getKeys().pinKey ?? null) : null,
})

/**
 * Whether new items, moves and edits give items their own key. The server's version (`/api/config`) can only turn
 * them on: once this device has seen the server store item keys it remembers so in the trust book, and a build that
 * requires them (`VITE_REQUIRE_ITEM_KEYS`, the published image) never falls back. Then a server that reports an
 * older version, or doesn't answer, gets its writes refused (`ItemKeysRefusedError`) rather than a keyless item,
 * which would keep every value under one key with nothing tying them to their item (A-08). Elsewhere such a server
 * gets items without keys, which every client reads.
 */
export async function itemKeysEnabled(policy: ItemKeyPolicy = currentPolicy()): Promise<boolean> {
  const store = policy.store ?? trustStore
  if (await serverSupport()) {
    if (policy.pinKey) await rememberItemKeySupport(policy.pinKey, store)
    return true
  }
  if (policy.required) {
    throw new ItemKeysRefusedError(
      "The server doesn't say it stores item keys, which this app requires, so nothing was saved. Try again later."
    )
  }
  if (policy.pinKey && (await itemKeySupportSeen(policy.pinKey, store))) {
    throw new ItemKeysRefusedError(
      "The server no longer says it stores item keys, as it did before on this device, so nothing was saved."
    )
  }
  return false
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
  const [key, wrapped] = await Promise.all([importAuthenticatedKey(raw), encryptBytes(raw, ownerKey)]).finally(() =>
    raw.fill(0)
  )
  return { key, wrapped }
}

/** Re-encrypting the item would lose part of it, so it isn't done. The message says why, without any value. */
export class ShareRefusedError extends UserFacingError {}

/**
 * Every string in `value` that is an EncString, re-encrypted; everything else as it was. `value` is an item of type
 * `type` (the one its request carries), and `path` where the value being walked sits in it, segment by segment
 * (`ItemPath`): an EncString at a place the move guard doesn't let be re-encrypted on that type (`mayReencryptAt`: an
 * unmodelled place, another type's section, any place of an unknown type) refuses the whole operation, so nothing the
 * guard wouldn't classify is ever encrypted under another key, even if a caller skipped the guard.
 */
export async function reencryptTree(
  value: unknown,
  reencrypt: (value: string) => Promise<string>,
  type: unknown,
  path: ItemPath = []
): Promise<unknown> {
  if (typeof value === "string") {
    if (!ENC_STRING.test(value)) return value
    if (!mayReencryptAt(path, type)) {
      throw new ShareRefusedError(`This item holds encrypted data this app doesn't recognise. ${ANOTHER_APP}`)
    }
    return reencrypt(value)
  }
  if (Array.isArray(value)) {
    return Promise.all(value.map((entry) => reencryptTree(entry, reencrypt, type, [...path, ENTRY])))
  }
  if (value !== null && typeof value === "object") {
    const entries = await Promise.all(
      Object.entries(value).map(
        async ([key, entry]) => [key, await reencryptTree(entry, reencrypt, type, [...path, key])] as const
      )
    )
    return Object.fromEntries(entries)
  }
  return value
}

const unopenable = () =>
  new ShareRefusedError("Part of this item can't be opened with its key, so re-encrypting it would lose it.")

/** Decrypts with `from` (MAC verified) and encrypts under `to` with a fresh IV; refuses what can't be done faithfully. */
export function reencryptor(from: SymmetricKey, to: SymmetricKey) {
  return async (value: string): Promise<string> => {
    const parsed = parseEncString(value)
    // Type 0 can't open under any key this client holds (every key is 64 bytes, `openUserKey`): refused up front.
    if (parsed.type !== EncType.AesCbc256HmacSha256) {
      throw new ShareRefusedError(`This item holds a value this app can't re-encrypt. ${ANOTHER_APP}`)
    }
    try {
      return await encryptBytes(await decryptBytes(value, from), to)
    } catch (error) {
      if (error instanceof DecryptionError) {
        console.error(error)
        throw unopenable()
      }
      throw error
    }
  }
}

/**
 * The item's websites as they may go under another key, all still encrypted under `key`: the key that encrypts them
 * now. A checksum says that a client holding the item's key wrote the website (`uri-checksum.ts`), so a change of key
 * may carry a checksum over, never create one:
 *
 * - verified under `key`: kept, its checksum re-encrypted with every other value;
 * - no checksum: kept without one, so it is shown but never sent to the server, as before. Computing one now would
 *   vouch for whatever the server put there, perhaps a password it moved from another field. Bitwarden's clients hide
 *   such a website on an item with a key; typing it again in the item form gives it a checksum;
 * - invalid: dropped, as the item view and the edit draft drop it. A move refuses such an item before getting here
 *   (`share-guard.ts`).
 *
 * `login.uri`, the first website for older clients, is set to the first website kept, never carried over on its own:
 * the server can put any value of the item there, and it isn't shown.
 */
export async function vouchedUris(body: Record<string, unknown>, key: SymmetricKey): Promise<Record<string, unknown>> {
  const login = body.login as { uris?: unknown; uri?: unknown } | null | undefined
  if (!login || typeof login !== "object") return body
  const uris = Array.isArray(login.uris) ? (login.uris as unknown[]) : null
  let kept = uris
  if (uris) {
    const integrity = await Promise.all(
      uris.map(async (entry) => {
        if (!entry || typeof entry !== "object") return "unchecked"
        const { uri, uriChecksum } = entry as Record<string, unknown>
        // Anything but text where an EncString belongs is no website: refused, as the move guard refuses it.
        if ((uri != null && typeof uri !== "string") || (uriChecksum != null && typeof uriChecksum !== "string")) {
          throw new ShareRefusedError(`This item holds encrypted data this app doesn't recognise. ${ANOTHER_APP}`)
        }
        try {
          return (await decryptUri(entry as CipherLoginUri, key)).integrity
        } catch (error) {
          if (!(error instanceof DecryptionError)) throw error
          console.error(error)
          throw unopenable()
        }
      })
    )
    kept = uris.filter((_, index) => integrity[index] !== "invalid")
  }
  const first = kept?.[0] as { uri?: unknown } | null | undefined
  return {
    ...body,
    login: { ...login, uris: kept, uri: typeof first?.uri === "string" ? first.uri : null },
  }
}

/**
 * Attachment keys and names for `attachments2`, under `to`: only version history files that passed the move guard
 * (`inspectMove` in `share-guard.ts`), each re-wrapped from its checked 64-byte key with a fresh encryption of the
 * constant file name, never from what the server sent. The files are encrypted with their own keys and don't change.
 */
export async function rewrapAttachments(
  attachments: readonly MovableAttachment[],
  to: SymmetricKey
): Promise<Record<string, { fileName: string; key: string }>> {
  const entries = await Promise.all(
    attachments.map(
      async (attachment) =>
        [
          attachment.id,
          {
            fileName: await encryptString(HISTORY_FILE_NAME, to),
            key: await encryptBytes(attachment.key, to),
          },
        ] as const
    )
  )
  return Object.fromEntries(entries)
}

export interface RekeyOptions {
  /** The item's fields as a request body, every value encrypted under `from`. Its `key` field is replaced. */
  body: Record<string, unknown>
  /** The item's attachments, checked by the move guard (`inspectMove`): its version history files. */
  attachments: readonly MovableAttachment[]
  /** The key the item's values are encrypted with now: its item key, or its owner's key for an item without one. */
  from: SymmetricKey
  /** The new item key. */
  to: NewItemKey
}

/**
 * The item encrypted again under a new item key: every EncString in the body, each at a place the move guard
 * classified for the body's `type` (`mayReencryptAt`; an EncString anywhere else refuses), decrypted with `from` (MAC verified) and
 * encrypted under the new key with a fresh IV; attachments' keys and names re-wrapped through `attachments2`; `key` set to the
 * new key wrapped under the owner's key. Websites keep a checksum only if theirs verified under `from`
 * (`vouchedUris`). Anything that can't be re-encrypted refuses the whole operation (`ShareRefusedError`) rather than
 * send an item that would lose part of itself.
 */
export async function rekeyItem({ body, attachments, from, to }: RekeyOptions): Promise<Record<string, unknown>> {
  const reencrypt = reencryptor(from, to.key)
  const { key: _previous, attachments2: _attachments2, ...values } = body
  const rekeyed = (await reencryptTree(await vouchedUris(values, from), reencrypt, body.type)) as Record<
    string,
    unknown
  >
  if (attachments.length > 0) rekeyed.attachments2 = await rewrapAttachments(attachments, to.key)
  return { ...rekeyed, key: to.wrapped }
}
