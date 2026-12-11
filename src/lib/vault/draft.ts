import { type Cipher, CipherType, type IdentityField, identityFields } from "@/lib/api/types"
import { decryptOptional, decryptString } from "@/lib/crypto/enc-string"
import type { SymmetricKey } from "@/lib/crypto/symmetric-key"

import { decryptUri } from "./uri-checksum"

/**
 * The editable, decrypted form of an item. It lives only in the form's React state: never in storage, the URL or the
 * query cache, so locking (which unmounts the vault page) discards it.
 *
 * URIs and custom fields remember which entry of the encrypted item they came from (`source`), so saving can keep
 * that entry's other properties (match setting, checksum, linked id, fields from newer servers) and its ciphertext
 * when the value is unchanged.
 */
export interface ItemDraft {
  type: CipherType
  name: string
  notes: string
  favorite: boolean
  reprompt: boolean
  folderId: string | null
  login: { username: string; password: string; totp: string; uris: UriDraft[] }
  card: CardDraft
  identity: Record<IdentityField, string>
  /** Shown, never edited: changing a key pair would mean regenerating its public key and fingerprint. */
  sshKey: { privateKey: string; publicKey: string; fingerprint: string }
  fields: FieldDraft[]
}

export interface UriDraft {
  /** Stable React key; not sent anywhere. */
  id: string
  value: string
  /** Index in the encrypted item's `login.uris`, or null for a new entry. */
  source: number | null
  /** The stored entry's checksum verified under the item's key (`uri-checksum.ts`). Set from the encrypted item only. */
  verified?: boolean
  /**
   * Restored from a version in which it had no valid checksum (`applySnapshot`): saved without one, so a value the
   * server may have moved there is never vouched for. Typing in the entry clears it.
   */
  unvouched?: true
}

export interface FieldDraft {
  id: string
  name: string
  value: string
  type: number
  /** Index in the encrypted item's `fields`, or null for a new field. */
  source: number | null
}

export interface CardDraft {
  cardholderName: string
  brand: string
  number: string
  expMonth: string
  expYear: string
  code: string
}

/** The item types this client can create. SSH keys can be edited but not created. */
export const creatableTypes = [CipherType.Login, CipherType.SecureNote, CipherType.Card, CipherType.Identity] as const
export type CreatableType = (typeof creatableTypes)[number]

export function isCreatableType(value: unknown): value is CreatableType {
  return creatableTypes.includes(value as CreatableType)
}

let nextId = 0
export function draftId(): string {
  nextId += 1
  return `d${nextId}`
}

const emptyIdentity = () =>
  Object.fromEntries(identityFields.map((field) => [field, ""])) as Record<IdentityField, string>

export function emptyDraft(type: CipherType, folderId: string | null = null): ItemDraft {
  return {
    type,
    name: "",
    notes: "",
    favorite: false,
    reprompt: false,
    folderId,
    login: {
      username: "",
      password: "",
      totp: "",
      uris: type === CipherType.Login ? [{ id: draftId(), value: "", source: null }] : [],
    },
    card: { cardholderName: "", brand: "", number: "", expMonth: "", expYear: "", code: "" },
    identity: emptyIdentity(),
    sshKey: { privateKey: "", publicKey: "", fingerprint: "" },
    fields: [],
  }
}

/**
 * Decrypts an encrypted item into a draft, entry by entry, so that each draft value lines up with the ciphertext it
 * came from. Unlike the view model, nothing is filtered out: an empty URI stays in the draft and so in the item.
 */
export async function decryptDraft(cipher: Cipher, key: SymmetricKey): Promise<ItemDraft> {
  const text = async (value: string | null | undefined) => (await decryptOptional(value, key)) ?? ""
  const draft = emptyDraft(cipher.type, cipher.folderId)
  draft.login.uris = []

  const login = cipher.login
  const card = cipher.card
  const ssh = cipher.sshKey
  const [name, notes, loginValues, uris, cardValues, identity, sshValues, fields] = await Promise.all([
    decryptString(cipher.name, key),
    text(cipher.notes),
    Promise.all([text(login?.username), text(login?.password), text(login?.totp)]),
    // A website whose checksum is invalid is left out, as in the item view (`uri-checksum.ts`), so saving drops it.
    Promise.all(
      (login?.uris ?? []).map(async (entry, source): Promise<UriDraft | null> => {
        const { uri, integrity } = await decryptUri(entry, key)
        return integrity === "invalid"
          ? null
          : { id: draftId(), value: uri ?? "", source, verified: integrity === "verified" }
      })
    ).then((entries) => entries.filter((entry): entry is UriDraft => entry !== null)),
    Promise.all([
      text(card?.cardholderName),
      text(card?.brand),
      text(card?.number),
      text(card?.expMonth),
      text(card?.expYear),
      text(card?.code),
    ]),
    Promise.all(identityFields.map(async (field) => [field, await text(cipher.identity?.[field])] as const)),
    Promise.all([text(ssh?.privateKey), text(ssh?.publicKey), text(ssh?.keyFingerprint)]),
    Promise.all(
      (cipher.fields ?? []).map(async (field, source) => ({
        id: draftId(),
        name: await text(field.name),
        value: await text(field.value),
        type: field.type,
        source,
      }))
    ),
  ])

  const [username, password, totp] = loginValues
  const [cardholderName, brand, number, expMonth, expYear, code] = cardValues
  const [privateKey, publicKey, fingerprint] = sshValues
  return {
    ...draft,
    name,
    notes,
    favorite: cipher.favorite,
    reprompt: cipher.reprompt === 1,
    login: { username, password, totp, uris },
    card: { cardholderName, brand, number, expMonth, expYear, code },
    identity: Object.fromEntries(identity) as Record<IdentityField, string>,
    sshKey: { privateKey, publicKey, fingerprint },
    fields,
  }
}

/** Whether the draft differs from what was loaded, ignoring the React keys of list entries. */
export function draftChanged(original: ItemDraft, draft: ItemDraft): boolean {
  const strip = (value: ItemDraft) =>
    JSON.stringify({
      ...value,
      login: { ...value.login, uris: value.login.uris.map(({ value: uri, source }) => ({ uri, source })) },
      fields: value.fields.map(({ id: _id, ...field }) => field),
    })
  return strip(original) !== strip(draft)
}
