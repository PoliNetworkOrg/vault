import {
  type Cipher,
  type CipherField,
  type CipherLoginUri,
  type CipherPasswordHistory,
  CipherType,
  FieldType,
  identityFields,
} from "@/lib/api/types"
import { encryptString } from "@/lib/crypto/enc-string"
import type { SymmetricKey } from "@/lib/crypto/symmetric-key"

import { type ItemDraft, emptyDraft } from "./draft"
import { sha256Base64 } from "./uri-checksum"

/** Bitwarden clients keep this many previous passwords per item. */
export const PASSWORD_HISTORY_LIMIT = 5

/**
 * Fields of a cipher response that are the server's own bookkeeping, not part of a cipher request. Everything else
 * the server sent, including fields this client doesn't know, goes back unchanged: dropping `archivedDate`, for one,
 * would unarchive the item.
 */
export const responseOnly = new Set([
  "object",
  "id",
  "edit",
  "viewPassword",
  "permissions",
  "organizationUseTotp",
  "creationDate",
  "revisionDate",
  "deletedDate",
  "collectionIds",
  "attachments",
])

export interface CipherRequest {
  [field: string]: unknown
  type: CipherType
  organizationId: string | null
  folderId: string | null
  name: string
  encryptedFor: string
  lastKnownRevisionDate?: string
}

export interface BuildRequestOptions {
  draft: ItemDraft
  /** The item as the server sent it and as it was decrypted into the form; null when creating an item. */
  existing: { cipher: Cipher; original: ItemDraft } | null
  /** The key that encrypts the item's values: its item key if it has one (or gets one), else its owner's key. */
  key: SymmetricKey
  /** The account the item is encrypted for. Vaultwarden refuses items without it. */
  userId: string
  now: Date
  /**
   * Creating only: the organization the user explicitly chose in the form, with `key` its (guarded) key. Null or
   * absent: the personal vault. Ignored for edits, which always keep the stored owner.
   */
  newItemOrganizationId?: string | null
  /**
   * Creating only: the new item's own key wrapped under its owner's key (`newItemKey`), with `key` the item key
   * itself. Absent: the item is encrypted directly under `key`, its owner's key. Edits keep the stored `key`.
   */
  wrappedItemKey?: string | null
}

/**
 * Builds the body of `POST /api/ciphers` or `PUT /api/ciphers/{id}` from a draft.
 *
 * An edit starts from the encrypted item as the server sent it. A value the user didn't change keeps its ciphertext;
 * a changed one is encrypted again, with a fresh IV, under the same key. So passkeys, URI match settings, linked
 * fields, attachments, the item's own key and fields from newer servers survive the edit untouched.
 */
export async function buildCipherRequest({
  draft,
  existing,
  key,
  userId,
  now,
  newItemOrganizationId = null,
  wrappedItemKey = null,
}: BuildRequestOptions): Promise<CipherRequest> {
  const cipher = existing?.cipher ?? null
  const original = existing?.original ?? emptyDraft(draft.type)
  if (cipher && cipher.type !== draft.type) throw new Error("An item's type can't change")
  const nowIso = now.toISOString()

  /** The stored ciphertext when the value is unchanged, else the new value encrypted (null when emptied). */
  const value = async (stored: string | null | undefined, before: string, after: string): Promise<string | null> => {
    if (cipher && after === before && stored !== undefined) return stored
    return after === "" ? null : encryptString(after, key)
  }

  const name = await value(cipher?.name, original.name, draft.name)
  if (!name) throw new Error("An item needs a name")

  const passwordHistory: CipherPasswordHistory[] = []
  const request: CipherRequest = {
    ...(cipher ? Object.fromEntries(Object.entries(cipher).filter(([field]) => !responseOnly.has(field))) : {}),
    type: draft.type,
    // An edit keeps the stored owner, never anything from the form: moving into an organization is a share
    // (`share.ts`), never a side effect of an edit. A new item goes where the user explicitly chose. Either way an
    // organization's key reaches this function only through the guardrail (`org-guard.ts`): the server knows this
    // account's public key, so it could hand out an organization key of its own and read what is encrypted to it.
    organizationId: cipher ? cipher.organizationId : newItemOrganizationId,
    folderId: draft.folderId,
    name,
    notes: await value(cipher?.notes, original.notes, draft.notes),
    favorite: draft.favorite,
    reprompt: draft.reprompt ? 1 : 0,
    key: cipher ? (cipher.key ?? null) : wrappedItemKey,
    fields: await buildFields(),
    encryptedFor: userId,
  }
  if (cipher) request.lastKnownRevisionDate = cipher.revisionDate

  switch (draft.type) {
    case CipherType.Login:
      request.login = await buildLogin()
      break
    case CipherType.SecureNote:
      request.secureNote = cipher?.secureNote ?? { type: 0 }
      break
    case CipherType.Card: {
      const stored = cipher?.card
      const card = draft.card
      const before = original.card
      request.card = {
        ...stored,
        cardholderName: await value(stored?.cardholderName, before.cardholderName, card.cardholderName),
        brand: await value(stored?.brand, before.brand, card.brand),
        number: await value(stored?.number, before.number, card.number),
        expMonth: await value(stored?.expMonth, before.expMonth, card.expMonth),
        expYear: await value(stored?.expYear, before.expYear, card.expYear),
        code: await value(stored?.code, before.code, card.code),
      }
      break
    }
    case CipherType.Identity: {
      const stored = cipher?.identity
      const identity: Record<string, unknown> = { ...stored }
      for (const field of identityFields) {
        identity[field] = await value(stored?.[field], original.identity[field], draft.identity[field])
      }
      request.identity = identity
      break
    }
    case CipherType.SshKey:
      // Key material is never edited (see `ItemDraft.sshKey`); the stored values go back as they are.
      if (!cipher) throw new Error("SSH keys can't be created here")
      request.sshKey = cipher.sshKey ?? null
      break
  }

  await addHiddenFieldHistory()
  request.passwordHistory =
    passwordHistory.length > 0
      ? [...passwordHistory, ...(cipher?.passwordHistory ?? [])].slice(0, PASSWORD_HISTORY_LIMIT)
      : (cipher?.passwordHistory ?? null)
  return request

  async function buildLogin() {
    const stored = cipher?.login
    const login = draft.login
    const before = original.login

    const uris: CipherLoginUri[] = []
    for (const entry of login.uris) {
      const source = entry.source === null ? undefined : stored?.uris?.[entry.source]
      const previous = before.uris.find((candidate) => candidate.source !== null && candidate.source === entry.source)
      if (source && previous && entry.value === previous.value) {
        // Unchanged: the entry as it was, checksum and match setting included. A missing checksum stays missing:
        // computing one now would vouch for a value the server may have moved here from another field
        // (`uri-checksum.ts`). Entries whose checksum is invalid never reach the draft.
        uris.push(source)
        continue
      }
      const uri = entry.value.trim()
      if (!uri) continue
      uris.push({
        ...(source ?? { match: null }),
        uri: await encryptString(uri, key),
        // Checked against the decrypted URI on every decrypt (`uri-checksum.ts`): a URI whose checksum doesn't match
        // is dropped, and only a matching one is sent to the icon service. It must follow every change of the URI,
        // except a restored one the version didn't vouch for (`restoreUris`): that one goes back without a checksum.
        uriChecksum: entry.unvouched ? null : await encryptString(await sha256Base64(uri), key),
      })
    }

    const passwordChanged = cipher !== null && login.password !== before.password
    if (passwordChanged && before.password !== "" && stored?.password) {
      // The previous password keeps its ciphertext; only the date is new.
      passwordHistory.push({ password: stored.password, lastUsedDate: nowIso })
    }

    return {
      ...stored,
      username: await value(stored?.username, before.username, login.username),
      password: await value(stored?.password, before.password, login.password),
      totp: await value(stored?.totp, before.totp, login.totp === before.totp ? before.totp : login.totp.trim()),
      uris: uris.length === 0 && !stored?.uris ? null : uris,
      // Older servers and clients read the first URI from here.
      uri: uris[0]?.uri ?? null,
      passwordRevisionDate: passwordChanged ? nowIso : (stored?.passwordRevisionDate ?? null),
    }
  }

  async function buildFields(): Promise<CipherField[] | null> {
    const fields: CipherField[] = []
    for (const field of draft.fields) {
      const source = field.source === null ? undefined : cipher?.fields?.[field.source]
      const previous = original.fields.find(
        (candidate) => candidate.source !== null && candidate.source === field.source
      )
      if (source && previous) {
        // An existing field keeps its type, linked id and anything else stored with it.
        fields.push({
          ...source,
          name: await value(source.name, previous.name, field.name),
          value: await value(source.value, previous.value, field.value),
        })
        continue
      }
      if (field.name === "" && field.value === "") continue
      fields.push({
        name: field.name === "" ? null : await encryptString(field.name, key),
        value: field.value === "" ? null : await encryptString(field.value, key),
        type: field.type,
        linkedId: null,
      })
    }
    return fields.length === 0 && !cipher?.fields ? null : fields
  }

  /** Like Bitwarden clients: a hidden field that was removed or changed goes to the history as `name: value`. */
  async function addHiddenFieldHistory() {
    if (!cipher) return
    for (const previous of original.fields) {
      if (previous.type !== FieldType.Hidden || !previous.name || !previous.value) continue
      const current = draft.fields.find((field) => field.type === FieldType.Hidden && field.name === previous.name)
      if (current?.value === previous.value) continue
      passwordHistory.push({
        password: await encryptString(`${previous.name}: ${previous.value}`, key),
        lastUsedDate: nowIso,
      })
    }
  }
}
