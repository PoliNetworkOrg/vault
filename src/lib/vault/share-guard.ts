import { type CipherAttachment, CipherType, FieldType, identityFields } from "@/lib/api/types"
import { DecryptionError, decryptBytes, decryptOptional } from "@/lib/crypto/enc-string"
import { type Bytes, bytesToUtf8 } from "@/lib/crypto/encoding"
import { type SymmetricKey, importAuthenticatedKey } from "@/lib/crypto/symmetric-key"
import { parseTotp } from "@/lib/crypto/totp"

import { responseOnly } from "./payload"
import { decryptUri } from "./uri-checksum"

/**
 * What happens to an EncString at each place of an item when a move into an organization, or an edit that gives an
 * item its own key, encrypts it again under another key. `[]` stands for any entry of a list.
 *
 * - `shown`: the item view shows the value (secrets behind Show), so the user sees what is handed over. Only on the
 *   item's own type: another type's section is refused (`sectionOf`).
 * - `checked`: not shown as it is, so the value must decrypt to its kind (`checkValues`), which a value planted from
 *   elsewhere (a key, another item's password) doesn't.
 * - `replaced`: never re-encrypted from its own value: the move or the edit writes it anew.
 * - `refused`: an item holding it isn't re-encrypted at all.
 *
 * Every place where the move may re-encrypt an EncString is listed here; an EncString anywhere else refuses the move
 * (`unmodelledEncStrings`). The test in `share-guard.test.ts` renders the item view to prove every `shown` place is
 * shown and plants a foreign value in every `checked` and `refused` one, so a place can't be added without either.
 */
export const movePolicy = {
  name: "shown",
  notes: "shown",
  // The item's own key: 64 bytes (`checkValues`).
  key: "checked",
  "login.username": "shown",
  "login.password": "shown",
  // The view shows the codes, not the key: it must parse as an authenticator key.
  "login.totp": "checked",
  // Older servers and clients read the first website from here: set to the first website kept (`vouchedUris`).
  "login.uri": "replaced",
  "login.uris[].uri": "shown",
  // Must match its website (`uri-checksum.ts`), or the move is refused.
  "login.uris[].uriChecksum": "checked",
  // This client doesn't show passkeys, and most of a passkey is free text: an item with one is moved by another app.
  ...Object.fromEntries(
    [
      "credentialId",
      "keyType",
      "keyAlgorithm",
      "keyCurve",
      "keyValue",
      "rpId",
      "rpName",
      "userHandle",
      "userName",
      "userDisplayName",
      "counter",
      "discoverable",
    ].map((field) => [`login.fido2Credentials[].${field}`, "refused"])
  ),
  // Linked fields are shown by name too.
  "fields[].name": "shown",
  // Text and hidden fields are shown; a boolean must be "true" or "false" and a linked field has none (`checkValues`).
  "fields[].value": "shown",
  // In the item's password history, behind Show.
  "passwordHistory[].password": "shown",
  ...Object.fromEntries(
    ["cardholderName", "brand", "number", "expMonth", "expYear", "code"].map((field) => [`card.${field}`, "shown"])
  ),
  ...Object.fromEntries(identityFields.map((field) => [`identity.${field}`, "shown"])),
  "sshKey.privateKey": "shown",
  "sshKey.publicKey": "shown",
  "sshKey.keyFingerprint": "shown",
} as Record<string, "shown" | "checked" | "replaced" | "refused">

const knownPaths = new Set(Object.keys(movePolicy))

/** The type-specific sections and the type each belongs to: a section of another type isn't shown. */
const sections = {
  login: CipherType.Login,
  card: CipherType.Card,
  identity: CipherType.Identity,
  sshKey: CipherType.SshKey,
} as const

/** A serialized EncString, the same test the share path re-encrypts by: `<type>.<base64>` parts joined by `|`. */
const ENC_STRING = /^\d+\.[A-Za-z0-9+/]+={0,2}(\|[A-Za-z0-9+/]+={0,2})*$/

/** The paths of `value` holding an EncString, `[]` for list entries, skipping the server's bookkeeping at the top. */
function encStringPaths(value: unknown): string[] {
  const found: string[] = []
  const walk = (entry: unknown, path: string) => {
    if (typeof entry === "string") {
      if (ENC_STRING.test(entry)) found.push(path)
    } else if (Array.isArray(entry)) {
      for (const item of entry) walk(item, `${path}[]`)
    } else if (entry !== null && typeof entry === "object") {
      for (const [key, item] of Object.entries(entry)) walk(item, path ? `${path}.${key}` : key)
    }
  }
  if (value !== null && typeof value === "object") {
    for (const [key, entry] of Object.entries(value)) if (!responseOnly.has(key)) walk(entry, key)
  }
  return found
}

/**
 * The paths of the item where an EncString sits outside the places this client models (`movePolicy`). Server
 * bookkeeping that a move doesn't send back (`responseOnly`) is skipped; attachments are checked on their own
 * (`checkAttachments`).
 */
export function unmodelledEncStrings(cipher: object): string[] {
  return encStringPaths(cipher).filter((path) => !knownPaths.has(path))
}

/** What a move or a migrating edit looks at: the item's values as they will be sent, and its attachments. */
export interface MoveSubject {
  [field: string]: unknown
  id: string
  type: number
  key?: string | null
  login?: unknown
  fields?: unknown
  attachments?: readonly CipherAttachment[] | null
}

/** A version history file of this client, checked (`checkAttachments`): its id and its own 64-byte key. */
export interface MovableAttachment {
  id: string
  key: Bytes
}

/** Downloads and decrypts an attachment of the item, MAC verified: `readAttachment` in `history-store.ts`. */
export type AttachmentReader = (
  cipherId: string,
  attachment: Pick<CipherAttachment, "id" | "key">,
  itemKey: SymmetricKey,
  limit: number
) => Promise<Bytes>

const defaultReader: AttachmentReader = async (...args) => (await import("./history-store")).readAttachment(...args)

export type MoveInspection = { obstacle: string } | { obstacle: null; attachments: MovableAttachment[] }

const ANOTHER_APP = "Move it with another Bitwarden app."
const SAFE_ID = /^[A-Za-z0-9-]{1,64}$/

/** A refusal: thrown inside the checks, returned by `inspectMove`. The message names no value. */
class Obstacle extends Error {}

/**
 * Whether an item may be encrypted again under another key (a move into an organization, or an edit giving it its
 * own key), and its attachments as they will be re-wrapped. The guard behind "a move hands over only what the user
 * can see" (AGENTS.md): each value is either shown in the item view or checked to be what its place says
 * (`movePolicy`), because a malicious server can put any other value encrypted under the same key there (another
 * item's key or password, the account's private key) and read it back under the organization's key.
 *
 * `key` is the key that wraps the item's own key, or encrypts its values when it has none: the user key for a
 * personal item. `read` downloads attachments (tests pass their own).
 */
export async function inspectMove(
  subject: MoveSubject,
  key: SymmetricKey,
  read: AttachmentReader = defaultReader
): Promise<MoveInspection> {
  try {
    if (unmodelledEncStrings(subject).length > 0) {
      throw new Obstacle(
        "This item holds encrypted data this app doesn't recognise, and moving it would hand that data to the " +
          `organization. ${ANOTHER_APP}`
      )
    }
    checkStructure(subject)
    let itemKey = key
    if (subject.key) {
      const raw = await decryptBytes(subject.key, key)
      if (raw.length !== 64) throw new Obstacle("This item's key has an unexpected size, so it can't be moved.")
      itemKey = await importAuthenticatedKey(raw)
    }
    await checkValues(subject, itemKey)
    const attachments = await checkAttachments(subject, itemKey, read)
    return { obstacle: null, attachments }
  } catch (error) {
    if (error instanceof Obstacle) return { obstacle: error.message }
    if (error instanceof DecryptionError) {
      console.error(error)
      return { obstacle: "Part of this item can't be opened with its key, so it can't be moved." }
    }
    throw error
  }
}

/** Why the item must not be moved into an organization, or null: `inspectMove` without its attachments' keys. */
export async function shareObstacle(
  subject: MoveSubject,
  key: SymmetricKey,
  read: AttachmentReader = defaultReader
): Promise<string | null> {
  return (await inspectMove(subject, key, read)).obstacle
}

/** Passkeys, and sections of another type: places the item view doesn't show. */
function checkStructure(subject: MoveSubject) {
  const login = subject.login as { fido2Credentials?: unknown } | null | undefined
  if (Array.isArray(login?.fido2Credentials) && login.fido2Credentials.length > 0) {
    throw new Obstacle(`This item has a passkey, which this app can't show. ${ANOTHER_APP}`)
  }
  for (const [section, type] of Object.entries(sections)) {
    if (type === subject.type) continue
    if (encStringPaths({ [section]: subject[section] }).length > 0) {
      throw new Obstacle(`This item holds data of another item type, which this app doesn't show. ${ANOTHER_APP}`)
    }
  }
}

/** The `checked` values of `movePolicy` (the item key is checked by the caller), decrypted with the item's key. */
async function checkValues(subject: MoveSubject, itemKey: SymmetricKey) {
  const login = subject.login as
    | { totp?: string | null; uris?: { uri: string | null; uriChecksum?: string | null }[] | null }
    | null
    | undefined
  const totp = await decryptOptional(login?.totp, itemKey)
  if (totp !== null) {
    try {
      parseTotp(totp)
    } catch {
      // The parse error isn't logged: it may quote the value.
      throw new Obstacle(
        "This item's verification code key isn't one this app can read, so it can't be moved. Correct it first."
      )
    }
  }
  for (const entry of Array.isArray(login?.uris) ? login.uris : []) {
    if ((await decryptUri(entry, itemKey)).integrity === "invalid") {
      throw new Obstacle(
        `One of this item's websites failed its integrity check, so this app hides it and won't move it. ${ANOTHER_APP}`
      )
    }
  }
  const fields = Array.isArray(subject.fields) ? (subject.fields as { type?: unknown; value?: string | null }[]) : []
  for (const field of fields) {
    if (field.type === FieldType.Linked && field.value != null) {
      throw new Obstacle(`This item has a linked field holding a value, which this app doesn't show. ${ANOTHER_APP}`)
    }
    if (field.type === FieldType.Boolean) {
      const value = await decryptOptional(field.value, itemKey)
      if (value !== null && value !== "true" && value !== "false") {
        throw new Obstacle(`This item has a yes/no field holding another value. ${ANOTHER_APP}`)
      }
    }
  }
}

/**
 * The item's attachments, which this client doesn't show: only its own version history files may go along, each
 * verified to be one (its name, a 64-byte key, and contents that decrypt and parse as this item's history), and
 * re-wrapped from those checked values, never from what the server sent (`rewrapAttachments`). Any other attachment
 * refuses the move: its name and key would be re-encrypted unseen, and its MAC proves nothing (an EncString of
 * another item can be served as an attachment that verifies).
 */
async function checkAttachments(
  subject: MoveSubject,
  itemKey: SymmetricKey,
  read: AttachmentReader
): Promise<MovableAttachment[]> {
  const attachments = subject.attachments ?? []
  if (attachments.length === 0) return []
  // The history code loads with the first edit or move that needs it, not with the vault.
  const { HISTORY_FILE_NAME, HistoryFormatError, NewerHistoryError, historyLimits, parseHistoryFile } =
    await import("./history")
  const other = new Obstacle(`This item has attachments, which this app can't show. ${ANOTHER_APP}`)
  const checked: MovableAttachment[] = []
  for (const attachment of attachments) {
    if (typeof attachment.id !== "string" || !SAFE_ID.test(attachment.id)) throw other
    if (!attachment.fileName || !attachment.key) throw other
    let name: string
    let raw: Bytes
    try {
      name = bytesToUtf8(await decryptBytes(attachment.fileName, itemKey))
      raw = await decryptBytes(attachment.key, itemKey)
    } catch (error) {
      if (!(error instanceof DecryptionError)) throw error
      console.error(error)
      throw other
    }
    if (name !== HISTORY_FILE_NAME || raw.length !== 64) throw other
    if (Number(attachment.size) > historyLimits.fileBytes) throw other
    let contents: Bytes
    try {
      contents = await read(subject.id, attachment, itemKey, historyLimits.fileBytes)
    } catch (error) {
      console.error(error)
      if (error instanceof DecryptionError || error instanceof HistoryFormatError) throw other
      throw new Obstacle("This item's version history couldn't be checked, so it wasn't moved. Try again.")
    }
    try {
      parseHistoryFile(bytesToUtf8(contents), subject.id)
    } catch (error) {
      console.error(error)
      if (error instanceof NewerHistoryError) {
        throw new Obstacle("This item's version history comes from a newer version of this app. Update it first.")
      }
      throw other
    }
    checked.push({ id: attachment.id, key: raw })
  }
  return checked
}
