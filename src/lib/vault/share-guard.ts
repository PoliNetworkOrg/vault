import { type CipherAttachment, CipherType, FieldType, identityFields, isCipherType } from "@/lib/api/types"
import { DecryptionError, NotTextError, decryptBytes, decryptString } from "@/lib/crypto/enc-string"
import { type Bytes, bytesToUtf8 } from "@/lib/crypto/encoding"
import { type SymmetricKey, takeAuthenticatedKey } from "@/lib/crypto/symmetric-key"
import { parseTotp } from "@/lib/crypto/totp"

import { responseOnly } from "./payload"
import { decryptUri } from "./uri-checksum"

/**
 * What happens to an EncString at each place of an item when a move into an organization, or an edit that gives an
 * item its own key, encrypts it again under another key. `[]` stands for any entry of a list.
 *
 * - `shown`: the item view shows the value (secrets behind Show), so the user sees what is handed over. Only on the
 *   item's own type: another type's section is refused (`checkStructure`). It must also decode as text
 *   (`checkShown`): binary plaintext, such as the account's private key or another item's key, would be shown as
 *   replacement characters while the move re-encrypts its bytes. The item view marks such an item broken.
 * - `checked`: not shown as it is, so the value must decrypt to its kind (`checkValues`), which a value planted from
 *   elsewhere (a key, another item's password) doesn't.
 * - `replaced`: never re-encrypted from its own value: the move or the edit writes it anew.
 * - `refused`: an item holding it isn't re-encrypted at all.
 *
 * Every place where the move may re-encrypt an EncString is listed here; an EncString anywhere else refuses the move
 * (`unrecognisedPlaces`). The test in `share-guard.test.ts` renders the item view to prove every `shown` place is
 * shown, and plants key material in every place, so a place can't be added without either.
 */
export const movePolicy = {
  name: "shown",
  notes: "shown",
  // The item's own key: 64 bytes (`checkValues`).
  key: "checked",
  "login.username": "shown",
  "login.password": "shown",
  // The authenticator key, behind Show beside its codes; it must also parse as one (`checkValues`).
  "login.totp": "shown",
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

/**
 * A place in an item, as a list of structural segments: a property name, or `ENTRY` for any entry of a list. Paths
 * are never joined into one string, so a property the server names `"login.password"` or `"fields[].value"` is one
 * segment that matches no place, not the place it spells (CR-15).
 */
export const ENTRY = null
export type PathSegment = string | typeof ENTRY
export type ItemPath = readonly PathSegment[]

/** `movePolicy`'s keys as structural paths: `.` separates properties, a trailing `[]` is a list's entry. */
function parsePolicyPath(path: string): PathSegment[] {
  return path.split(".").flatMap((part) => (part.endsWith("[]") ? [part.slice(0, -2), ENTRY] : [part]))
}

/** An unambiguous key for a structural path: JSON keeps `"a.b"` apart from `"a"` then `"b"`, and an entry is `null`. */
const pathKey = (path: ItemPath) => JSON.stringify(path)

const policyByPath = new Map(Object.entries(movePolicy).map(([path, rule]) => [pathKey(parsePolicyPath(path)), rule]))

/** The rule for a structural path, or undefined for a place this client doesn't model. */
export function ruleAt(path: ItemPath): (typeof movePolicy)[string] | undefined {
  return policyByPath.get(pathKey(path))
}

/** The type-specific sections and the type each belongs to: a section of another type isn't shown. */
const sections: ReadonlyMap<string, CipherType> = new Map([
  ["login", CipherType.Login],
  ["card", CipherType.Card],
  ["identity", CipherType.Identity],
  ["sshKey", CipherType.SshKey],
])

/**
 * Whether the move, or a migrating edit, may re-encrypt an EncString at `path` of an item of type `type`: only places
 * the guard classified as shown, checked or replaced, on an item of a type this client shows, and never in another
 * type's section (`checkStructure`). `rekeyItem` refuses anything else, as a second line behind `inspectMove`.
 */
export function mayReencryptAt(path: ItemPath, type: unknown): boolean {
  if (!isCipherType(type)) return false
  const section = typeof path[0] === "string" ? sections.get(path[0]) : undefined
  if (section !== undefined && section !== type) return false
  const rule = ruleAt(path)
  return rule === "shown" || rule === "checked" || rule === "replaced"
}

/**
 * The item's top-level properties that may hold EncStrings: the ones the item view decrypts and shows (`decryptCipher`
 * and the password history), and the item's own key. An EncString under any other property (the newer servers'
 * `bankAccount`, `driversLicense` or `passport`, or anything the server adds) refuses the move, whatever its name.
 * `share-guard.test.ts` checks this list against the policy and against what `decryptCipher` reads.
 */
export const ITEM_FIELDS: ReadonlySet<string> = new Set([
  "name",
  "notes",
  "key",
  "login",
  "card",
  "identity",
  "sshKey",
  "fields",
  "passwordHistory",
])

/** A property name that reads as a path (`.`, `[` or `]`): no Bitwarden item has one, and it only serves confusion. */
const AMBIGUOUS_NAME = /[.[\]]/

/** A path as the guard reports it: JSON, so `["login.password"]` reads apart from `["login","password"]`. */
const describePath = (path: ItemPath) => pathKey(path)

/** A serialized EncString, the same test the share path re-encrypts by: `<type>.<base64>` parts joined by `|`. */
export const ENC_STRING = /^\d+\.[A-Za-z0-9+/]+={0,2}(\|[A-Za-z0-9+/]+={0,2})*$/

interface Walked {
  /** Every EncString with its structural path. */
  found: [path: ItemPath, value: string][]
  /** Every property name that reads as a path, with where it is. */
  ambiguous: ItemPath[]
}

/** The EncStrings of `value` with their structural paths, skipping the server's bookkeeping at the top. */
function walkItem(value: unknown): Walked {
  const walked: Walked = { found: [], ambiguous: [] }
  const walk = (entry: unknown, path: PathSegment[]) => {
    if (typeof entry === "string") {
      if (ENC_STRING.test(entry)) walked.found.push([path, entry])
    } else if (Array.isArray(entry)) {
      for (const item of entry) walk(item, [...path, ENTRY])
    } else if (entry !== null && typeof entry === "object") {
      for (const [key, item] of Object.entries(entry)) {
        if (AMBIGUOUS_NAME.test(key)) walked.ambiguous.push([...path, key])
        walk(item, [...path, key])
      }
    }
  }
  if (value !== null && typeof value === "object") {
    for (const [key, entry] of Object.entries(value)) {
      if (responseOnly.has(key)) continue
      if (AMBIGUOUS_NAME.test(key)) walked.ambiguous.push([key])
      walk(entry, [key])
    }
  }
  return walked
}

const encStrings = (value: unknown) => walkItem(value).found

/**
 * What the guard doesn't recognise in the item, as JSON paths: an EncString outside the places this client models
 * (`movePolicy`, matched segment by segment) or under a top-level property the item view doesn't show
 * (`ITEM_FIELDS`), and any property whose name reads as a path. Server bookkeeping that a move doesn't send back
 * (`responseOnly`) is skipped; attachments are checked on their own (`checkAttachments`).
 */
export function unrecognisedPlaces(cipher: object): string[] {
  const { found, ambiguous } = walkItem(cipher)
  return [
    ...ambiguous,
    ...found.map(([path]) => path).filter((path) => !ITEM_FIELDS.has(path[0] as string) || ruleAt(path) === undefined),
  ].map(describePath)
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

/**
 * Where a refusal leaves the user. Another Bitwarden app moves an item without any of these checks, handing the
 * organization everything the item holds, seen or not: it is no safe way round.
 */
export const ANOTHER_APP =
  "It can't be moved safely here. Moving it with another Bitwarden app hands everything it holds to the " +
  "organization, including what you can't see, so moving it there is at your own risk."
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
    if (unrecognisedPlaces(subject).length > 0) {
      throw new Obstacle(`This item holds encrypted data this app doesn't recognise. ${ANOTHER_APP}`)
    }
    checkStructure(subject)
    let itemKey = key
    if (subject.key) {
      const raw = await decryptBytes(subject.key, key)
      if (raw.length !== 64) throw new Obstacle("This item's key has an unexpected size, so it can't be moved.")
      itemKey = await takeAuthenticatedKey(raw)
    }
    const texts = await checkShown(subject, itemKey)
    await checkValues(subject, itemKey, texts)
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

/**
 * An item of a type this client doesn't show (a newer server's bank account or passport, or any other number),
 * passkeys, sections of another type and linked fields' values: places the item view doesn't show.
 */
function checkStructure(subject: MoveSubject) {
  if (!isCipherType(subject.type)) {
    throw new Obstacle(`This item is of a type this app can't show. ${ANOTHER_APP}`)
  }
  const login = subject.login as { fido2Credentials?: unknown } | null | undefined
  if (Array.isArray(login?.fido2Credentials) && login.fido2Credentials.length > 0) {
    throw new Obstacle(`This item has a passkey, which this app can't show. ${ANOTHER_APP}`)
  }
  for (const [section, type] of sections) {
    if (type === subject.type) continue
    if (encStrings({ [section]: subject[section] }).length > 0) {
      throw new Obstacle(`This item holds data of another item type, which this app doesn't show. ${ANOTHER_APP}`)
    }
  }
  const fields = Array.isArray(subject.fields) ? (subject.fields as { type?: unknown; value?: unknown }[]) : []
  if (fields.some((field) => field.type === FieldType.Linked && field.value != null)) {
    throw new Obstacle(`This item has a linked field holding a value, which this app doesn't show. ${ANOTHER_APP}`)
  }
}

/** C0 control characters other than tab, line feed and carriage return: no one types them, key material has many. */
function hasControlCharacters(text: string): boolean {
  for (let index = 0; index < text.length; index++) {
    const code = text.charCodeAt(index)
    if (code < 0x20 && code !== 0x09 && code !== 0x0a && code !== 0x0d) return true
  }
  return false
}

/**
 * A line break of any kind: every view shows the item's name as one line of text (the pane wraps it, folding line
 * breaks into spaces; the list truncates it), so a name holding one never shows as it is.
 */
const LINE_BREAK = /[\n\r\u0085\u2028\u2029]/

/** What the user calls the place at `path`, for a refusal that says where to look. */
function placeName(path: ItemPath): string {
  const [top, second] = path
  switch (top) {
    case "name":
      return "name"
    case "notes":
      return "notes"
    case "login":
      if (second === "username") return "username"
      if (second === "password") return "password"
      if (second === "totp") return "authenticator key"
      return "websites"
    case "fields":
      return path[2] === "name" ? "custom field names" : "custom fields"
    case "passwordHistory":
      return "password history"
    case "card":
      return "card details"
    case "identity":
      return "identity details"
    case "sshKey":
      return "SSH key"
    default:
      return "data"
  }
}

/**
 * Every `shown` value of the item, decrypted once with the item's key, MAC verified, and decoded as strict UTF-8
 * text without control characters (other than tab and line breaks), and a name without line breaks. The view decodes
 * for display, so a value that isn't text (the account's private key, another item's key) would be shown as
 * replacement characters, if at all, while the move re-encrypts its bytes; and it shows the name as one line of text,
 * folding line breaks into spaces, so a name with them doesn't show as it is. The pane shows the whole name, never
 * clamped, however long. Returns the texts by EncString, for `checkValues`.
 */
async function checkShown(subject: MoveSubject, itemKey: SymmetricKey): Promise<Map<string, string>> {
  const places = encStrings(subject).filter(([path]) => ruleAt(path) === "shown")
  const notText = new Obstacle(
    `Part of this item isn't text where the item view shows text, so it may hold data you can't see. ${ANOTHER_APP}`
  )
  const decrypted = new Map<string, Promise<string>>()
  const open = (value: string) => {
    let text = decrypted.get(value)
    if (!text) {
      text = decryptString(value, itemKey).catch((error: unknown) => {
        if (error instanceof NotTextError) {
          // Its message is fixed: it names no value.
          console.error(error)
          throw notText
        }
        throw error
      })
      decrypted.set(value, text)
    }
    return text
  }
  const texts = new Map<string, string>()
  await Promise.all(
    places.map(async ([path, value]) => {
      const text = await open(value)
      if (hasControlCharacters(text)) {
        throw new Obstacle(
          `This item's ${placeName(path)} contains control characters, for example from text pasted from a ` +
            "document. Edit the item to remove them, then move it."
        )
      }
      if (path.length === 1 && path[0] === "name" && LINE_BREAK.test(text)) {
        throw new Obstacle(
          "This item's name has a line break, so the item view can't show all of it. Edit the name to one line, " +
            "then move the item."
        )
      }
      texts.set(value, text)
    })
  )
  return texts
}

/**
 * The `checked` values of `movePolicy` (the item key is checked by the caller), and the `shown` ones with a kind (the
 * authenticator key, yes/no fields), decrypted with the item's key. `texts` holds the shown values already decrypted.
 */
async function checkValues(subject: MoveSubject, itemKey: SymmetricKey, texts: ReadonlyMap<string, string>) {
  const text = async (value: string | null | undefined) =>
    value ? (texts.get(value) ?? (await decryptString(value, itemKey))) : null
  const login = subject.login as
    | { totp?: string | null; uris?: { uri: string | null; uriChecksum?: string | null }[] | null }
    | null
    | undefined
  const totp = await text(login?.totp)
  if (totp !== null) {
    try {
      parseTotp(totp)
    } catch {
      // The parse error isn't logged: it may quote the value.
      throw new Obstacle(
        "This item's authenticator key isn't one this app can read, so it can't be moved. Correct it first."
      )
    }
  }
  for (const entry of Array.isArray(login?.uris) ? login.uris : []) {
    if ((await decryptUri(entry, itemKey, text)).integrity === "invalid") {
      throw new Obstacle(
        `One of this item's websites failed its integrity check, so this app hides it and won't move it. ${ANOTHER_APP}`
      )
    }
  }
  const fields = Array.isArray(subject.fields) ? (subject.fields as { type?: unknown; value?: string | null }[]) : []
  for (const field of fields) {
    if (field.type === FieldType.Boolean) {
      const value = await text(field.value)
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
