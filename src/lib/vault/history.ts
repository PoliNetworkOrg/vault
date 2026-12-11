/**
 * Version history of an item: what a version is, how the history file is parsed, pruned and merged, how two versions
 * differ, and how a version (or one value of it) is put back into a draft. Pure functions; the reading and writing of
 * the file is in `history-store.ts`.
 *
 * The history lives in one encrypted attachment per item (`HISTORY_FILE_NAME`), written by this client before each
 * edit it makes. Its contents come from whoever could write the item (other members of an organization, or a server
 * that kept an old copy), so they are parsed strictly here and used only as values of the item's own encrypted fields.
 */
import { CipherType, FieldType, type IdentityField, identityFields } from "@/lib/api/types"

import { type CardDraft, type FieldDraft, type ItemDraft, type UriDraft, draftId } from "./draft"
import { type ItemSnapshot, RestoreError, type SnapshotField } from "./snapshot"
import { identityLabels } from "./validate"

export { RestoreError } from "./snapshot"
export type { ItemSnapshot, SnapshotField } from "./snapshot"

export { HISTORY_FILE_NAME } from "./history-file-name"
export const HISTORY_FORMAT = "pnvault.version-history"
/** 2: websites record whether their checksum verified (`uriVerified`). Version 1 files are still read. */
export const HISTORY_FORMAT_VERSION = 2

/** Retention: at most this many versions… */
export const MAX_VERSIONS = 30
/** …none older than this… */
export const MAX_VERSION_AGE_MS = 180 * 24 * 60 * 60 * 1000
/** …but never fewer than this many of the most recent ones, however old. */
export const MIN_VERSIONS = 5

/** Limits on what is read, so a hostile file can't exhaust memory or the page. */
export const historyLimits = {
  /** Encrypted size of one history file. */
  fileBytes: 4 * 1024 * 1024,
  /** History files read per item (normally one; two after an interrupted save or concurrent edits). */
  files: 5,
  versions: 200,
  string: 100_000,
  uris: 500,
  fields: 500,
} as const

export interface HistoryAuthor {
  id: string
  email: string | null
}

/** The item as it was before one edit made by this client. */
export interface HistoryVersion {
  id: string
  /** The server's revision date of the item in this state. A version whose revision is still the item's current one
   *  belongs to an edit that never landed, and is not shown (`visibleVersions`). */
  revisionDate: string
  /** When the edit that replaced this state was made, by the editor's clock. */
  replacedAt: string
  /** Who made that edit, as their client reported it. */
  author: HistoryAuthor
  snapshot: ItemSnapshot
}

export interface HistoryFile {
  format: typeof HISTORY_FORMAT
  version: typeof HISTORY_FORMAT_VERSION
  /** The item the file belongs to, so a file copied onto another item (sharing the same key) is refused. */
  itemId: string
  versions: HistoryVersion[]
}

// ---------------------------------------------------------------------------------------------------------------
// Parsing

export class HistoryFormatError extends Error {}
/** A file from a newer client: left alone, neither read nor deleted. */
export class NewerHistoryError extends Error {}

type Json = Record<string, unknown>

function fail(what: string): never {
  throw new HistoryFormatError(`Invalid history file: ${what}`)
}

function object(value: unknown, what: string): Json {
  if (typeof value !== "object" || value === null || Array.isArray(value)) fail(what)
  return value as Json
}

function exactKeys(value: Json, allowed: readonly string[], what: string): void {
  for (const key of Object.keys(value)) if (!allowed.includes(key)) fail(`${what} has an unknown key`)
}

function string(value: unknown, what: string): string {
  if (typeof value !== "string" || value.length > historyLimits.string) fail(what)
  return value
}

function nullableString(value: unknown, what: string): string | null {
  return value === null ? null : string(value, what)
}

function boolean(value: unknown, what: string): boolean {
  if (typeof value !== "boolean") fail(what)
  return value
}

/** ISO 8601 timestamps as servers and `Date.toISOString` write them. */
function date(value: unknown, what: string): string {
  const text = string(value, what)
  if (text.length > 40 || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?(Z|[+-]\d{2}:\d{2})$/.test(text)) fail(what)
  if (Number.isNaN(Date.parse(text))) fail(what)
  return text
}

/** Ids (item, user, folder, version): short and plain, never anything that could become part of a path or URL. */
function id(value: unknown, what: string): string {
  const text = string(value, what)
  if (!/^[A-Za-z0-9-]{1,64}$/.test(text)) fail(what)
  return text
}

function array(value: unknown, limit: number, what: string): unknown[] {
  if (!Array.isArray(value) || value.length > limit) fail(what)
  return value
}

const cardKeys = ["cardholderName", "brand", "number", "expMonth", "expYear", "code"] as const
const loginKeys = ["username", "password", "totp", "uris", "uriVerified"] as const
const snapshotKeys = ["type", "name", "notes", "reprompt", "folderId", "login", "card", "identity", "fields"] as const
const fieldTypes = new Set<number>(Object.values(FieldType))
const cipherTypes = new Set<number>(Object.values(CipherType))

function parseSnapshot(value: unknown, formatVersion: number): ItemSnapshot {
  const raw = object(value, "snapshot")
  exactKeys(raw, snapshotKeys, "snapshot")
  const type = raw.type
  if (typeof type !== "number" || !cipherTypes.has(type)) fail("snapshot type")

  let login: ItemSnapshot["login"] = null
  if (raw.login !== null) {
    const entry = object(raw.login, "login")
    exactKeys(entry, formatVersion === 1 ? loginKeys.filter((key) => key !== "uriVerified") : loginKeys, "login")
    const uris = array(entry.uris, historyLimits.uris, "login uris").map((uri) => string(uri, "uri"))
    // Version 1 didn't record checksums: none of its websites counts as verified.
    const uriVerified =
      formatVersion === 1
        ? uris.map(() => false)
        : array(entry.uriVerified, historyLimits.uris, "login uri checks").map((check) => boolean(check, "uri check"))
    if (uriVerified.length !== uris.length) fail("login uri checks")
    login = {
      username: string(entry.username, "login username"),
      password: string(entry.password, "login password"),
      totp: string(entry.totp, "login totp"),
      uris,
      uriVerified,
    }
  }

  let card: CardDraft | null = null
  if (raw.card !== null) {
    const entry = object(raw.card, "card")
    exactKeys(entry, cardKeys, "card")
    card = Object.fromEntries(cardKeys.map((key) => [key, string(entry[key], `card ${key}`)])) as unknown as CardDraft
  }

  let identity: Record<IdentityField, string> | null = null
  if (raw.identity !== null) {
    const entry = object(raw.identity, "identity")
    exactKeys(entry, identityFields, "identity")
    identity = Object.fromEntries(
      identityFields.map((key) => [key, entry[key] === undefined ? "" : string(entry[key], `identity ${key}`)])
    ) as Record<IdentityField, string>
  }

  const fields = array(raw.fields, historyLimits.fields, "fields").map((field) => {
    const entry = object(field, "field")
    exactKeys(entry, ["name", "value", "type"], "field")
    if (typeof entry.type !== "number" || !fieldTypes.has(entry.type)) fail("field type")
    return { name: string(entry.name, "field name"), value: string(entry.value, "field value"), type: entry.type }
  })

  // The type-specific part must match the type, so a version can't carry values the item type doesn't have.
  if ((type === CipherType.Login) !== (login !== null)) fail("login")
  if ((type === CipherType.Card) !== (card !== null)) fail("card")
  if ((type === CipherType.Identity) !== (identity !== null)) fail("identity")

  return {
    type: type as CipherType,
    name: string(raw.name, "name"),
    notes: string(raw.notes, "notes"),
    reprompt: boolean(raw.reprompt, "reprompt"),
    folderId: raw.folderId === null ? null : id(raw.folderId, "folder"),
    login,
    card,
    identity,
    fields,
  }
}

function parseVersion(value: unknown, formatVersion: number): HistoryVersion {
  const raw = object(value, "version")
  exactKeys(raw, ["id", "revisionDate", "replacedAt", "author", "snapshot"], "version")
  const author = object(raw.author, "author")
  exactKeys(author, ["id", "email"], "author")
  const email = nullableString(author.email, "author email")
  if (email !== null && email.length > 320) fail("author email")
  return {
    id: id(raw.id, "version id"),
    revisionDate: date(raw.revisionDate, "revision date"),
    replacedAt: date(raw.replacedAt, "date"),
    author: { id: id(author.id, "author id"), email },
    snapshot: parseSnapshot(raw.snapshot, formatVersion),
  }
}

/**
 * Parses a decrypted history file. Throws `HistoryFormatError` for anything that isn't exactly a version 1 or 2 file
 * of this item, and `NewerHistoryError` for a file written by a newer client.
 */
export function parseHistoryFile(text: string, itemId: string): HistoryVersion[] {
  if (text.length > historyLimits.fileBytes) fail("too large")
  let parsed: unknown
  try {
    parsed = JSON.parse(text)
  } catch {
    fail("not JSON")
  }
  const raw = object(parsed, "file")
  if (raw.format !== HISTORY_FORMAT) fail("format")
  if (typeof raw.version !== "number" || !Number.isInteger(raw.version)) fail("version")
  if (raw.version > HISTORY_FORMAT_VERSION) throw new NewerHistoryError("History file from a newer client")
  if (raw.version !== 1 && raw.version !== HISTORY_FORMAT_VERSION) fail("version")
  const formatVersion = raw.version
  exactKeys(raw, ["format", "version", "itemId", "versions"], "file")
  if (raw.itemId !== itemId) fail("belongs to another item")
  const versions = array(raw.versions, historyLimits.versions, "versions").map((version) =>
    parseVersion(version, formatVersion)
  )
  if (new Set(versions.map((version) => version.id)).size !== versions.length) fail("duplicate versions")
  return versions
}

export function serializeHistoryFile(itemId: string, versions: HistoryVersion[]): string {
  const file: HistoryFile = { format: HISTORY_FORMAT, version: HISTORY_FORMAT_VERSION, itemId, versions }
  return JSON.stringify(file)
}

// ---------------------------------------------------------------------------------------------------------------
// Retention and merging

const time = (value: string) => Date.parse(value)
/** By when the version was replaced; two edits in the same millisecond by the revision they replaced. */
const newestFirst = (a: HistoryVersion, b: HistoryVersion) =>
  time(b.replacedAt) - time(a.replacedAt) ||
  time(b.revisionDate) - time(a.revisionDate) ||
  (a.id < b.id ? -1 : a.id > b.id ? 1 : 0)

/** Versions from several files (after concurrent edits, or an interrupted save) as one list, newest first. */
export function mergeVersions(...lists: HistoryVersion[][]): HistoryVersion[] {
  const byId = new Map<string, HistoryVersion>()
  for (const version of lists.flat()) if (!byId.has(version.id)) byId.set(version.id, version)
  return [...byId.values()].sort(newestFirst)
}

/**
 * Keeps at most `MAX_VERSIONS`, none older than `MAX_VERSION_AGE_MS`, but always the `MIN_VERSIONS` most recent.
 * Age is measured from when the version was replaced.
 */
export function pruneVersions(versions: HistoryVersion[], now: Date): HistoryVersion[] {
  return mergeVersions(versions).filter(
    (version, index) =>
      index < MIN_VERSIONS || (index < MAX_VERSIONS && now.getTime() - time(version.replacedAt) <= MAX_VERSION_AGE_MS)
  )
}

const sameInstant = (a: string, b: string) => time(a) === time(b)

/**
 * The versions to show: an entry whose revision is still the item's current revision was written for an edit that
 * never reached the server (the save failed and the cleanup didn't run), and describes a change that didn't happen.
 */
export function visibleVersions(versions: HistoryVersion[], currentRevisionDate: string): HistoryVersion[] {
  return versions.filter((version) => !sameInstant(version.revisionDate, currentRevisionDate))
}

/**
 * The file's new contents for an edit: the state being replaced in front, entries of an earlier attempt on the same
 * state dropped (they never landed), then pruned.
 */
export function addVersion(versions: HistoryVersion[], version: HistoryVersion, now: Date): HistoryVersion[] {
  const kept = versions.filter((entry) => !sameInstant(entry.revisionDate, version.revisionDate))
  return pruneVersions([version, ...kept], now)
}

// ---------------------------------------------------------------------------------------------------------------
// Differences

export type DiffKind = "text" | "multiline" | "secret" | "list" | "boolean"

export interface DiffRow {
  /** What `applySnapshot` restores for this row. */
  path: string
  label: string
  kind: DiffKind
  /** The value in the version, and now. Empty string: not set. */
  before: string
  after: string
  /** A value the organization hides from members who may not see passwords. */
  orgHidden: boolean
}

export const cardLabels: Record<keyof CardDraft, string> = {
  cardholderName: "Cardholder",
  brand: "Brand",
  number: "Number",
  expMonth: "Expiration month",
  expYear: "Expiration year",
  code: "Security code",
}

const secretCard = new Set<keyof CardDraft>(["number", "code"])
const secretIdentity = new Set<IdentityField>(["ssn", "passportNumber", "licenseNumber"])

/** Custom fields are matched by type and name, the nth field of a name with the nth of the same name. */
function fieldKeys(fields: SnapshotField[]): string[] {
  const seen = new Map<string, number>()
  return fields.map((field) => {
    const base = `${field.type}:${field.name}`
    const count = seen.get(base) ?? 0
    seen.set(base, count + 1)
    return `${base}#${count}`
  })
}

function fieldValueLabel(field: SnapshotField): string {
  if (field.type === FieldType.Boolean) return field.value === "true" ? "Yes" : "No"
  return field.value
}

export interface DiffOptions {
  /** The viewer's folders, to show a folder by name; other folders (another member's) are left out. */
  folders: { id: string; name: string }[]
}

/** The values that differ between a version and the item now, in the order the item shows them. */
export function diffSnapshots(version: ItemSnapshot, current: ItemSnapshot, options: DiffOptions): DiffRow[] {
  const rows: DiffRow[] = []
  const add = (path: string, label: string, kind: DiffKind, before: string, after: string, orgHidden = false) => {
    if (before !== after) rows.push({ path, label, kind, before, after, orgHidden })
  }

  add("name", "Name", "text", version.name, current.name)
  const folderName = (folderId: string | null) =>
    folderId === null ? "No folder" : options.folders.find((folder) => folder.id === folderId)?.name
  const folderBefore = folderName(version.folderId)
  const folderAfter = folderName(current.folderId)
  if (folderBefore !== undefined && folderAfter !== undefined)
    add("folder", "Folder", "text", folderBefore, folderAfter)

  if (version.login && current.login) {
    add("login.username", "Username", "text", version.login.username, current.login.username)
    add("login.password", "Password", "secret", version.login.password, current.login.password, true)
    add("login.totp", "Authenticator key", "secret", version.login.totp, current.login.totp, true)
    add("login.uris", "Websites", "list", version.login.uris.join("\n"), current.login.uris.join("\n"))
  }
  if (version.card && current.card) {
    for (const key of cardKeys) {
      add(`card.${key}`, cardLabels[key], secretCard.has(key) ? "secret" : "text", version.card[key], current.card[key])
    }
  }
  if (version.identity && current.identity) {
    for (const key of identityFields) {
      const kind = secretIdentity.has(key) ? "secret" : "text"
      add(`identity.${key}`, identityLabels[key], kind, version.identity[key], current.identity[key])
    }
  }
  add("notes", "Notes", "multiline", version.notes, current.notes)

  const beforeKeys = fieldKeys(version.fields)
  const afterKeys = fieldKeys(current.fields)
  const allKeys = [...beforeKeys, ...afterKeys.filter((key) => !beforeKeys.includes(key))]
  for (const key of allKeys) {
    const before = version.fields[beforeKeys.indexOf(key)]
    const after = current.fields[afterKeys.indexOf(key)]
    const field = (before ?? after)!
    if (field.type === FieldType.Linked) continue
    const hidden = field.type === FieldType.Hidden
    const kind: DiffKind = hidden ? "secret" : field.type === FieldType.Boolean ? "boolean" : "text"
    const label = field.name || "Untitled field"
    if (before && after) add(`field:${key}`, label, kind, fieldValueLabel(before), fieldValueLabel(after), hidden)
    else if (before) add(`field:${key}`, label, kind, fieldValueLabel(before) || " ", "", hidden)
    else add(`field:${key}`, label, kind, "", fieldValueLabel(after!) || " ", hidden)
  }

  add(
    "reprompt",
    "Ask for the master password",
    "boolean",
    version.reprompt ? "Yes" : "No",
    current.reprompt ? "Yes" : "No"
  )
  return rows
}

// ---------------------------------------------------------------------------------------------------------------
// Restoring

export interface ApplyOptions {
  /** Folder ids of the viewer's own folders; a version's folder outside them is not restored. */
  folderIds: ReadonlySet<string>
}

/**
 * The draft that restores a version, or only one of its values (`path`, from `DiffRow.path`), on top of the item as it
 * is now. Values from the version only ever become values of the item's own fields, which the edit path encrypts;
 * entries that line up with the item's current ones (same website, same custom field) keep their `source`, so their
 * match settings and linked ids survive.
 */
export function applySnapshot(
  current: ItemDraft,
  version: ItemSnapshot,
  path: string,
  options: ApplyOptions
): ItemDraft {
  if (version.type !== current.type) throw new RestoreError("This version is of another item type.")
  const draft = structuredClone(current)
  const all = path === "all"
  const wants = (target: string) => all || path === target

  if (wants("name")) draft.name = version.name
  if (wants("notes")) draft.notes = version.notes
  if (wants("reprompt")) draft.reprompt = version.reprompt
  if (wants("folder") && (version.folderId === null || options.folderIds.has(version.folderId))) {
    draft.folderId = version.folderId
  }

  if (version.login) {
    if (wants("login.username")) draft.login.username = version.login.username
    if (wants("login.password")) draft.login.password = version.login.password
    if (wants("login.totp")) draft.login.totp = version.login.totp
    if (wants("login.uris")) {
      draft.login.uris = restoreUris(current.login.uris, version.login.uris, version.login.uriVerified)
    }
  }
  if (version.card) {
    for (const key of cardKeys) if (wants(`card.${key}`)) draft.card[key] = version.card[key]
  }
  if (version.identity) {
    for (const key of identityFields) if (wants(`identity.${key}`)) draft.identity[key] = version.identity[key]
  }

  if (all) draft.fields = restoreFields(current.fields, version.fields)
  else if (path.startsWith("field:")) draft.fields = restoreOneField(current.fields, version.fields, path.slice(6))
  return draft
}

/**
 * Websites of a version, lined up with the item's current ones. One the item still has keeps its entry as it is,
 * checksum or not. One it no longer has is written again, with a fresh checksum only when the version recorded it as
 * verified or the item has it verified now: otherwise it may be a value the server moved there, and restoring it
 * must not vouch for it (the AGENTS.md checksum rule).
 */
function restoreUris(current: UriDraft[], values: string[], verified: boolean[]): UriDraft[] {
  const unused = [...current]
  return values.map((value, position) => {
    const index = unused.findIndex((entry) => entry.value === value)
    if (index === -1) {
      const vouched = verified[position] === true || current.some((entry) => entry.value === value && entry.verified)
      return { id: draftId(), value, source: null, ...(!vouched && { unvouched: true as const }) }
    }
    const [entry] = unused.splice(index, 1)
    return { ...entry!, value }
  })
}

/** Restorable types for a field that no longer exists: a linked field needs a link the version doesn't record. */
const recreatable = (type: number) => type === FieldType.Text || type === FieldType.Hidden || type === FieldType.Boolean

function restoreFields(current: FieldDraft[], fields: SnapshotField[]): FieldDraft[] {
  const currentKeys = fieldKeys(current)
  const restored: FieldDraft[] = []
  fieldKeys(fields).forEach((key, index) => {
    const field = fields[index]!
    const existing = current[currentKeys.indexOf(key)]
    if (existing) restored.push({ ...existing, value: field.value })
    else if (recreatable(field.type)) restored.push({ id: draftId(), ...field, source: null })
  })
  return restored
}

function restoreOneField(current: FieldDraft[], fields: SnapshotField[], key: string): FieldDraft[] {
  const field = fields[fieldKeys(fields).indexOf(key)]
  const index = fieldKeys(current).indexOf(key)
  if (!field) return index === -1 ? current : current.filter((_, position) => position !== index)
  if (index !== -1)
    return current.map((entry, position) => (position === index ? { ...entry, value: field.value } : entry))
  return recreatable(field.type) ? [...current, { id: draftId(), ...field, source: null }] : current
}
