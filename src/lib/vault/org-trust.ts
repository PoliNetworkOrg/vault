import { decryptString, encryptString } from "@/lib/crypto/enc-string"
import { bytesToBase64, concatBytes, utf8ToBytes } from "@/lib/crypto/encoding"
import type { Bytes } from "@/lib/crypto/encoding"
import { orgFingerprint } from "@/lib/crypto/fingerprint"
import { type SymmetricKey, importAuthenticatedKey } from "@/lib/crypto/symmetric-key"
import { UserFacingError } from "@/lib/user-error"

import {
  type OrgRecord,
  type TrustBook,
  type TrustStore,
  type WriteConfirmation,
  bindNamespaceKey,
  emptyBook,
  emptyRecord,
  isRecordId,
  migrateLegacy,
  recordMap,
  trustNamespace,
} from "./org-trust-store"

/**
 * The guardrail in front of every write that encrypts under an organization key.
 *
 * The threat: Vaultwarden knows each account's public key, so a compromised server (or database) can wrap a key of
 * its own choosing to the account and present it as the organization's key, or invent an organization outright.
 * Everything this client then encrypts "for the organization" would be readable by the attacker. Reading is not the
 * problem (data encrypted under the real key just fails to decrypt); writing is. So before encrypting under an
 * organization key:
 *
 * 1. **Shape checks.** The key is 64 bytes and opens the organization's existing data: collection names and items
 *    decrypt and MAC-verify. A swapped key can't open data encrypted under the real one. A key that opens nothing,
 *    or fails on anything, is "unverified". The checks prove nothing about an organization the server invented, or
 *    whose real data it hides: it encrypts that data itself.
 * 2. **Pins, per device.** `HMAC-SHA256(pinKey, orgId ‖ orgKey)` is kept per organization in this account's records
 *    (`org-trust-store.ts`, under a namespace derived from the user key), with `pinKey` derived from the user key
 *    (HKDF, info string of its own). It reveals nothing about the key and the server can't compute it. Every sync
 *    recomputes it: a different key blocks all writes to the organization until the user deliberately trusts it. A
 *    first sighting whose shape checks pass is pinned on reading, so a later swap shows as a change; that pin alone
 *    never allows a write.
 * 3. **The first write asks.** The first write from this device to an organization (create, move in, edit,
 *    collection change, restore, Undo) waits for the user: a confirmation that names the organization and shows its
 *    key's fingerprint phrase (`fingerprint.ts`), to compare with another member. "I've compared it" or "Save without
 *    comparing" both pin the key and record which one it was; nothing is pinned for writing without asking.
 * 4. **Organizations that come and go.** The device remembers which organizations it has seen, and their names. A new
 *    one on a device that knew others is announced, and so is a rename ("X is now called Y"). One that takes a name
 *    already in use, by an organization this device knew or another one in the same sync, is suspect and blocked for
 *    writing until the user reviews it: a new one, a renamed one, or both of two first seen together. One that
 *    disappears from the sync is announced. Reading is never blocked.
 */

const PIN_INFO = "PoliNetwork Vault organization key pin v1"
const NAMESPACE_INFO = "PoliNetwork Vault trust namespace v1"

/**
 * The pin key: HKDF-SHA256 over the raw user key (empty salt, an info string of its own). Beside it, under another
 * info string, the key that names the account's trust book (`trustNamespace`). Neither leaves memory.
 */
export async function derivePinKey(userKey: Bytes): Promise<CryptoKey> {
  const ikm = await crypto.subtle.importKey("raw", userKey, "HKDF", false, ["deriveKey"])
  const derive = (info: string) =>
    crypto.subtle.deriveKey(
      { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0), info: utf8ToBytes(info) },
      ikm,
      { name: "HMAC", hash: "SHA-256", length: 256 },
      false,
      ["sign"]
    )
  const [pinKey, namespaceKey] = await Promise.all([derive(PIN_INFO), derive(NAMESPACE_INFO)])
  bindNamespaceKey(pinKey, namespaceKey)
  return pinKey
}

/**
 * `HMAC-SHA256(pinKey, utf8(orgId) ‖ orgKey)`, base64. The key has a fixed length (64 bytes) and comes last, so the
 * concatenation can't be read two ways; binding the id means one organization's key can't stand in for another's.
 */
export async function orgKeyPin(pinKey: CryptoKey, organizationId: string, orgKey: Bytes): Promise<string> {
  const mac = await crypto.subtle.sign("HMAC", pinKey, concatBytes(utf8ToBytes(organizationId), orgKey))
  return bytesToBase64(new Uint8Array(mac))
}

/** What the organization's existing data says about the key: how many values it opened, and how many it couldn't. */
export interface OrgKeyEvidence {
  verified: number
  failed: number
}

export type OrgKeyTrust =
  /** The pin matches, or this is the first sighting and the shape checks passed (pinned now, for reading). */
  | { status: "trusted" }
  /** Nothing is pinned and the shape checks didn't pass. */
  | { status: "unverified"; reason: "no-data" | "failed" }
  /** The key differs from the pinned one: every write to the organization is blocked until the user trusts it. */
  | { status: "changed" }
  /** The key couldn't be opened at all (no private key, wrong size): nothing can be written. */
  | { status: "unavailable" }

export function shapeChecksPass(evidence: OrgKeyEvidence): boolean {
  return evidence.verified > 0 && evidence.failed === 0
}

/**
 * The trust decision for one organization key: `pin` is null when the key couldn't be opened. `doubted` are the pins
 * of keys this device saved to without comparing while they were unverified: data that opens under one may be this
 * device's own, so it vouches for nothing ("no-data" unless something failed).
 */
export function assessOrgKey(
  pin: string | null,
  stored: string | null,
  evidence: OrgKeyEvidence,
  doubted: readonly string[] = []
): OrgKeyTrust {
  if (pin === null) return { status: "unavailable" }
  if (stored !== null) return stored === pin ? { status: "trusted" } : { status: "changed" }
  if (shapeChecksPass(evidence) && !doubted.includes(pin)) return { status: "trusted" }
  return { status: "unverified", reason: evidence.failed > 0 ? "failed" : "no-data" }
}

/** Names compared for look-alikes: Unicode-normalized, spaces collapsed, case ignored. */
export function normalizeName(name: string): string {
  return name.normalize("NFKC").replace(/\s+/g, " ").trim().toLowerCase()
}

/** An organization in the sync, as the guardrail sees it. */
export interface ObservedOrganization {
  id: string
  name: string
  /** Its key's pin, or null when the key couldn't be opened. */
  pin: string | null
  evidence: OrgKeyEvidence
}

/** What this device knows about an organization of the sync. */
export interface OrgObservation {
  trust: OrgKeyTrust
  /** How the user confirmed writing with the current key on this device, or null (the first write will ask). */
  confirmed: WriteConfirmation | null
  /** It appeared on a device that already knew other organizations, and the user hasn't acknowledged it yet. */
  isNew: boolean
  /**
   * It appeared with, or was renamed to, the name of another organization: one this device knew, or another in the
   * same sync. Writes are blocked until reviewed.
   */
  lookalike: boolean
  /** Its name before a rename the user hasn't acknowledged yet; null when there is none to announce. */
  renamedFrom: string | null
}

/** An organization this device knew that the latest sync no longer has, until the user acknowledges it. */
export interface DepartedOrganization {
  id: string
  /** Its last known name; null when the device never learned it. */
  name: string | null
}

export interface Observation {
  book: TrustBook
  organizations: Map<string, OrgObservation>
  departed: DepartedOrganization[]
  /** Organizations whose stored name must be written (new, or renamed). */
  renamed: string[]
}

/**
 * One sync's effect on the account's records, without storage or crypto: `names` are the stored names, decrypted,
 * and `previousNames` the stored names before an unacknowledged rename (`renamedFrom`), decrypted. An empty book is a
 * first sighting of everything (a new device, or storage that was cleared): nothing is announced then, and the first
 * write to each organization still asks.
 *
 * An organization is a look-alike when its name, normalized, is another organization's, present in the sync or
 * remembered by the device, and it didn't already have that name on this device: it is new, it was renamed to it, or
 * the device never learned its name. Of two organizations first seen together with one name, both are flagged: the
 * device can't tell which one is real. The flag stays until the user reviews it.
 *
 * `complete` says whether `names` holds every name the book remembers. When it doesn't, a remembered name left out
 * could be the one a newcomer imitates, so no decision is taken for an organization that didn't keep its own name:
 * it is marked `unresolved` (writes blocked), its new name isn't stored, and the next complete read decides.
 */
export function observe(
  book: TrustBook | null,
  names: ReadonlyMap<string, string | null>,
  current: readonly ObservedOrganization[],
  previousNames: ReadonlyMap<string, string | null> = new Map(),
  complete = true
): Observation {
  const before = book?.orgs ?? recordMap()
  const firstSight = Object.keys(before).length === 0
  const orgs = recordMap(Object.entries(before).map(([id, record]) => [id, { ...record }] as const))
  const present = new Set(current.map((organization) => organization.id))
  const organizations = new Map<string, OrgObservation>()
  const renamed: string[] = []

  // Every name in use, normalized, with the organizations using it: in this sync, and as this device remembers them.
  const holders = new Map<string, Set<string>>()
  const hold = (name: string, id: string) => {
    const normalized = normalizeName(name)
    holders.set(normalized, (holders.get(normalized) ?? new Set()).add(id))
  }
  for (const organization of current) hold(organization.name, organization.id)
  for (const [id, known] of names) if (typeof known === "string") hold(known, id)

  for (const organization of current) {
    // An id no record may have is never observed: the vault reports its key unavailable, and nothing is written.
    if (!isRecordId(organization.id)) continue
    const stored = names.get(organization.id)
    const normalized = normalizeName(organization.name)
    const taken = [...(holders.get(normalized) ?? [])].some((id) => id !== organization.id)
    const hadName = typeof stored === "string" && normalizeName(stored) === normalized
    const lookalike = taken && !hadName
    // A collision with a name this read did open is decided (flagged); no collision is decided only by a full read.
    const unresolved = !complete && !hadName && !lookalike
    let record = orgs[organization.id]
    if (!record) {
      record = { ...emptyRecord(), seen: firstSight ? "known" : "new", lookalike }
    } else {
      if (record.seen === "gone" || record.seen === "left") record.seen = "known"
      if (lookalike) record.lookalike = true
    }
    if (unresolved) record.unresolved = true
    else delete record.unresolved
    // A rename is announced until acknowledged, from the first name of the run: renamed twice, "X is now called Z".
    let renamedFrom = record.renamedFrom ? (previousNames.get(organization.id) ?? null) : null
    if (typeof stored === "string" && stored !== organization.name && !record.renamedFrom && record.name) {
      record.renamedFrom = record.name
      renamedFrom = stored
    }
    if (record.renamedFrom && renamedFrom === organization.name) {
      // Renamed back before the user saw it: nothing to announce.
      delete record.renamedFrom
      renamedFrom = null
    }
    const trust = assessOrgKey(organization.pin, record.pin, organization.evidence, record.doubted)
    // Pinned on reading so a later swap shows as a change; writing still asks first (`confirmed` stays null).
    if (organization.pin !== null && record.pin === null && trust.status === "trusted") record.pin = organization.pin
    if (!unresolved && names.get(organization.id) !== organization.name) renamed.push(organization.id)
    orgs[organization.id] = record
    organizations.set(organization.id, {
      trust,
      confirmed: trust.status === "trusted" && record.pin === organization.pin ? record.confirmed : null,
      isNew: record.seen === "new",
      lookalike: record.lookalike,
      renamedFrom,
    })
  }

  const departed: DepartedOrganization[] = []
  for (const [id, record] of Object.entries(orgs)) {
    if (present.has(id)) continue
    if (record.seen === "known" || record.seen === "new") record.seen = "gone"
    if (record.seen === "gone") departed.push({ id, name: names.get(id) ?? null })
  }
  return { book: { ...book, orgs }, organizations, departed, renamed }
}

/**
 * Records one sync's organizations for this account (`observe`) and returns what the device knows about them. The
 * names are decrypted and encrypted first, from the very read of the book that is then changed and written in one
 * step, so a confirmation recorded meanwhile (another tab, a write) isn't lost, and no name of one read is applied to
 * another.
 */
export async function observeOrganizations(
  store: TrustStore,
  keys: { pinKey: CryptoKey; userKey: SymmetricKey },
  /** The user id of the sync, only to find pins of the old layout (`migrateLegacy`). */
  legacyUserId: string,
  current: readonly ObservedOrganization[]
): Promise<{ organizations: Map<string, OrgObservation>; departed: DepartedOrganization[] }> {
  const namespace = await trustNamespace(keys.pinKey)
  const migrated = migrateLegacy(
    store,
    namespace,
    legacyUserId,
    new Map(current.map((organization) => [organization.id, organization.pin]))
  )

  // Every current name sealed up front, so nothing awaits between the last read of the book and its write.
  const sealed = new Map<string, string>()
  await Promise.all(
    current.map(async (organization) =>
      sealed.set(organization.id, await encryptString(organization.name, keys.userKey))
    )
  )

  // The stored names, decrypted. Decrypting waits, and another tab may write the book meanwhile, so the book is read
  // again after each wait, until every name it holds is decrypted (a few rounds at most). Names are then taken from
  // that same read, never from an earlier one. A remembered name still unopened after the last round could be the
  // one a newcomer imitates: the read is incomplete, and `observe` leaves such decisions to the next sync.
  const opened = new Map<string, string | null>()
  const sealedNames = (book: TrustBook | null) =>
    Object.values(book?.orgs ?? {}).flatMap((record) => [record.name, record.renamedFrom ?? null])
  const unopened = (book: TrustBook | null) =>
    [...new Set(sealedNames(book))].filter((name): name is string => name !== null && !opened.has(name))
  let book = store.load(namespace)
  for (let round = 0; round < 3; round++) {
    const pending = unopened(book)
    if (pending.length === 0) break
    await Promise.all(
      pending.map(async (name) =>
        opened.set(
          name,
          await decryptString(name, keys.userKey).catch((error: unknown) => {
            console.error(error)
            return null
          })
        )
      )
    )
    book = store.load(namespace)
  }
  const names = new Map<string, string | null>()
  const previousNames = new Map<string, string | null>()
  for (const [id, record] of Object.entries(book?.orgs ?? {})) {
    if (record.name && opened.has(record.name)) names.set(id, opened.get(record.name) ?? null)
    if (record.renamedFrom && opened.has(record.renamedFrom)) {
      previousNames.set(id, opened.get(record.renamedFrom) ?? null)
    }
  }

  const result = observe(book, names, current, previousNames, unopened(book).length === 0)
  for (const id of result.renamed) {
    const record = result.book.orgs[id]
    const name = sealed.get(id)
    if (record && name) record.name = name
  }
  // The old layout was looked at here: once settled, a book written now holds whatever it had, so it is never merged
  // again. Open (records under other user ids, `migrateLegacy`), the book stays unmarked.
  store.save(namespace, migrated ? { ...result.book, legacyMigrated: true } : result.book)
  return { organizations: result.organizations, departed: result.departed }
}

/** What a write to an organization may do with the key it is given now. */
export type WriteGate =
  | { kind: "allow" }
  /** The key differs from the pinned one. */
  | { kind: "changed" }
  /** The organization imitates one this device knew; the user must review it first. */
  | { kind: "lookalike" }
  /** The last sync couldn't decide whether it imitates one (`observe`): the next one does. */
  | { kind: "unresolved" }
  /** The first write with this key on this device: the user must confirm, with the phrase in front of them. */
  | { kind: "confirm"; unverified: "no-data" | "failed" | null }

/** The first-write gate's decision, from the organization's record and the pin of the key given now. */
export function writeGate(record: OrgRecord | undefined, pin: string, evidence: OrgKeyEvidence): WriteGate {
  if (record?.pin && record.pin !== pin) return { kind: "changed" }
  if (record?.lookalike) return { kind: "lookalike" }
  if (record?.unresolved) return { kind: "unresolved" }
  if (record?.pin === pin && record.confirmed) return { kind: "allow" }
  if (!record?.pin && (!shapeChecksPass(evidence) || record?.doubted?.includes(pin))) {
    return { kind: "confirm", unverified: evidence.failed > 0 ? "failed" : "no-data" }
  }
  return { kind: "confirm", unverified: null }
}

/**
 * The record after the user confirmed writing with the key `pin`. A comparison already made is never downgraded. The
 * key is pinned now, so its own doubt goes; any other doubted key stays doubted.
 */
export function confirmWrite(record: OrgRecord | undefined, pin: string, answer: WriteConfirmation): OrgRecord {
  const { doubted, ...base } = record ?? emptyRecord()
  const keep = base.pin === pin && base.confirmed === "compared"
  const stillDoubted = (doubted ?? []).filter((other) => other !== pin)
  return {
    ...base,
    pin,
    confirmed: keep ? "compared" : answer,
    ...(stillDoubted.length > 0 && { doubted: stillDoubted }),
  }
}

/** The organization's key changed since this device pinned it. Writes are refused until the user trusts it. */
export class OrgKeyChangedError extends UserFacingError {
  readonly organizationId: string
  constructor(organizationId: string, name: string) {
    super(`The key of ${name} changed since this device last saw it. Changes to ${name} are blocked.`)
    this.organizationId = organizationId
  }
}

/** The organization took another one's name. Writes are refused until the user reviews it. */
export class OrgLookalikeError extends UserFacingError {
  readonly organizationId: string
  constructor(organizationId: string, name: string) {
    super(`${name} has the same name as another organization. Review it before saving to it.`)
    this.organizationId = organizationId
  }
}

/** The last sync couldn't check the organization's name against the ones this device knows. */
export class OrgNameUncheckedError extends UserFacingError {
  readonly organizationId: string
  constructor(organizationId: string, name: string) {
    super(
      `This device couldn't yet check ${name}'s name against the organizations it knows, so nothing was saved. ` +
        "Reload the page and try again."
    )
    this.organizationId = organizationId
  }
}

/** "Save without comparing" needs a mark this device couldn't store: nothing was sent. */
export class DoubtNotStoredError extends UserFacingError {
  constructor(name: string) {
    super(
      `This device couldn't store that ${name}'s key is unchecked, so nothing was saved. Try again, or compare the ` +
        'phrase with another member and choose "I\'ve compared it".'
    )
  }
}

/** The first write to the organization needs the user's confirmation, and there was no one to ask. */
export class OrgWriteConfirmationError extends UserFacingError {
  readonly organizationId: string
  constructor(organizationId: string, name: string) {
    super(`Compare ${name}'s key fingerprint and confirm it before saving to ${name} from this device.`)
    this.organizationId = organizationId
  }
}

/** The user didn't confirm the first write: nothing was sent. */
export class WriteCancelledError extends UserFacingError {
  constructor() {
    super("Nothing was saved.")
    this.name = "WriteCancelledError"
  }
}

/** What the confirmation before the first write shows. */
export interface WriteConfirmationRequest {
  organizationId: string
  name: string
  /** The pin of the key the write would use (`orgKeyPin`): writes share a question only for the same key. */
  pin: string
  /** The fingerprint phrase of the key the write would use. */
  words: string[]
  /** Why the key couldn't be checked against the organization's data, if it couldn't. */
  unverified: "no-data" | "failed" | null
}

/** What the guard needs to know about an organization, from the decrypted vault. */
export interface GuardedOrganization {
  id: string
  name: string
  /** The organization key as the server sent it, wrapped to this account's public key. */
  encryptedKey: string
  evidence: OrgKeyEvidence
}

export interface GuardContext {
  pinKey: CryptoKey | null | undefined
  /** Opens the organization names the book keeps (`clearLookalike`); absent, a look-alike can't be approved. */
  userKey?: SymmetricKey
  /** Unwraps an organization key with the account's private key. */
  unwrap: (encryptedKey: string) => Promise<Bytes>
  store: TrustStore
  /** Asks the user before a first write: null when they cancel. Without it, such a write is refused. */
  confirm?: (request: WriteConfirmationRequest) => Promise<WriteConfirmation | null>
  /**
   * Told, after the user answered a first-write question and the write was allowed, what this device's records now
   * say for the key: how writing with it is confirmed, or null when only this one write was let through.
   */
  settled?: (result: WriteSettlement) => void
}

/** What the records say after a first-write question (`GuardContext.settled`). */
export interface WriteSettlement {
  organizationId: string
  confirmed: WriteConfirmation | null
}

function requirePinKey(context: GuardContext): CryptoKey {
  if (!context.pinKey) {
    throw new UserFacingError("This session can't verify organization keys. Lock the vault and unlock it again.")
  }
  return context.pinKey
}

/** An organization whose id can't key a record (`isRecordId`) can't be pinned, so it is never written to. */
function requireRecordId(id: string) {
  if (!isRecordId(id)) throw new UserFacingError("This organization's id isn't one this app accepts.")
}

/** Reads the account's book, changes one record and writes it back, in one step. False when storage refused it. */
function updateRecord(
  context: GuardContext,
  namespace: string,
  id: string,
  change: (record: OrgRecord | undefined) => OrgRecord
): boolean {
  requireRecordId(id)
  const book = context.store.load(namespace) ?? emptyBook()
  book.orgs[id] = change(book.orgs[id])
  return context.store.save(namespace, book)
}

/**
 * The organization key to encrypt with, checked at the moment of writing rather than trusted from an earlier sync.
 * The key is unwrapped again and its pin recomputed. A changed key or a look-alike organization is refused; the first
 * write with a key on this device waits for `context.confirm`, and only its yes pins the key for writing. Throws
 * instead of returning a doubtful key; nothing has been sent when it does.
 */
export async function orgKeyForWrite(organization: GuardedOrganization, context: GuardContext): Promise<SymmetricKey> {
  const pinKey = requirePinKey(context)
  requireRecordId(organization.id)
  const namespace = await trustNamespace(pinKey)
  const check = (pin: string) => {
    const gate = writeGate(context.store.load(namespace)?.orgs[organization.id], pin, organization.evidence)
    if (gate.kind === "changed") throw new OrgKeyChangedError(organization.id, organization.name)
    if (gate.kind === "lookalike") throw new OrgLookalikeError(organization.id, organization.name)
    if (gate.kind === "unresolved") throw new OrgNameUncheckedError(organization.id, organization.name)
    return gate
  }
  const raw = await context.unwrap(organization.encryptedKey)
  // Everything that needs the key's bytes happens first; they are wiped before anything waits on the user.
  const { key, pin, gate, words } = await (async () => {
    // Organization keys are always 64 bytes (AES-256 + HMAC-SHA256); anything else is refused outright.
    const key = await importAuthenticatedKey(raw)
    const pin = await orgKeyPin(pinKey, organization.id, raw)
    const gate = check(pin)
    const words = gate.kind === "confirm" && context.confirm ? await orgFingerprint(raw, organization.id) : []
    return { key, pin, gate, words }
  })().finally(() => raw.fill(0))

  if (gate.kind === "allow") return key
  if (!context.confirm) throw new OrgWriteConfirmationError(organization.id, organization.name)
  const answer = await context.confirm({
    organizationId: organization.id,
    name: organization.name,
    pin,
    words,
    unverified: gate.unverified,
  })
  if (!answer) throw new WriteCancelledError()
  // The records may have changed while the user decided (another tab, a sync): check again, and go by that answer.
  const recheck = check(pin)
  const settle = () => {
    const record = context.store.load(namespace)?.orgs[organization.id]
    context.settled?.({ organizationId: organization.id, confirmed: record?.pin === pin ? record.confirmed : null })
    return key
  }
  if (recheck.kind === "allow") {
    // Another tab confirmed meanwhile; a comparison made here is still the stronger answer, and is kept.
    if (answer === "compared") {
      updateRecord(context, namespace, organization.id, (record) => confirmWrite(record, pin, answer))
    }
    return settle()
  }
  // A key the shape checks couldn't vouch for is pinned only once its phrase was compared. Saved without comparing,
  // this one write goes ahead and the next one asks again, as it did before this device had a first-write gate. What
  // this write puts under the key opens under it at the next sync, so the key is marked, beside any key marked
  // before: that data is no evidence. A mark only in memory would be gone after a reload, and the data with it would
  // then count: without a stored mark, nothing is written.
  if (recheck.unverified && answer !== "compared") {
    const stored = updateRecord(context, namespace, organization.id, (record) => {
      const base = record ?? emptyRecord()
      return { ...base, doubted: [...new Set([...(base.doubted ?? []), pin])] }
    })
    if (!stored) throw new DoubtNotStoredError(organization.name)
    return settle()
  }
  updateRecord(context, namespace, organization.id, (record) => confirmWrite(record, pin, answer))
  return settle()
}

/**
 * The user's deliberate "trust this key" for a changed one (an organization key rotation they checked with an owner).
 * Pins the key as it is now, unconfirmed: the next write shows its phrase and asks again.
 */
export async function trustOrgKey(organization: GuardedOrganization, context: GuardContext): Promise<void> {
  const pinKey = requirePinKey(context)
  const raw = await context.unwrap(organization.encryptedKey)
  if (raw.length !== 64) throw new Error(`Expected a 64-byte key, got ${raw.length} bytes`)
  const [namespace, pin] = await Promise.all([trustNamespace(pinKey), orgKeyPin(pinKey, organization.id, raw)]).finally(
    () => raw.fill(0)
  )
  updateRecord(context, namespace, organization.id, (record) => ({
    ...(record ?? emptyRecord()),
    pin,
    confirmed: null,
  }))
}

/** The organization was renamed while the user reviewed it: the approval was for a name it no longer has. */
export class StaleReviewError extends UserFacingError {
  constructor() {
    super("This organization's name changed while you were reviewing it. Nothing was allowed: review it again.")
  }
}

/**
 * The user reviewed a look-alike organization (checked with an owner that it is a different organization, or a
 * re-created one) and lets it be written to. Its first write still asks, as for any organization. The approval holds
 * only for `reviewedName`, the name the review showed: if the latest sync stored another one (the server renamed it
 * while the dialog was open), nothing changes (`StaleReviewError`).
 */
export async function clearLookalike(
  organizationId: string,
  reviewedName: string,
  context: GuardContext
): Promise<void> {
  const namespace = await trustNamespace(requirePinKey(context))
  const sealed = context.store.load(namespace)?.orgs[organizationId]?.name ?? null
  if (!sealed || !context.userKey) throw new StaleReviewError()
  const stored = await decryptString(sealed, context.userKey).catch((error: unknown) => {
    console.error(error)
    return null
  })
  if (stored !== reviewedName) throw new StaleReviewError()
  updateRecord(context, namespace, organizationId, (record) => {
    // Renamed again while the name was being decrypted.
    if (!record || record.name !== sealed) throw new StaleReviewError()
    return { ...record, lookalike: false }
  })
}

/** The user saw the notices: new organizations become known, renames and departures are no longer announced. */
export async function acknowledgeOrganizations(organizationIds: readonly string[], context: GuardContext) {
  const namespace = await trustNamespace(requirePinKey(context))
  const book = context.store.load(namespace)
  if (!book) return
  for (const id of organizationIds) {
    const record = book.orgs[id]
    if (record?.seen === "new") record.seen = "known"
    if (record?.seen === "gone") record.seen = "left"
    if (record) delete record.renamedFrom
  }
  context.store.save(namespace, book)
}

/** The organization key's fingerprint phrase as this account receives the key, with the pin it belongs to. */
export interface OrgKeyFingerprint {
  words: string[]
  /** The pin of the key the phrase was computed from, so a mark lands only on that key. */
  pin: string
}

/** The phrase of the key the server gives this account now (reading only: nothing is pinned or encrypted). */
export async function orgKeyFingerprint(
  organization: GuardedOrganization,
  context: GuardContext
): Promise<OrgKeyFingerprint> {
  const pinKey = requirePinKey(context)
  const raw = await context.unwrap(organization.encryptedKey)
  if (raw.length !== 64) throw new Error(`Expected a 64-byte key, got ${raw.length} bytes`)
  const [words, pin] = await Promise.all([
    orgFingerprint(raw, organization.id),
    orgKeyPin(pinKey, organization.id, raw),
  ]).finally(() => raw.fill(0))
  return { words, pin }
}

/**
 * "I've compared it": the user compared the phrase of the key with `pin` with another member and it matched. It pins
 * the key and confirms writing with it ("compared"), like the same answer to the first-write confirmation. With
 * nothing pinned yet, even for an unverified key (no data, or data that doesn't open), a matching phrase is the
 * out-of-band check the shape checks can only approximate, so this deliberate act pins it. A key that differs from
 * the pinned one is never trusted this way: that is the changed-key review's job.
 */
export async function markOrgKeyCompared(
  organization: GuardedOrganization,
  context: GuardContext,
  pin: string
): Promise<void> {
  const current = await orgKeyFingerprint(organization, context)
  if (current.pin !== pin) {
    throw new UserFacingError(`${organization.name}'s key changed while you were comparing. Compare the new phrase.`)
  }
  const namespace = await trustNamespace(requirePinKey(context))
  updateRecord(context, namespace, organization.id, (record) => {
    if (record?.pin && record.pin !== pin) throw new OrgKeyChangedError(organization.id, organization.name)
    return confirmWrite(record, pin, "compared")
  })
}
