import { bytesToBase64, utf8ToBytes } from "@/lib/crypto/encoding"

/**
 * What this device remembers about the account's organizations, for the guardrail (`org-trust.ts`): one record per
 * organization id, in localStorage, under a name the server can't influence.
 *
 * **Namespace.** Records live under `org-trust:<namespace>`, with `namespace = base64url(HMAC-SHA256(namespaceKey,
 * "pnvault org-trust namespace v1"))`. The namespace key is derived from the user key with HKDF, under an info
 * string of its own, beside the pin key (`derivePinKey`): the two never share a key, so no pin can ever equal the
 * namespace. The server can't compute it without the user key, and can't steer it: the user id it sends in the sync
 * (`profile.id`) or the token plays no part, so changing them doesn't make the organizations look new. Books written
 * when the namespace was an HMAC under the pin key itself are moved once (`migrateNamespace`).
 *
 * **What a record holds** (nothing secret, nothing decrypted from the vault):
 * - `pin`: the pinned key's HMAC, or null while nothing is pinned;
 * - `confirmed`: how the user confirmed writing with that pin, or null: "compared" (they compared the key's
 *   fingerprint phrase with another member) or "not-compared" (they chose to save without comparing);
 * - `name`: the organization's name as last seen, encrypted under the user key (a type 2 EncString), so the device can
 *   say which organization disappeared, or which one a newcomer imitates, without keeping names in the clear;
 * - `seen`: "known", "new" (appeared on a device that already knew others, not yet acknowledged), "gone" (missing
 *   from the latest sync, not yet acknowledged) or "left" (missing, acknowledged);
 * - `lookalike`: it appeared with, or was renamed to, the name of another organization (one this device knew, or
 *   another in the same sync). Writes stay blocked until the user reviews it;
 * - `renamedFrom`: its name before a rename, encrypted like `name`, until the user acknowledges the rename;
 * - `doubted`: the pins of keys this device saved to without comparing while nothing vouched for them. What then opens
 *   under such a key may be this device's own writing, so it never counts as evidence for it (`org-trust.ts`). Every
 *   one is kept, not only the latest: a server that alternates keys can't make an earlier one's data count again;
 * - `unresolved`: a sync couldn't open every name the book remembers (another tab kept rewriting it), so whether the
 *   organization imitates one of them is undecided. Writes stay blocked until a sync decides it (`org-trust.ts`).
 *
 * Beside the organizations, `account` pins the account's user id and `itemKeys` records that the server stores item
 * keys (`account-trust.ts`); `legacyMigrated` records that the old layout's pins were moved in (`migrateLegacy`).
 *
 * **Missing records.** The server can make storage disappear (a `Clear-Site-Data` header where the client shares its
 * origin, or simply by serving the client). A missing record therefore never means trusted: it is a first sighting,
 * and the first write still asks for a confirmation with the fingerprint phrase.
 */

export type WriteConfirmation = "compared" | "not-compared"
export type SeenState = "known" | "new" | "gone" | "left"

export interface OrgRecord {
  pin: string | null
  confirmed: WriteConfirmation | null
  /** The name, encrypted under the user key; null when not known (records moved from the old layout). */
  name: string | null
  seen: SeenState
  lookalike: boolean
  /** Its previous name, encrypted under the user key, while a rename is unacknowledged (`org-trust.ts`). */
  renamedFrom?: string
  /** The pins of unverified keys this device saved to without comparing: never pinned by the data they open. */
  doubted?: string[]
  /** A sync couldn't decide whether it is a look-alike: writes are blocked until one does. */
  unresolved?: true
}

/** How the account's user id came to be pinned (`account-trust.ts`). */
export type AccountPinOrigin = "set-password" | "first-unlock"

export interface AccountPin {
  /** `HMAC(pinKey, label ‖ sub)` of the access token's `sub`. */
  pin: string
  origin: AccountPinOrigin
}

export interface TrustBook {
  orgs: Record<string, OrgRecord>
  /** The account's user id as this device first saw it (`account-trust.ts`); absent until then. */
  account?: AccountPin | null
  /** This device has seen the server store item keys: it never writes an item without one again (`item-key.ts`). */
  itemKeys?: true
  /** The old layout's pins were moved into this book (`migrateLegacy`), so they are never looked at again. */
  legacyMigrated?: true
}

const NAMESPACE_LABEL = "pnvault org-trust namespace v1"
const STORAGE_PREFIX = "org-trust:"
/** Where pins were kept before the namespace: `org-key-pin:<server's user id>:<organization id>`. */
const LEGACY_PREFIX = "org-key-pin:"

/** Each pin key's namespace key, derived beside it from the same user key (`derivePinKey`). Memory only. */
const namespaceKeys = new WeakMap<CryptoKey, CryptoKey>()

/** Records the namespace key derived beside `pinKey`; only `derivePinKey` calls it. */
export function bindNamespaceKey(pinKey: CryptoKey, namespaceKey: CryptoKey) {
  namespaceKeys.set(pinKey, namespaceKey)
}

async function encodeNamespace(key: CryptoKey): Promise<string> {
  const mac = new Uint8Array(await crypto.subtle.sign("HMAC", key, utf8ToBytes(NAMESPACE_LABEL)))
  return bytesToBase64(mac).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "")
}

/** The account's namespace on this device, under the namespace key derived beside the pin key. */
export async function trustNamespace(pinKey: CryptoKey): Promise<string> {
  const namespaceKey = namespaceKeys.get(pinKey)
  if (!namespaceKey) throw new Error("This pin key wasn't derived with a namespace key")
  return encodeNamespace(namespaceKey)
}

/**
 * Moves the book from where it was kept before the namespace key (an HMAC under the pin key itself) to the current
 * namespace, once: only when the current namespace has no book yet. Both are derived from the user key, so only this
 * account's own book can come over. The former book is removed only once the current one is stored.
 */
export async function migrateNamespace(store: TrustStore, pinKey: CryptoKey): Promise<void> {
  const [former, current] = await Promise.all([encodeNamespace(pinKey), trustNamespace(pinKey)])
  const book = store.load(former)
  if (!book) return
  // Stored already (another page moved it): the former copy is stale. Otherwise the current book may exist only in
  // this page's memory (storage refused it), and is then newer than the former one: it is written first, and the
  // former book goes only once one of them is stored.
  if (store.stored(current)) {
    store.remove(former)
    return
  }
  if (store.save(current, store.load(current) ?? book)) store.remove(former)
}

/**
 * Whether `id` may key a record: the ids Vaultwarden gives organizations (UUIDs), never a name an object already has
 * (`__proto__`, `constructor`, `prototype`). The server chooses the ids; a record under any other is dropped, and an
 * organization with one is never written to (`org-trust.ts`).
 */
export function isRecordId(id: string): boolean {
  return /^[A-Za-z0-9-]{1,64}$/.test(id) && id !== "constructor" && id !== "prototype"
}

/** A dictionary keyed by organization ids: no prototype, so no id the server chooses can reach `Object.prototype`. */
export function recordMap(entries: Iterable<readonly [string, OrgRecord]> = []): Record<string, OrgRecord> {
  const map = Object.create(null) as Record<string, OrgRecord>
  for (const [id, record] of entries) if (isRecordId(id)) map[id] = record
  return map
}

/** A book with no records yet. */
export const emptyBook = (): TrustBook => ({ orgs: recordMap() })

export const emptyRecord = (): OrgRecord => ({
  pin: null,
  confirmed: null,
  name: null,
  seen: "known",
  lookalike: false,
})

const SEEN: readonly SeenState[] = ["known", "new", "gone", "left"]

function parseRecord(value: unknown): OrgRecord | null {
  if (value === null || typeof value !== "object") return null
  const entry = value as Record<string, unknown>
  const pin = typeof entry.pin === "string" && entry.pin ? entry.pin : null
  const confirmed = entry.confirmed === "compared" || entry.confirmed === "not-compared" ? entry.confirmed : null
  const isName = (name: unknown): name is string => typeof name === "string" && name.startsWith("2.")
  // One pin in books written before every doubted key was kept, a list since.
  const doubted = [entry.doubted].flat().filter((pin): pin is string => typeof pin === "string" && pin.length > 0)
  return {
    pin,
    // A confirmation belongs to a pin; without one it means nothing.
    confirmed: pin ? confirmed : null,
    name: isName(entry.name) ? entry.name : null,
    seen: SEEN.includes(entry.seen as SeenState) ? (entry.seen as SeenState) : "known",
    lookalike: entry.lookalike === true,
    ...(isName(entry.renamedFrom) && { renamedFrom: entry.renamedFrom }),
    ...(doubted.length > 0 && { doubted }),
    ...(entry.unresolved === true && { unresolved: true as const }),
  }
}

function parseAccountPin(value: unknown): AccountPin | null {
  if (value === null || typeof value !== "object") return null
  const entry = value as Record<string, unknown>
  if (typeof entry.pin !== "string" || !entry.pin) return null
  if (entry.origin !== "set-password" && entry.origin !== "first-unlock") return null
  return { pin: entry.pin, origin: entry.origin }
}

/** Parses a stored book. Damaged records are dropped (a first sighting again, never trusted); damaged JSON is none. */
export function parseBook(stored: string | null): TrustBook | null {
  if (!stored) return null
  try {
    const parsed: unknown = JSON.parse(stored)
    if (parsed === null || typeof parsed !== "object" || !("orgs" in parsed)) return null
    const entries = parsed.orgs
    if (entries === null || typeof entries !== "object") return null
    const orgs = recordMap(
      Object.entries(entries).flatMap(([id, value]) => {
        const record = parseRecord(value)
        return record ? [[id, record] as const] : []
      })
    )
    const account = parseAccountPin("account" in parsed ? parsed.account : null)
    return {
      orgs,
      ...(account && { account }),
      ...("itemKeys" in parsed && parsed.itemKeys === true && { itemKeys: true as const }),
      ...("legacyMigrated" in parsed && parsed.legacyMigrated === true && { legacyMigrated: true as const }),
    }
  } catch (error) {
    console.error(error)
    return null
  }
}

export function serializeBook(book: TrustBook): string {
  const orgs = Object.create(null) as Record<string, Partial<OrgRecord>>
  for (const [id, record] of Object.entries(book.orgs)) {
    if (!isRecordId(id)) continue
    orgs[id] = {
      pin: record.pin,
      confirmed: record.confirmed,
      name: record.name,
      seen: record.seen,
      ...(record.lookalike && { lookalike: true }),
      ...(record.renamedFrom && { renamedFrom: record.renamedFrom }),
      ...(record.doubted?.length && { doubted: record.doubted }),
      ...(record.unresolved && { unresolved: true }),
    }
  }
  return JSON.stringify({
    v: 1,
    orgs,
    ...(book.account && { account: book.account }),
    ...(book.itemKeys && { itemKeys: true }),
    ...(book.legacyMigrated && { legacyMigrated: true }),
  })
}

const strength = { compared: 2, "not-compared": 1 } as const

/**
 * Two copies of one organization's record: `stored`, as storage has it now (perhaps from another tab), and `pending`,
 * this page's copy with changes storage refused. Nothing that protects is lost: a pin is never dropped, and of two
 * different pins the stored one stays (other tabs act on it; this page's choice is asked again); the stronger
 * confirmation of the pin kept wins; a look-alike or unresolved flag stays if either copy has it; every doubted pin
 * is kept. The rest (names, notices) is this page's, the latest it saw.
 */
function mergeRecord(stored: OrgRecord, pending: OrgRecord): OrgRecord {
  const pin = stored.pin && pending.pin && stored.pin !== pending.pin ? stored.pin : (pending.pin ?? stored.pin)
  const confirmations = [stored, pending].flatMap((record) =>
    record.pin === pin && record.confirmed ? [record.confirmed] : []
  )
  const confirmed = confirmations.sort((a, b) => strength[b] - strength[a])[0] ?? null
  const doubted = [...new Set([...(stored.doubted ?? []), ...(pending.doubted ?? [])])]
  const { doubted: _doubted, unresolved: _unresolved, ...rest } = pending
  return {
    ...rest,
    pin,
    confirmed: pin ? confirmed : null,
    lookalike: stored.lookalike || pending.lookalike,
    ...(doubted.length > 0 && { doubted }),
    ...((stored.unresolved || pending.unresolved) && { unresolved: true as const }),
  }
}

/**
 * The book this page holds with changes storage refused (`pending`), reconciled with the book storage holds now
 * (`stored`), which another tab may have written since: records merge (`mergeRecord`), and sticky flags stay set.
 * The account pin stored first stays: it is never moved by a later sighting.
 */
export function mergeBooks(stored: TrustBook | null, pending: TrustBook | null): TrustBook | null {
  if (!stored || !pending) return pending ?? stored
  const orgs = recordMap(Object.entries(stored.orgs))
  for (const [id, record] of Object.entries(pending.orgs)) {
    const other = orgs[id]
    orgs[id] = other ? mergeRecord(other, record) : record
  }
  const account = stored.account ?? pending.account
  return {
    orgs,
    ...(account && { account }),
    ...((stored.itemKeys || pending.itemKeys) && { itemKeys: true as const }),
    ...((stored.legacyMigrated || pending.legacyMigrated) && { legacyMigrated: true as const }),
  }
}

/** A pin record of the old layout: the bare pin, or `{"pin":…,"compared":true}`. Anything else is none. */
export function parseLegacyRecord(stored: string | null): { pin: string; compared: boolean } | null {
  if (!stored) return null
  if (!stored.startsWith("{")) return { pin: stored, compared: false }
  try {
    const parsed: unknown = JSON.parse(stored)
    if (parsed !== null && typeof parsed === "object" && "pin" in parsed && typeof parsed.pin === "string") {
      return { pin: parsed.pin, compared: "compared" in parsed && parsed.compared === true }
    }
  } catch (error) {
    console.error(error)
  }
  return null
}

export interface TrustStore {
  load(namespace: string): TrustBook | null
  /**
   * Writes the book. False when storage refused it (a full quota, a private window): the book is then kept in memory
   * for this page, and reads reconcile that copy with what storage holds (`mergeBooks`), so nothing that depends on it
   * (a removal, a migration) may treat it as stored.
   */
  save(namespace: string, book: TrustBook): boolean
  /** Whether storage holds the book as this page last wrote it: false while a refused write lives only in memory. */
  stored(namespace: string): boolean
  remove(namespace: string): void
  /** Runs `task` once the book is stored: now if it is, otherwise right after this page's next successful save of it. */
  whenStored(namespace: string, task: () => void): void
  /** Records of the old layout for a user id: organization id → stored value. */
  legacy(userId: string): Map<string, string>
  /** Records of the old layout under every other user id: organization id → their stored values. */
  legacyOfOthers(userId: string): Map<string, string[]>
  removeLegacy(userId: string, organizationIds: readonly string[]): void
}

/**
 * localStorage, with an in-memory copy for browsers that refuse storage (private windows): there records last only
 * until the tab closes, and the next session starts from first sightings again. Storage that works but lost records
 * (cleared by the user or by the server) is believed: those organizations are first sightings again. A book whose
 * last write storage refused (a full quota) is read from this page's copy reconciled with what storage holds now
 * (`mergeBooks`), until a write succeeds: this page never falls back to the older stored copy (a pin, a sticky flag
 * it just recorded), and never drops what another tab stored meanwhile.
 */
export function createTrustStore(storage: () => Storage | undefined = () => globalThis.localStorage): TrustStore {
  const memory = new Map<string, string>()
  /** Keys whose last write storage refused: memory holds this page's newer copy. */
  const unsaved = new Set<string>()
  /** Tasks waiting for a key's book to be stored (`whenStored`). */
  const waiting = new Map<string, (() => void)[]>()
  /** What storage holds for `key`; undefined without storage, or when it can't be read. */
  const read = (key: string): string | null | undefined => {
    try {
      // Storage that answers is the truth, even when it lost a record: a cleared record is a first sighting.
      return storage()?.getItem(key)
    } catch (error) {
      console.error(error)
      return undefined
    }
  }
  const isStored = (key: string) => {
    if (unsaved.has(key)) return false
    const value = read(key)
    // Without storage at all, memory is all there is: it is the store.
    return value === undefined ? memory.has(key) : value !== null
  }
  return {
    load(namespace) {
      const key = STORAGE_PREFIX + namespace
      const stored = read(key)
      if (!unsaved.has(key)) return parseBook(stored === undefined ? (memory.get(key) ?? null) : stored)
      return mergeBooks(parseBook(stored ?? null), parseBook(memory.get(key) ?? null))
    },
    save(namespace, book) {
      const key = STORAGE_PREFIX + namespace
      const value = serializeBook(book)
      memory.set(key, value)
      try {
        storage()?.setItem(key, value)
      } catch (error) {
        console.error(error)
        unsaved.add(key)
        return false
      }
      unsaved.delete(key)
      const tasks = waiting.get(key) ?? []
      waiting.delete(key)
      for (const task of tasks) task()
      return true
    },
    stored: (namespace) => isStored(STORAGE_PREFIX + namespace),
    remove(namespace) {
      unsaved.delete(STORAGE_PREFIX + namespace)
      memory.delete(STORAGE_PREFIX + namespace)
      try {
        storage()?.removeItem(STORAGE_PREFIX + namespace)
      } catch (error) {
        console.error(error)
      }
    },
    whenStored(namespace, task) {
      const key = STORAGE_PREFIX + namespace
      if (isStored(key)) task()
      else waiting.set(key, [...(waiting.get(key) ?? []), task])
    },
    legacy(userId) {
      const prefix = `${LEGACY_PREFIX}${userId}:`
      const found = new Map<string, string>()
      try {
        const store = storage()
        for (let index = 0; store && index < store.length; index++) {
          const key = store.key(index)
          const value = key?.startsWith(prefix) ? store.getItem(key) : null
          if (key && value) found.set(key.slice(prefix.length), value)
        }
      } catch (error) {
        console.error(error)
      }
      return found
    },
    legacyOfOthers(userId) {
      const found = new Map<string, string[]>()
      try {
        const store = storage()
        for (let index = 0; store && index < store.length; index++) {
          const key = store.key(index)
          if (!key?.startsWith(LEGACY_PREFIX)) continue
          const rest = key.slice(LEGACY_PREFIX.length)
          const split = rest.lastIndexOf(":")
          const [owner, organizationId] = [rest.slice(0, split), rest.slice(split + 1)]
          const value = split > 0 && owner !== userId ? store.getItem(key) : null
          if (value) found.set(organizationId, [...(found.get(organizationId) ?? []), value])
        }
      } catch (error) {
        console.error(error)
      }
      return found
    },
    removeLegacy(userId, organizationIds) {
      try {
        for (const id of organizationIds) storage()?.removeItem(`${LEGACY_PREFIX}${userId}:${id}`)
      } catch (error) {
        console.error(error)
      }
    },
  }
}

export const trustStore = createTrustStore()

/**
 * Moves the old layout's pins into the namespace, once per book: the book then says so (`legacyMigrated`), and is
 * never merged with old records again. A book may exist before the first sync that migrates (every unlock pins the
 * account's user id first, `account-trust.ts`): the old records are merged into it, a record of the current layout
 * winning over an old one for the same organization. Compared keys keep their mark; other pins come over unconfirmed,
 * so the first write after the update asks once. Organizations not in the current sync come over as already
 * acknowledged departures ("left"), without a name. The old records are removed once the book holding them is
 * stored: at once, or after this page's next successful save if storage refused this one (`whenStored`).
 *
 * The old records were keyed by the user id the server sends (`userId`), so the server picks where to look. Naming
 * another account's id can only make a key look changed (another account's pins don't match). Naming an id with no
 * records must not skip the migration: while records exist under other user ids, the book isn't marked, and those
 * of organizations in the sync are tried instead (`present`: each one's current pin). One matching the current key
 * moves its pin over; otherwise the first one does, so a key the server swapped is "changed", never a first sighting.
 * Their comparisons don't come over, and they are never removed: they may be another account's on this device. The
 * limit: an account sharing an organization with another account of this device, and with no old records of its own
 * for it, sees that organization's key as changed until it trusts it, which a member can confirm with the phrase.
 *
 * Returns whether the migration is settled: done, or nothing to move anywhere. False while records under other user
 * ids keep it open; the caller then leaves the book unmarked.
 */
export function migrateLegacy(
  store: TrustStore,
  namespace: string,
  userId: string,
  /** The organizations in the sync, each with its key's pin (null when it couldn't be opened). */
  present: ReadonlyMap<string, string | null>
): boolean {
  const book = store.load(namespace)
  if (book?.legacyMigrated) return true
  const legacy = store.legacy(userId)
  if (legacy.size > 0) {
    const orgs = recordMap(Object.entries(book?.orgs ?? {}))
    for (const [id, value] of legacy) {
      const record = parseLegacyRecord(value)
      if (!record || !isRecordId(id) || orgs[id]) continue
      orgs[id] = {
        ...emptyRecord(),
        pin: record.pin,
        confirmed: record.compared ? "compared" : null,
        seen: present.has(id) ? "known" : "left",
      }
    }
    store.save(namespace, { ...book, orgs, legacyMigrated: true })
    store.whenStored(namespace, () => store.removeLegacy(userId, [...legacy.keys()]))
    return true
  }
  const others = store.legacyOfOthers(userId)
  if (others.size === 0) return true
  const orgs = recordMap(Object.entries(book?.orgs ?? {}))
  let tried = false
  for (const [id, pin] of present) {
    const candidates = (others.get(id) ?? []).flatMap((value) => parseLegacyRecord(value) ?? [])
    if (candidates.length === 0 || !isRecordId(id) || orgs[id]) continue
    const chosen = candidates.find((candidate) => candidate.pin === pin) ?? candidates[0]!
    orgs[id] = { ...emptyRecord(), pin: chosen.pin }
    tried = true
  }
  if (tried) store.save(namespace, { ...book, orgs })
  return false
}
