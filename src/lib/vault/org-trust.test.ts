// The organization-key guardrail: pins and the account namespace checked against Node's crypto (an independent HKDF
// and HMAC), the records' storage and migration, and the decisions that block, ask before, or allow writes.
import * as node from "node:crypto"

import { describe, expect, it } from "vite-plus/test"

import { encryptString } from "@/lib/crypto/enc-string"
import { type SymmetricKey, importSymmetricKey } from "@/lib/crypto/symmetric-key"

import { pinAccountId } from "./account-trust"
import {
  DoubtNotStoredError,
  OrgKeyChangedError,
  OrgLookalikeError,
  OrgNameUncheckedError,
  OrgWriteConfirmationError,
  StaleReviewError,
  WriteCancelledError,
  type WriteConfirmationRequest,
  type WriteSettlement,
  acknowledgeOrganizations,
  assessOrgKey,
  clearLookalike,
  confirmWrite,
  derivePinKey,
  markOrgKeyCompared,
  normalizeName,
  observe,
  observeOrganizations,
  orgKeyFingerprint,
  orgKeyForWrite,
  orgKeyPin,
  trustOrgKey,
  writeGate,
} from "./org-trust"
import {
  type OrgRecord,
  type TrustBook,
  type WriteConfirmation,
  createTrustStore,
  emptyRecord,
  mergeBooks,
  migrateLegacy,
  migrateNamespace,
  parseBook,
  parseLegacyRecord,
  recordMap,
  serializeBook,
  trustNamespace,
} from "./org-trust-store"

const INFO = "PoliNetwork Vault organization key pin v1"
const NAMESPACE_INFO = "PoliNetwork Vault trust namespace v1"
const NAMESPACE_LABEL = "pnvault org-trust namespace v1"
const ORG = "6f1c0a4e-0000-4000-8000-000000000001"
const OTHER = "6f1c0a4e-0000-4000-8000-000000000002"
const THIRD = "6f1c0a4e-0000-4000-8000-000000000003"
const REAL = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"

const nodePinKey = (userKey: Buffer) => Buffer.from(node.hkdfSync("sha256", userKey, Buffer.alloc(0), INFO, 32))

/** The pin as Node computes it: HKDF-SHA256(userKey, salt = "", info) → HMAC-SHA256(pinKey, orgId ‖ orgKey). */
function nodePin(userKey: Buffer, organizationId: string, orgKey: Buffer): string {
  return node.createHmac("sha256", nodePinKey(userKey)).update(organizationId, "utf8").update(orgKey).digest("base64")
}

/** The namespace as Node computes it: base64url(HMAC-SHA256(HKDF(userKey, namespace info), label)), unpadded. */
function nodeNamespace(userKey: Buffer): string {
  const namespaceKey = Buffer.from(node.hkdfSync("sha256", userKey, Buffer.alloc(0), NAMESPACE_INFO, 32))
  return node.createHmac("sha256", namespaceKey).update(NAMESPACE_LABEL, "utf8").digest("base64url")
}

/** Where books were kept before the namespace key: base64url(HMAC-SHA256(pinKey, label)). */
function nodeFormerNamespace(userKey: Buffer): string {
  return node.createHmac("sha256", nodePinKey(userKey)).update(NAMESPACE_LABEL, "utf8").digest("base64url")
}

const bytes = (buffer: Buffer) => new Uint8Array(buffer)

/** The organizations of a sync, for `migrateLegacy`: each with its key's pin, here none unless given. */
const present = (...ids: (string | [string, string])[]) =>
  new Map(ids.map((id) => (typeof id === "string" ? [id, null] : id)))

/** A Storage over a Map, enumerable like localStorage. */
function mapStorage(data = new Map<string, string>()): Storage & { data: Map<string, string> } {
  return {
    data,
    get length() {
      return data.size
    },
    key: (index: number) => [...data.keys()][index] ?? null,
    getItem: (key: string) => data.get(key) ?? null,
    setItem: (key: string, value: string) => void data.set(key, value),
    removeItem: (key: string) => void data.delete(key),
    clear: () => data.clear(),
  }
}

/** `storage` refusing writes while `full()` says so, as localStorage over its quota does. */
function quotaStorage(storage: Storage, full: () => boolean = () => true): Storage {
  return {
    get length() {
      return storage.length
    },
    key: (index: number) => storage.key(index),
    getItem: (key: string) => storage.getItem(key),
    setItem: (key: string, value: string) => {
      if (full()) throw new DOMException("quota", "QuotaExceededError")
      storage.setItem(key, value)
    },
    removeItem: (key: string) => storage.removeItem(key),
    clear: () => storage.clear(),
  }
}

const quietly = <T>(run: () => T): T => {
  const errors = console.error
  console.error = () => undefined
  try {
    return run()
  } finally {
    console.error = errors
  }
}

const quietlyAsync = async <T>(run: () => Promise<T>): Promise<T> => {
  const errors = console.error
  console.error = () => undefined
  try {
    return await run()
  } finally {
    console.error = errors
  }
}

describe("organization key pins", () => {
  it("match Node's HKDF and HMAC, for 64- and 32-byte user keys", async () => {
    for (const length of [64, 32]) {
      const userKey = node.randomBytes(length)
      const orgKey = node.randomBytes(64)
      const pin = await orgKeyPin(await derivePinKey(bytes(userKey)), ORG, bytes(orgKey))
      expect(pin).toBe(nodePin(userKey, ORG, orgKey))
    }
  })

  it("differ per user key, per organization and per organization key", async () => {
    const userKey = node.randomBytes(64)
    const orgKey = node.randomBytes(64)
    const pinKey = await derivePinKey(bytes(userKey))
    const pin = await orgKeyPin(pinKey, ORG, bytes(orgKey))
    expect(await orgKeyPin(pinKey, ORG, bytes(orgKey))).toBe(pin)
    expect(await orgKeyPin(await derivePinKey(bytes(node.randomBytes(64))), ORG, bytes(orgKey))).not.toBe(pin)
    expect(await orgKeyPin(pinKey, OTHER, bytes(orgKey))).not.toBe(pin)
    expect(await orgKeyPin(pinKey, ORG, bytes(node.randomBytes(64)))).not.toBe(pin)
  })

  it("don't contain the key", async () => {
    const orgKey = node.randomBytes(64)
    const pin = await orgKeyPin(await derivePinKey(bytes(node.randomBytes(64))), ORG, bytes(orgKey))
    expect(Buffer.from(pin, "base64")).toHaveLength(32)
    expect(pin).not.toContain(orgKey.toString("base64").slice(0, 8))
  })
})

describe("the account namespace", () => {
  it("matches Node's HKDF and HMAC, and depends only on the user key", async () => {
    for (const length of [64, 32]) {
      const userKey = node.randomBytes(length)
      const namespace = await trustNamespace(await derivePinKey(bytes(userKey)))
      expect(namespace).toBe(nodeNamespace(userKey))
      expect(namespace).toMatch(/^[A-Za-z0-9_-]{43}$/)
      // The same user key gives the same namespace, whatever user id the server sends: none goes in.
      expect(await trustNamespace(await derivePinKey(bytes(userKey)))).toBe(namespace)
    }
    const a = await trustNamespace(await derivePinKey(bytes(node.randomBytes(64))))
    const b = await trustNamespace(await derivePinKey(bytes(node.randomBytes(64))))
    expect(a).not.toBe(b)
  })

  it("comes from a key of its own, never the pin key", async () => {
    const userKey = node.randomBytes(64)
    expect(await trustNamespace(await derivePinKey(bytes(userKey)))).not.toBe(nodeFormerNamespace(userKey))
    // A pin key that wasn't derived with its namespace key names no book.
    const bare = await crypto.subtle.importKey("raw", nodePinKey(userKey), { name: "HMAC", hash: "SHA-256" }, false, [
      "sign",
    ])
    await expect(trustNamespace(bare)).rejects.toThrow(/namespace key/)
  })

  it("moves a book from before the namespace key, once, without overwriting a newer one", async () => {
    const userKey = node.randomBytes(64)
    const pinKey = await derivePinKey(bytes(userKey))
    const storage = mapStorage()
    const store = createTrustStore(() => storage)
    const former = `org-trust:${nodeFormerNamespace(userKey)}`
    const current = `org-trust:${nodeNamespace(userKey)}`
    storage.data.set(
      former,
      serializeBook({ orgs: { [ORG]: { ...emptyRecord(), pin: "cGlu", confirmed: "compared" } } })
    )
    await migrateNamespace(store, pinKey)
    expect(storage.data.has(former)).toBe(false)
    expect(parseBook(storage.data.get(current)!)?.orgs[ORG]).toMatchObject({ pin: "cGlu", confirmed: "compared" })

    // A stale copy under the former name never replaces the book in use.
    storage.data.set(former, serializeBook({ orgs: {} }))
    await migrateNamespace(store, pinKey)
    expect(storage.data.has(former)).toBe(false)
    expect(parseBook(storage.data.get(current)!)?.orgs[ORG]?.pin).toBe("cGlu")
    // Nothing to move: nothing changes.
    await migrateNamespace(store, pinKey)
    expect([...storage.data.keys()]).toEqual([current])
  })

  it("keeps the former book when the current one can't be stored", async () => {
    const userKey = node.randomBytes(64)
    const pinKey = await derivePinKey(bytes(userKey))
    const storage = mapStorage()
    const former = `org-trust:${nodeFormerNamespace(userKey)}`
    storage.data.set(former, serializeBook({ orgs: { [ORG]: { ...emptyRecord(), pin: "cGlu" } } }))
    const full = quotaStorage(storage)
    const store = createTrustStore(() => full)
    await quietlyAsync(() => migrateNamespace(store, pinKey))
    expect(storage.data.has(former)).toBe(true)
    // This page reads the moved book from memory meanwhile.
    expect(store.load(nodeNamespace(userKey))?.orgs[ORG]?.pin).toBe("cGlu")
  })

  // CodeRabbit round 2: the current book only in this page's memory (storage refused it) isn't stored, and the former
  // book must not go before it is.
  it("writes this page's copy before removing the former book, when only memory holds it", async () => {
    const userKey = node.randomBytes(64)
    const pinKey = await derivePinKey(bytes(userKey))
    const storage = mapStorage()
    const former = `org-trust:${nodeFormerNamespace(userKey)}`
    const current = `org-trust:${nodeNamespace(userKey)}`
    storage.data.set(
      former,
      serializeBook({ orgs: { [ORG]: { ...emptyRecord(), pin: "cGlu", confirmed: "compared" } } })
    )
    let full = true
    const store = createTrustStore(() => quotaStorage(storage, () => full))
    await quietlyAsync(() => migrateNamespace(store, pinKey))
    // The unlock records more in the memory copy, still refused.
    await quietlyAsync(() => pinAccountId(pinKey, REAL, "first-unlock", store))
    // The next unlock on this page, storage still full: the former book stays.
    await quietlyAsync(() => migrateNamespace(store, pinKey))
    expect(storage.data.has(former)).toBe(true)
    expect(storage.data.has(current)).toBe(false)
    // Storage takes it again: this page's copy is written, then the former book goes.
    full = false
    await migrateNamespace(store, pinKey)
    expect(storage.data.has(former)).toBe(false)
    const stored = parseBook(storage.data.get(current)!)
    expect(stored?.orgs[ORG]).toMatchObject({ pin: "cGlu", confirmed: "compared" })
    expect(stored?.account?.origin).toBe("first-unlock")
  })

  it("can't be mistaken for a pin: the label is shorter than any pin's message", async () => {
    // A pin's message is the organization id and a 64-byte key; the label is a fixed 30-byte string.
    expect(Buffer.byteLength(NAMESPACE_LABEL)).toBeLessThan(64)
  })
})

describe("assessOrgKey", () => {
  const some = { verified: 3, failed: 0 }
  it("trusts a key that matches its pin, whatever the data says", () => {
    expect(assessOrgKey("a", "a", { verified: 0, failed: 5 })).toEqual({ status: "trusted" })
  })
  it("blocks a key that differs from its pin, whatever the data says", () => {
    expect(assessOrgKey("b", "a", some)).toEqual({ status: "changed" })
  })
  it("trusts a first sighting for reading only when the organization's data verifies", () => {
    expect(assessOrgKey("a", null, some)).toEqual({ status: "trusted" })
    expect(assessOrgKey("a", null, { verified: 0, failed: 0 })).toEqual({ status: "unverified", reason: "no-data" })
    expect(assessOrgKey("a", null, { verified: 4, failed: 1 })).toEqual({ status: "unverified", reason: "failed" })
  })
  it("reports a key that couldn't be opened", () => {
    expect(assessOrgKey(null, "a", some)).toEqual({ status: "unavailable" })
  })
})

describe("the records", () => {
  const record = (fields: Partial<OrgRecord>): OrgRecord => ({ ...emptyRecord(), ...fields })

  it("round-trip, and hold no key material", () => {
    const book: TrustBook = {
      orgs: {
        [ORG]: record({ pin: "cGlu", confirmed: "compared", name: "2.aXY=|ZGF0YQ==|bWFj", seen: "known" }),
        [OTHER]: record({ pin: null, seen: "new", lookalike: true }),
      },
    }
    const stored = serializeBook(book)
    expect(parseBook(stored)).toEqual(book)
    expect(JSON.parse(stored)).toEqual({
      v: 1,
      orgs: {
        [ORG]: { pin: "cGlu", confirmed: "compared", name: "2.aXY=|ZGF0YQ==|bWFj", seen: "known" },
        [OTHER]: { pin: null, confirmed: null, name: null, seen: "new", lookalike: true },
      },
    })
  })

  it("drop what doesn't parse: a damaged record is a first sighting, never trusted", () => {
    expect(quietly(() => parseBook("{broken"))).toBeNull()
    expect(parseBook('{"v":1}')).toBeNull()
    expect(parseBook(null)).toBeNull()
    const parsed = parseBook(
      JSON.stringify({
        orgs: {
          a: "not an object",
          b: { pin: "", confirmed: "compared" },
          c: { pin: "cGlu", confirmed: "yes", seen: "whatever", name: "plain name" },
        },
      })
    )
    // A confirmation without a pin means nothing; an unknown confirmation is none; names must be EncStrings.
    expect(parsed).toEqual({
      orgs: { b: record({}), c: record({ pin: "cGlu" }) },
    })
  })

  it("keep ids the server chooses away from Object.prototype", () => {
    const stored = JSON.stringify({
      orgs: {
        ["__proto__"]: { pin: "proto-pin", lookalike: true },
        constructor: { pin: "ctor-pin" },
        prototype: { pin: "p" },
        [ORG]: { pin: "cGlu" },
      },
    })
    const book = parseBook(stored)!
    expect(Object.keys(book.orgs)).toEqual([ORG])
    expect(Object.getPrototypeOf(book.orgs)).toBeNull()
    expect(book.orgs.constructor).toBeUndefined()
    expect(({} as Record<string, unknown>).lookalike).toBeUndefined()
    expect(({} as Record<string, unknown>).pin).toBeUndefined()

    const result = observe(book, new Map(), [
      { id: "__proto__", name: "PoliNetwork", pin: "x", evidence: { verified: 1, failed: 0 } },
      { id: "constructor", name: "PoliNetwork", pin: "y", evidence: { verified: 1, failed: 0 } },
      { id: ORG, name: "PoliNetwork", pin: "cGlu", evidence: { verified: 1, failed: 0 } },
    ])
    expect(Object.keys(result.book.orgs)).toEqual([ORG])
    expect(result.organizations.has("__proto__")).toBe(false)
    expect(result.organizations.has("constructor")).toBe(false)
    expect(({} as Record<string, unknown>).lookalike).toBeUndefined()
    expect(JSON.parse(serializeBook(result.book)).orgs).toEqual({ [ORG]: expect.any(Object) })
  })

  it("read the old layout's records", () => {
    expect(parseLegacyRecord("cGlu")).toEqual({ pin: "cGlu", compared: false })
    expect(parseLegacyRecord('{"pin":"cGlu","compared":true}')).toEqual({ pin: "cGlu", compared: true })
    expect(parseLegacyRecord('{"pin":"cGlu"}')).toEqual({ pin: "cGlu", compared: false })
    expect(quietly(() => parseLegacyRecord("{broken"))).toBeNull()
    expect(parseLegacyRecord('{"compared":true}')).toBeNull()
    expect(parseLegacyRecord(null)).toBeNull()
  })

  it("live in localStorage under the namespace, and in memory when storage refuses", () => {
    const storage = mapStorage()
    const store = createTrustStore(() => storage)
    store.save("ns", { orgs: { [ORG]: record({ pin: "pin" }) } })
    expect([...storage.data.keys()]).toEqual(["org-trust:ns"])
    expect(createTrustStore(() => storage).load("ns")?.orgs[ORG]?.pin).toBe("pin")
    expect(store.load("other")).toBeNull()

    const refusing = {
      getItem: () => {
        throw new Error("denied")
      },
      setItem: () => {
        throw new Error("denied")
      },
    } as unknown as Storage
    quietly(() => {
      const memory = createTrustStore(() => refusing)
      memory.save("ns", { orgs: { [ORG]: record({ pin: "pin" }) } })
      expect(memory.load("ns")?.orgs[ORG]?.pin).toBe("pin")
    })
  })
})

// CodeRabbit round 2: a page whose writes storage refused reads its own copy, reconciled with what another tab stored
// since, so its next successful save keeps both.
describe("a page whose writes storage refused", () => {
  const record = (fields: Partial<OrgRecord>): OrgRecord => ({ ...emptyRecord(), ...fields })

  it("keeps what another tab stored meanwhile when it saves again", () => {
    const storage = mapStorage()
    let full = true
    const tabA = createTrustStore(() => quotaStorage(storage, () => full))
    const tabB = createTrustStore(() => storage)
    tabB.save("ns", { orgs: recordMap([[ORG, record({ pin: "p" })]]) })
    // Tab A records a confirmation; storage refuses it.
    quietly(() => tabA.save("ns", { orgs: recordMap([[ORG, record({ pin: "p", confirmed: "not-compared" })]]) }))
    // Tab B stores that the server keeps item keys, and a new organization.
    tabB.save("ns", {
      ...tabB.load("ns")!,
      itemKeys: true,
      orgs: recordMap([...Object.entries(tabB.load("ns")!.orgs), [OTHER, record({ pin: "q" })]]),
    })
    // Tab A reads both, and its next successful save writes both.
    full = false
    const book = tabA.load("ns")!
    expect(book.itemKeys).toBe(true)
    expect(book.orgs[ORG]?.confirmed).toBe("not-compared")
    expect(book.orgs[OTHER]?.pin).toBe("q")
    expect(tabA.save("ns", book)).toBe(true)
    expect(parseBook(storage.data.get("org-trust:ns")!)).toMatchObject({
      itemKeys: true,
      orgs: { [ORG]: { pin: "p", confirmed: "not-compared" }, [OTHER]: { pin: "q" } },
    })
  })

  it("never loses a pin, a comparison, a look-alike flag or a doubt in the reconciliation", () => {
    const stored = {
      orgs: recordMap([
        [ORG, record({ pin: "p", confirmed: "compared", doubted: ["d1"] })],
        [OTHER, record({ pin: "stored-pin", lookalike: true })],
        [THIRD, record({ pin: null, unresolved: true })],
      ]),
      account: { pin: "first", origin: "first-unlock" as const },
      legacyMigrated: true as const,
    }
    const pending = {
      orgs: recordMap([
        [ORG, record({ pin: "p", confirmed: "not-compared", doubted: ["d2"], seen: "gone" })],
        // This page trusted another key, and reviewed the look-alike: the stored key and flag stay.
        [OTHER, record({ pin: "pending-pin", confirmed: "compared", lookalike: false })],
        [THIRD, record({ pin: "t" })],
      ]),
      account: { pin: "second", origin: "first-unlock" as const },
      itemKeys: true as const,
    }
    expect(mergeBooks(stored, pending)).toEqual({
      orgs: {
        [ORG]: record({ pin: "p", confirmed: "compared", doubted: ["d1", "d2"], seen: "gone" }),
        [OTHER]: record({ pin: "stored-pin", confirmed: null, lookalike: true }),
        [THIRD]: record({ pin: "t", unresolved: true }),
      },
      account: { pin: "first", origin: "first-unlock" },
      itemKeys: true,
      legacyMigrated: true,
    })
    expect(mergeBooks(null, pending)).toBe(pending)
    expect(mergeBooks(stored, null)).toBe(stored)
  })
})

describe("moving the old layout's pins into the namespace", () => {
  it("moves this user id's pins once, keeps comparisons, and asks again before writing with the rest", () => {
    const storage = mapStorage(
      new Map([
        [`org-key-pin:user:${ORG}`, '{"pin":"compared-pin","compared":true}'],
        [`org-key-pin:user:${OTHER}`, "bare-pin"],
        ["org-key-pin:user:gone-org", "gone-pin"],
        ["org-key-pin:user:broken", "{broken"],
        [`org-key-pin:someone-else:${ORG}`, "their-pin"],
        ["theme", "dark"],
      ])
    )
    const store = createTrustStore(() => storage)
    quietly(() => migrateLegacy(store, "ns", "user", present(ORG, OTHER)))

    expect(store.load("ns")).toEqual({
      orgs: {
        [ORG]: { ...emptyRecord(), pin: "compared-pin", confirmed: "compared" },
        [OTHER]: { ...emptyRecord(), pin: "bare-pin", confirmed: null },
        // Not in the sync: an acknowledged departure, without a name to announce.
        "gone-org": { ...emptyRecord(), pin: "gone-pin", seen: "left" },
      },
      legacyMigrated: true,
    })
    // This account's old records are gone (the damaged one too); another account's and other keys stay.
    expect([...storage.data.keys()].sort()).toEqual([`org-key-pin:someone-else:${ORG}`, "org-trust:ns", "theme"])

    // Once: a book in the namespace is never replaced by old records, whatever user id the server sends later.
    storage.data.set(`org-key-pin:someone-else:${OTHER}`, "injected")
    migrateLegacy(store, "ns", "someone-else", present(ORG, OTHER))
    expect(store.load("ns")?.orgs[OTHER]?.pin).toBe("bare-pin")
    expect(storage.data.has(`org-key-pin:someone-else:${OTHER}`)).toBe(true)
  })

  it("merges into a book the unlock created first, once, the current layout's records winning", () => {
    const storage = mapStorage(
      new Map([
        [`org-key-pin:user:${ORG}`, '{"pin":"compared-pin","compared":true}'],
        [`org-key-pin:user:${OTHER}`, "old-pin"],
      ])
    )
    const store = createTrustStore(() => storage)
    const account = { pin: "account-pin", origin: "first-unlock" as const }
    store.save("ns", { orgs: { [OTHER]: { ...emptyRecord(), pin: "new-pin" } }, account })
    expect(migrateLegacy(store, "ns", "user", present(ORG, OTHER))).toBe(true)
    expect(store.load("ns")).toEqual({
      orgs: {
        [ORG]: { ...emptyRecord(), pin: "compared-pin", confirmed: "compared" },
        [OTHER]: { ...emptyRecord(), pin: "new-pin" },
      },
      account,
      legacyMigrated: true,
    })
    expect([...storage.data.keys()]).toEqual(["org-trust:ns"])
    // Marked: old records that turn up later are never merged.
    storage.data.set(`org-key-pin:user:${THIRD}`, "late-pin")
    migrateLegacy(store, "ns", "user", present(ORG, OTHER, THIRD))
    expect(store.load("ns")?.orgs[THIRD]).toBeUndefined()
  })

  it("keeps the old records when storage refuses the book, and tries again at the next sync", () => {
    const storage = mapStorage(new Map([[`org-key-pin:user:${ORG}`, '{"pin":"compared-pin","compared":true}']]))
    let full = true
    const refusing = quotaStorage(storage, () => full)
    const store = createTrustStore(() => refusing)
    quietly(() => migrateLegacy(store, "ns", "user", present(ORG)))
    expect(storage.data.has(`org-key-pin:user:${ORG}`)).toBe(true)
    // This page still reads what it recorded, from memory.
    expect(store.load("ns")?.orgs[ORG]?.confirmed).toBe("compared")
    full = false
    // A new page: storage has neither the book nor its mark, so the old records come over once storage takes it.
    const fresh = createTrustStore(() => refusing)
    expect(migrateLegacy(fresh, "ns", "user", present(ORG))).toBe(true)
    expect(storage.data.has(`org-key-pin:user:${ORG}`)).toBe(false)
    expect(fresh.load("ns")?.orgs[ORG]).toMatchObject({ pin: "compared-pin", confirmed: "compared" })
  })

  // F-6: the page that migrated holds the book marked in memory, so it never migrates again itself. The old records
  // must go when that page's next save of the book succeeds, not stay in localStorage for good.
  it("removes the old records at the same page's next successful save, after a refused one", () => {
    const storage = mapStorage(new Map([[`org-key-pin:user:${ORG}`, '{"pin":"compared-pin","compared":true}']]))
    let full = true
    const store = createTrustStore(() => quotaStorage(storage, () => full))
    quietly(() => migrateLegacy(store, "ns", "user", present(ORG)))
    // A second refused save (the sync's own) changes nothing yet.
    quietly(() => store.save("ns", store.load("ns")!))
    expect(storage.data.has(`org-key-pin:user:${ORG}`)).toBe(true)
    expect(store.load("ns")?.legacyMigrated).toBe(true)
    // The same page: it doesn't migrate again, but its next successful save stores the pins, then removes the rest.
    full = false
    expect(migrateLegacy(store, "ns", "user", present(ORG))).toBe(true)
    expect(storage.data.has(`org-key-pin:user:${ORG}`)).toBe(true)
    expect(store.save("ns", store.load("ns")!)).toBe(true)
    expect(storage.data.has(`org-key-pin:user:${ORG}`)).toBe(false)
    expect(parseBook(storage.data.get("org-trust:ns")!)).toMatchObject({
      orgs: { [ORG]: { pin: "compared-pin", confirmed: "compared" } },
      legacyMigrated: true,
    })
  })

  // F-1: the server names a user id with no old records in the first sync after the upgrade.
  it("doesn't settle on an empty lookup while records exist under other user ids: it tries them", () => {
    const storage = mapStorage(
      new Map([
        [`org-key-pin:real-user:${ORG}`, '{"pin":"real-pin","compared":true}'],
        [`org-key-pin:real-user:${OTHER}`, "other-pin"],
        [`org-key-pin:someone-else:${OTHER}`, "their-pin"],
      ])
    )
    const store = createTrustStore(() => storage)
    store.save("ns", { orgs: recordMap(), account: { pin: "account-pin", origin: "first-unlock" } })
    // The key the server serves for ORG now isn't the pinned one; OTHER's matches one of its two candidates.
    expect(migrateLegacy(store, "ns", "lying-id", present([ORG, "swapped-pin"], [OTHER, "other-pin"]))).toBe(false)
    const book = store.load("ns")!
    expect(book.legacyMigrated).toBeUndefined()
    // Tried: the first candidate when none matches (so a swapped key is "changed"), the matching one otherwise;
    // never confirmed, since a comparison under another user id may be another account's.
    expect(book.orgs[ORG]).toEqual({ ...emptyRecord(), pin: "real-pin" })
    expect(book.orgs[OTHER]).toEqual({ ...emptyRecord(), pin: "other-pin" })
    expect(writeGate(book.orgs[ORG], "swapped-pin", { verified: 3, failed: 0 })).toEqual({ kind: "changed" })
    // Records of other ids are never removed: they may be another account's.
    expect(storage.data.size).toBe(4)
    // The real id later: its records come over, the book is marked, and they go.
    expect(migrateLegacy(store, "ns", "real-user", present(ORG, OTHER))).toBe(true)
    expect(store.load("ns")?.legacyMigrated).toBe(true)
    expect([...storage.data.keys()].sort()).toEqual([`org-key-pin:someone-else:${OTHER}`, "org-trust:ns"])
  })

  it("writes nothing when there is nothing to move", () => {
    const storage = mapStorage()
    migrateLegacy(
      createTrustStore(() => storage),
      "ns",
      "user",
      present(ORG)
    )
    expect(storage.data.size).toBe(0)
  })
})

describe("observe", () => {
  const evidence = { verified: 2, failed: 0 }
  const org = (id: string, name: string, pin: string | null = `pin-${id}`, data = evidence) => ({
    id,
    name,
    pin,
    evidence: data,
  })

  it("records a first device's organizations without notices, pinned for reading but not confirmed", () => {
    const result = observe(null, new Map(), [
      org(ORG, "PoliNetwork"),
      org(OTHER, "Board", "p2", { verified: 0, failed: 0 }),
    ])
    expect(result.organizations.get(ORG)).toEqual({
      trust: { status: "trusted" },
      confirmed: null,
      isNew: false,
      lookalike: false,
      renamedFrom: null,
    })
    expect(result.organizations.get(OTHER)?.trust).toEqual({ status: "unverified", reason: "no-data" })
    expect(result.book.orgs[ORG]).toMatchObject({ pin: `pin-${ORG}`, confirmed: null, seen: "known" })
    // Nothing verified the second key, so nothing is pinned for it.
    expect(result.book.orgs[OTHER]?.pin).toBeNull()
    expect(result.departed).toEqual([])
    expect(result.renamed.sort()).toEqual([ORG, OTHER].sort())
  })

  it("announces a new organization on a device that knew others, until acknowledged", () => {
    const first = observe(null, new Map(), [org(ORG, "PoliNetwork")])
    const names = new Map([[ORG, "PoliNetwork"]])
    const second = observe(first.book, names, [org(ORG, "PoliNetwork"), org(OTHER, "Board")])
    expect(second.organizations.get(OTHER)).toMatchObject({ isNew: true, lookalike: false })
    expect(second.organizations.get(ORG)?.isNew).toBe(false)
    expect(second.renamed).toEqual([OTHER])
    // Still new on the next sync: only the user's acknowledgement makes it known.
    const third = observe(second.book, names, [org(ORG, "PoliNetwork"), org(OTHER, "Board")])
    expect(third.organizations.get(OTHER)?.isNew).toBe(true)
  })

  it("flags a new organization with a known organization's name, however it is spelled", () => {
    expect(normalizeName("  Poli NETWORK ")).toBe(normalizeName("poli network"))
    const first = observe(null, new Map(), [org(ORG, "Poli Network")])
    const names = new Map([[ORG, "Poli Network"]])
    for (const impostor of ["Poli Network", " poli  network", "POLI NETWORK", "Ｐｏｌｉ Network"]) {
      // The real one hidden, or both shown: either way the newcomer is suspect.
      for (const current of [[org(OTHER, impostor)], [org(ORG, "Poli Network"), org(OTHER, impostor)]]) {
        const result = observe(first.book, names, current)
        expect(result.organizations.get(OTHER)).toMatchObject({ lookalike: true, isNew: true })
        expect(result.book.orgs[OTHER]?.lookalike).toBe(true)
      }
    }
    expect(observe(first.book, names, [org(OTHER, "Board")]).organizations.get(OTHER)?.lookalike).toBe(false)
  })

  it("announces an organization that disappeared, keeps its pin, and takes it back when it returns", () => {
    const first = observe(null, new Map(), [org(ORG, "PoliNetwork"), org(OTHER, "Board")])
    const names = new Map([
      [ORG, "PoliNetwork"],
      [OTHER, "Board"],
    ])
    const gone = observe(first.book, names, [org(ORG, "PoliNetwork")])
    expect(gone.departed).toEqual([{ id: OTHER, name: "Board" }])
    expect(gone.book.orgs[OTHER]).toMatchObject({ seen: "gone", pin: `pin-${OTHER}` })
    expect(observe(gone.book, names, [org(ORG, "PoliNetwork")]).departed).toHaveLength(1)

    // Acknowledged ("left"): no longer announced. Back with another key: a change, not a first sighting.
    const left = { orgs: { ...gone.book.orgs, [OTHER]: { ...gone.book.orgs[OTHER]!, seen: "left" as const } } }
    expect(observe(left, names, [org(ORG, "PoliNetwork")]).departed).toEqual([])
    const back = observe(left, names, [org(ORG, "PoliNetwork"), org(OTHER, "Board", "another key")])
    expect(back.organizations.get(OTHER)).toMatchObject({ trust: { status: "changed" }, isNew: false })
    expect(back.book.orgs[OTHER]?.seen).toBe("known")
  })

  // Records as `observeOrganizations` leaves them: each with its name, encrypted.
  const named = (book: TrustBook): TrustBook => {
    for (const record of Object.values(book.orgs)) record.name = "2.aXY=|bmFtZQ==|bWFj"
    return book
  }

  it("flags a known organization renamed to another's name, whether or not the other one is still shown (A-06)", () => {
    const first = named(observe(null, new Map(), [org(ORG, "PoliNetwork"), org(OTHER, "Board")]).book)
    const names = new Map([
      [ORG, "PoliNetwork"],
      [OTHER, "Board"],
    ])
    for (const current of [[org(ORG, "PoliNetwork"), org(OTHER, " POLINETWORK ")], [org(OTHER, "PoliNetwork")]]) {
      const result = observe(first, names, current)
      expect(result.organizations.get(OTHER)).toMatchObject({ lookalike: true, renamedFrom: "Board", isNew: false })
      expect(result.book.orgs[OTHER]?.lookalike).toBe(true)
      if (result.organizations.has(ORG)) expect(result.organizations.get(ORG)?.lookalike).toBe(false)
    }
    // A rename to a name nobody has is only announced.
    const renamed = observe(first, names, [org(ORG, "PoliNetwork"), org(OTHER, "Council")])
    expect(renamed.organizations.get(OTHER)).toMatchObject({ lookalike: false, renamedFrom: "Board" })
  })

  it("keeps a look-alike flagged until reviewed, and doesn't flag it again for a name it already had", () => {
    const first = named(observe(null, new Map(), [org(ORG, "PoliNetwork"), org(OTHER, "Board")]).book)
    const before = new Map([
      [ORG, "PoliNetwork"],
      [OTHER, "Board"],
    ])
    const current = [org(ORG, "PoliNetwork"), org(OTHER, "PoliNetwork")]
    const flagged = observe(first, before, current)
    // The next sync, with the new name stored: still flagged, since only the review clears it.
    const after = new Map([
      [ORG, "PoliNetwork"],
      [OTHER, "PoliNetwork"],
    ])
    const again = observe(flagged.book, after, current)
    expect(again.organizations.get(OTHER)?.lookalike).toBe(true)
    const reviewed = { orgs: { ...again.book.orgs, [OTHER]: { ...again.book.orgs[OTHER]!, lookalike: false } } }
    expect(observe(reviewed, after, current).organizations.get(OTHER)?.lookalike).toBe(false)
    expect(observe(reviewed, after, current).organizations.get(ORG)?.lookalike).toBe(false)
  })

  it("flags two organizations first seen together with one name, both of them (A-06)", () => {
    const result = observe(null, new Map(), [org(ORG, "PoliNetwork"), org(OTHER, "polinetwork"), org(THIRD, "Board")])
    expect(result.organizations.get(ORG)?.lookalike).toBe(true)
    expect(result.organizations.get(OTHER)?.lookalike).toBe(true)
    expect(result.organizations.get(THIRD)?.lookalike).toBe(false)
    // On a device that knew others, both newcomers are flagged too.
    const known = observe(null, new Map(), [org(THIRD, "Board")])
    const later = observe(known.book, new Map([[THIRD, "Board"]]), [
      org(THIRD, "Board"),
      org(ORG, "Finance"),
      org(OTHER, "finance"),
    ])
    expect(later.organizations.get(ORG)).toMatchObject({ lookalike: true, isNew: true })
    expect(later.organizations.get(OTHER)).toMatchObject({ lookalike: true, isNew: true })
  })

  it("announces a rename from its first name until acknowledged, and forgets one undone", () => {
    const first = observe(null, new Map(), [org(ORG, "PoliNetwork")])
    first.book.orgs[ORG]!.name = "2.b2xk|bmFtZQ==|bWFj"
    const renamed = observe(first.book, new Map([[ORG, "PoliNetwork"]]), [org(ORG, "PoliNetwork APS")])
    expect(renamed.organizations.get(ORG)?.renamedFrom).toBe("PoliNetwork")
    // The previous name is kept as it was stored: encrypted, never in the clear.
    expect(renamed.book.orgs[ORG]?.renamedFrom).toBe("2.b2xk|bmFtZQ==|bWFj")
    const previous = new Map([[ORG, "PoliNetwork"]])
    const twice = observe(renamed.book, new Map([[ORG, "PoliNetwork APS"]]), [org(ORG, "PN")], previous)
    expect(twice.organizations.get(ORG)?.renamedFrom).toBe("PoliNetwork")
    const back = observe(twice.book, new Map([[ORG, "PN"]]), [org(ORG, "PoliNetwork")], previous)
    expect(back.organizations.get(ORG)?.renamedFrom).toBeNull()
    expect(back.book.orgs[ORG]?.renamedFrom).toBeUndefined()
  })

  it("reports a confirmation only for the key it was given for", () => {
    const book: TrustBook = { orgs: { [ORG]: { ...emptyRecord(), pin: `pin-${ORG}`, confirmed: "not-compared" } } }
    expect(observe(book, new Map(), [org(ORG, "PoliNetwork")]).organizations.get(ORG)?.confirmed).toBe("not-compared")
    expect(observe(book, new Map(), [org(ORG, "PoliNetwork", "swapped")]).organizations.get(ORG)).toMatchObject({
      trust: { status: "changed" },
      confirmed: null,
    })
  })
})

describe("the first-write gate", () => {
  const verified = { verified: 2, failed: 0 }
  const none = { verified: 0, failed: 0 }
  const record = (fields: Partial<OrgRecord>): OrgRecord => ({ ...emptyRecord(), ...fields })

  it("decides from the record and the key given now", () => {
    // No record (a first sighting, or storage that was cleared): ask, never allow.
    expect(writeGate(undefined, "p", verified)).toEqual({ kind: "confirm", unverified: null })
    expect(writeGate(undefined, "p", none)).toEqual({ kind: "confirm", unverified: "no-data" })
    expect(writeGate(undefined, "p", { verified: 3, failed: 1 })).toEqual({ kind: "confirm", unverified: "failed" })
    // Pinned on reading, never confirmed: ask.
    expect(writeGate(record({ pin: "p" }), "p", verified)).toEqual({ kind: "confirm", unverified: null })
    expect(writeGate(record({ pin: "p" }), "p", none)).toEqual({ kind: "confirm", unverified: null })
    // Confirmed for this key, either way: allow.
    expect(writeGate(record({ pin: "p", confirmed: "compared" }), "p", none)).toEqual({ kind: "allow" })
    expect(writeGate(record({ pin: "p", confirmed: "not-compared" }), "p", verified)).toEqual({ kind: "allow" })
    // Another key: blocked, confirmed or not.
    expect(writeGate(record({ pin: "p", confirmed: "compared" }), "q", verified)).toEqual({ kind: "changed" })
    // A look-alike: blocked until reviewed, even when confirmed.
    expect(writeGate(record({ pin: "p", confirmed: "compared", lookalike: true }), "p", verified)).toEqual({
      kind: "lookalike",
    })
    expect(writeGate(record({ lookalike: true }), "p", verified)).toEqual({ kind: "lookalike" })
  })

  it("records the answer for the key, and never downgrades a comparison", () => {
    expect(confirmWrite(undefined, "p", "not-compared")).toEqual(record({ pin: "p", confirmed: "not-compared" }))
    expect(confirmWrite(record({ pin: "p", confirmed: "compared" }), "p", "not-compared").confirmed).toBe("compared")
    expect(confirmWrite(record({ pin: "p", confirmed: "not-compared" }), "p", "compared").confirmed).toBe("compared")
    expect(confirmWrite(record({ pin: "old", confirmed: "compared", seen: "new" }), "p", "not-compared")).toEqual(
      record({ pin: "p", confirmed: "not-compared", seen: "new" })
    )
  })
})

describe("writing through the guardrail", () => {
  async function setup(evidence = { verified: 2, failed: 0 }) {
    const userKey = node.randomBytes(64)
    const realKey = node.randomBytes(64)
    const storage = mapStorage()
    const store = createTrustStore(() => storage)
    let served: Buffer = realKey
    const asked: WriteConfirmationRequest[] = []
    let reply: WriteConfirmation | null = "compared"
    const pinKey = await derivePinKey(bytes(userKey))
    const user = await importSymmetricKey(bytes(userKey))
    const context = {
      pinKey,
      userKey: user,
      unwrap: async () => bytes(served),
      store,
      confirm: async (request: WriteConfirmationRequest) => {
        asked.push(request)
        return reply
      },
    }
    const organization = { id: ORG, name: "PoliNetwork", encryptedKey: "4.unused", evidence }
    const namespace = await trustNamespace(pinKey)
    return {
      userKey,
      realKey,
      storage,
      store,
      context,
      organization,
      asked,
      namespace,
      pinKey,
      record: () => store.load(namespace)?.orgs[ORG],
      seal: (name: string) => encryptString(name, user),
      serve: (key: Buffer) => (served = key),
      answer: (value: WriteConfirmation | null) => (reply = value),
    }
  }

  it("wipes the organization key's bytes once it has what it needs from them", async () => {
    const { context, organization } = await setup()
    const unwrapped: Uint8Array[] = []
    const unwrap = context.unwrap
    const watched = {
      ...context,
      unwrap: async () => {
        const raw = await unwrap()
        unwrapped.push(raw)
        return raw
      },
    }
    await orgKeyForWrite(organization, watched)
    await orgKeyForWrite(organization, watched)
    await orgKeyFingerprint(organization, watched)
    await trustOrgKey(organization, watched)
    expect(unwrapped).toHaveLength(4)
    for (const raw of unwrapped) expect(raw.every((byte) => byte === 0)).toBe(true)
  })
  it("asks before the first write, with the organization's name and phrase, then stops asking", async () => {
    const { userKey, realKey, context, organization, asked, record } = await setup()
    await expect(orgKeyForWrite(organization, context)).resolves.toBeTruthy()
    expect(asked).toHaveLength(1)
    expect(asked[0]).toMatchObject({ organizationId: ORG, name: "PoliNetwork", unverified: null })
    expect(asked[0]?.words).toEqual((await orgKeyFingerprint(organization, context)).words)
    expect(record()).toMatchObject({ pin: nodePin(userKey, ORG, realKey), confirmed: "compared" })
    await expect(orgKeyForWrite(organization, context)).resolves.toBeTruthy()
    expect(asked).toHaveLength(1)
  })

  it("refuses a first write when there is no one to ask, and records nothing", async () => {
    const { context, organization, record } = await setup()
    await expect(orgKeyForWrite(organization, { ...context, confirm: undefined })).rejects.toBeInstanceOf(
      OrgWriteConfirmationError
    )
    expect(record()).toBeUndefined()
  })

  it("sends nothing when the user cancels, and asks again next time", async () => {
    const { context, organization, asked, record, answer } = await setup()
    answer(null)
    await expect(orgKeyForWrite(organization, context)).rejects.toBeInstanceOf(WriteCancelledError)
    expect(record()?.confirmed ?? null).toBeNull()
    answer("not-compared")
    await expect(orgKeyForWrite(organization, context)).resolves.toBeTruthy()
    expect(asked).toHaveLength(2)
    // Saved without comparing: allowed, recorded as such (the nudge to compare stays).
    expect(record()?.confirmed).toBe("not-compared")
  })

  it("asks again, from scratch, when the records disappear", async () => {
    const { storage, context, organization, asked } = await setup()
    await orgKeyForWrite(organization, context)
    // Cleared storage (Clear-Site-Data, or the user): a first sighting again, never trusted.
    storage.clear()
    await orgKeyForWrite(organization, context)
    expect(asked).toHaveLength(2)
  })

  it("says why an unverified key couldn't be checked", async () => {
    for (const [evidence, reason] of [
      [{ verified: 0, failed: 0 }, "no-data"],
      [{ verified: 2, failed: 1 }, "failed"],
    ] as const) {
      const { context, organization, asked, record } = await setup(evidence)
      await orgKeyForWrite(organization, context)
      expect(asked[0]?.unverified).toBe(reason)
      expect(record()?.confirmed).toBe("compared")
    }
  })

  it("doesn't pin an unverified key saved to without comparing: every write asks until it is compared", async () => {
    for (const evidence of [
      { verified: 0, failed: 0 },
      { verified: 2, failed: 1 },
    ]) {
      const { context, organization, asked, record, answer } = await setup(evidence)
      answer("not-compared")
      await expect(orgKeyForWrite(organization, context)).resolves.toBeTruthy()
      await expect(orgKeyForWrite(organization, context)).resolves.toBeTruthy()
      expect(asked).toHaveLength(2)
      expect(record()?.pin ?? null).toBeNull()
      answer("compared")
      await orgKeyForWrite(organization, context)
      expect(record()?.confirmed).toBe("compared")
      await orgKeyForWrite(organization, context)
      expect(asked).toHaveLength(3)
    }
  })

  it("blocks a swapped key, even one asked about, and asks again once the user trusts it", async () => {
    const { userKey, context, organization, serve, asked, record } = await setup()
    await orgKeyForWrite(organization, context)
    const swapped = node.randomBytes(64)
    serve(swapped)
    await expect(orgKeyForWrite(organization, context)).rejects.toBeInstanceOf(OrgKeyChangedError)
    // Even with data that "verifies": the server knows a key it minted and can encrypt data under it.
    await expect(orgKeyForWrite({ ...organization, evidence: { verified: 9, failed: 0 } }, context)).rejects.toThrow(
      OrgKeyChangedError
    )
    expect(asked).toHaveLength(1)
    await trustOrgKey(organization, context)
    expect(record()).toMatchObject({ pin: nodePin(userKey, ORG, swapped), confirmed: null })
    await expect(orgKeyForWrite(organization, context)).resolves.toBeTruthy()
    expect(asked).toHaveLength(2)
  })

  it("refuses to pin when the records changed while the user was deciding", async () => {
    const { store, namespace, context, organization } = await setup()
    // Another tab pinned a different key meanwhile.
    const racing = {
      ...context,
      confirm: async () => {
        store.save(namespace, { orgs: { [ORG]: { ...emptyRecord(), pin: "another tab's pin" } } })
        return "compared" as const
      },
    }
    await expect(orgKeyForWrite(organization, racing)).rejects.toBeInstanceOf(OrgKeyChangedError)
    expect(store.load(namespace)?.orgs[ORG]?.pin).toBe("another tab's pin")
  })

  it("blocks a look-alike until the user reviews it, and still asks before its first write", async () => {
    const { store, namespace, context, organization, asked, seal } = await setup()
    const name = await seal("PoliNetwork")
    store.save(namespace, { orgs: { [ORG]: { ...emptyRecord(), name, lookalike: true, seen: "new" } } })
    await expect(orgKeyForWrite(organization, context)).rejects.toBeInstanceOf(OrgLookalikeError)
    expect(asked).toHaveLength(0)
    await clearLookalike(ORG, "PoliNetwork", context)
    await orgKeyForWrite(organization, context)
    expect(asked).toHaveLength(1)
  })

  it("refuses a look-alike approval given for a name the organization no longer has", async () => {
    const { store, namespace, context, record, seal } = await setup()
    // The dialog showed "PoliNetwork"; the server renamed the organization while it was open, and a sync stored that.
    store.save(namespace, {
      orgs: { [ORG]: { ...emptyRecord(), name: await seal("PoIiNetwork"), lookalike: true, seen: "new" } },
    })
    await expect(clearLookalike(ORG, "PoliNetwork", context)).rejects.toBeInstanceOf(StaleReviewError)
    expect(record()?.lookalike).toBe(true)
    // Nothing to compare with (no stored name, or no user key): refused too.
    store.save(namespace, { orgs: { [ORG]: { ...emptyRecord(), lookalike: true } } })
    await expect(clearLookalike(ORG, "PoliNetwork", context)).rejects.toBeInstanceOf(StaleReviewError)
    store.save(namespace, { orgs: { [ORG]: { ...emptyRecord(), name: await seal("PoliNetwork"), lookalike: true } } })
    await expect(clearLookalike(ORG, "PoliNetwork", { ...context, userKey: undefined })).rejects.toBeInstanceOf(
      StaleReviewError
    )
    expect(record()?.lookalike).toBe(true)
    await clearLookalike(ORG, "PoliNetwork", context)
    expect(record()?.lookalike).toBe(false)
  })

  it("goes by the records as they are after the user answered", async () => {
    // Nothing verified the key when the question was asked; another tab pinned it on reading meanwhile.
    const { store, namespace, context, organization, record, answer, userKey, realKey } = await setup({
      verified: 0,
      failed: 0,
    })
    const pin = nodePin(userKey, ORG, realKey)
    answer("not-compared")
    const racing = {
      ...context,
      confirm: async () => {
        store.save(namespace, { orgs: { [ORG]: { ...emptyRecord(), pin } } })
        return "not-compared" as const
      },
    }
    await orgKeyForWrite(organization, racing)
    // Pinned now, so the answer is recorded, as for any pinned key.
    expect(record()).toMatchObject({ pin, confirmed: "not-compared" })
    // Another tab confirmed meanwhile: the write goes ahead and the comparison stays.
    store.save(namespace, { orgs: { [ORG]: { ...emptyRecord(), pin, confirmed: "compared" } } })
    await orgKeyForWrite(organization, { ...context, confirm: async () => "not-compared" as const })
    expect(record()?.confirmed).toBe("compared")
  })

  it("never lets what it wrote under an unverified key vouch for that key", async () => {
    const { userKey, realKey, context, organization, record, answer, asked, store, pinKey } = await setup({
      verified: 0,
      failed: 0,
    })
    answer("not-compared")
    await orgKeyForWrite(organization, context)
    const pin = nodePin(userKey, ORG, realKey)
    expect(record()).toMatchObject({ pin: null, doubted: [pin] })
    // The next sync opens the item this device just wrote: that is no evidence for the key.
    const account = { pinKey, userKey: context.userKey }
    const result = await observeOrganizations(store, account, "user", [
      { id: ORG, name: "PoliNetwork", pin, evidence: { verified: 1, failed: 0 } },
    ])
    expect(result.organizations.get(ORG)?.trust).toEqual({ status: "unverified", reason: "no-data" })
    expect(record()?.pin).toBeNull()
    await orgKeyForWrite({ ...organization, evidence: { verified: 1, failed: 0 } }, context)
    expect(asked.map((request) => request.unverified)).toEqual(["no-data", "no-data"])
    // Comparing pins it, and the mark goes.
    answer("compared")
    await orgKeyForWrite(organization, context)
    expect(record()).toMatchObject({ pin, confirmed: "compared" })
    expect(record()?.doubted).toBeUndefined()
  })

  it("refuses a write to an organization a sync couldn't check for look-alikes, before asking", async () => {
    const { store, namespace, context, organization, asked } = await setup()
    store.save(namespace, { orgs: { [ORG]: { ...emptyRecord(), unresolved: true } } })
    await expect(orgKeyForWrite(organization, context)).rejects.toBeInstanceOf(OrgNameUncheckedError)
    expect(asked).toHaveLength(0)
  })

  it("keeps doubting every unverified key saved to without comparing, not only the latest (CodeRabbit round 2)", async () => {
    const { userKey, realKey, context, organization, record, answer, store, pinKey, serve } = await setup({
      verified: 0,
      failed: 0,
    })
    answer("not-compared")
    await orgKeyForWrite(organization, context)
    // The server serves another key; saved to without comparing too.
    const second = node.randomBytes(64)
    serve(second)
    await orgKeyForWrite(organization, context)
    const pins = [nodePin(userKey, ORG, realKey), nodePin(userKey, ORG, second)]
    expect(record()?.doubted).toEqual(pins)
    // Back to the first key, with the data this device wrote under it: still no evidence.
    serve(realKey)
    const result = await observeOrganizations(store, { pinKey, userKey: context.userKey }, "user", [
      { id: ORG, name: "PoliNetwork", pin: pins[0]!, evidence: { verified: 1, failed: 0 } },
    ])
    expect(result.organizations.get(ORG)?.trust).toEqual({ status: "unverified", reason: "no-data" })
    expect(writeGate(record(), pins[0]!, { verified: 1, failed: 0 })).toEqual({
      kind: "confirm",
      unverified: "no-data",
    })
    // Comparing one pins it; the other stays doubted.
    answer("compared")
    await orgKeyForWrite(organization, context)
    expect(record()).toMatchObject({ pin: pins[0], confirmed: "compared", doubted: [pins[1]] })
  })

  it("refuses to save without comparing when the doubt can't be stored (CodeRabbit round 2)", async () => {
    const { context, organization, storage, answer, asked } = await setup({ verified: 0, failed: 0 })
    const store = createTrustStore(() => quotaStorage(storage))
    const settled: WriteSettlement[] = []
    answer("not-compared")
    await expect(
      quietlyAsync(() => orgKeyForWrite(organization, { ...context, store, settled: (result) => settled.push(result) }))
    ).rejects.toBeInstanceOf(DoubtNotStoredError)
    expect(asked).toHaveLength(1)
    expect(settled).toEqual([])
    // Comparing needs no stored mark to be safe: at worst the next write asks again.
    answer("compared")
    await expect(quietlyAsync(() => orgKeyForWrite(organization, { ...context, store }))).resolves.toBeTruthy()
  })

  it("records a comparison even when another tab allowed the write meanwhile (CodeRabbit round 2)", async () => {
    const { userKey, realKey, store, namespace, context, organization, record } = await setup()
    const pin = nodePin(userKey, ORG, realKey)
    const racing = {
      ...context,
      confirm: async () => {
        // Another tab saved without comparing while this one compared the phrase.
        store.save(namespace, { orgs: { [ORG]: { ...emptyRecord(), pin, confirmed: "not-compared" } } })
        return "compared" as const
      },
    }
    await orgKeyForWrite(organization, racing)
    expect(record()?.confirmed).toBe("compared")
  })

  it("tells the UI what the records say once the write is allowed, not what the user asked (CodeRabbit round 2)", async () => {
    const { userKey, realKey, store, namespace, context, organization, answer } = await setup({
      verified: 0,
      failed: 0,
    })
    const pin = nodePin(userKey, ORG, realKey)
    const settled: WriteSettlement[] = []
    const watched = { ...context, settled: (result: WriteSettlement) => settled.push(result) }
    // Pinned on reading when the question was asked, so it showed no warning; the pin is gone by the answer (another
    // tab trusted the key and then storage was cleared, say), and nothing vouches for the key now.
    store.save(namespace, { orgs: { [ORG]: { ...emptyRecord(), pin } } })
    answer("not-compared")
    const asking = { ...watched, confirm: async () => (store.save(namespace, { orgs: {} }), "not-compared" as const) }
    await orgKeyForWrite(organization, asking)
    // Only this write went ahead: nothing confirmed, the next write asks again.
    expect(settled).toEqual([{ organizationId: ORG, confirmed: null }])
    answer("compared")
    await orgKeyForWrite(organization, watched)
    expect(settled.at(-1)).toEqual({ organizationId: ORG, confirmed: "compared" })
    // Allowed without a question: nothing to tell.
    await orgKeyForWrite(organization, watched)
    expect(settled).toHaveLength(2)
  })

  it("refuses a look-alike approval when the organization is renamed while the name is decrypted (F-5: M19b)", async () => {
    const { store, namespace, context, record, seal } = await setup()
    store.save(namespace, {
      orgs: { [ORG]: { ...emptyRecord(), name: await seal("PoliNetwork"), lookalike: true, seen: "new" } },
    })
    const renamed = await seal("PoIiNetwork")
    let loads = 0
    const racing = {
      ...context,
      store: {
        ...store,
        load: (ns: string) => {
          // The first read gives the name the review is checked against; a sync stores a rename before the write.
          if (++loads === 2) store.save(ns, { orgs: { [ORG]: { ...store.load(ns)!.orgs[ORG]!, name: renamed } } })
          return store.load(ns)
        },
      },
    }
    await expect(clearLookalike(ORG, "PoliNetwork", racing)).rejects.toBeInstanceOf(StaleReviewError)
    expect(record()).toMatchObject({ lookalike: true, name: renamed })
  })

  it("acknowledges notices: new becomes known, gone becomes left", async () => {
    const { store, namespace, context } = await setup()
    store.save(namespace, {
      orgs: { [ORG]: { ...emptyRecord(), seen: "new" }, [OTHER]: { ...emptyRecord(), seen: "gone" } },
    })
    await acknowledgeOrganizations([ORG, OTHER, "unknown"], context)
    expect(store.load(namespace)?.orgs[ORG]?.seen).toBe("known")
    expect(store.load(namespace)?.orgs[OTHER]?.seen).toBe("left")
  })

  it("refuses keys that aren't 64 bytes, and sessions without a pin key", async () => {
    const { context, organization, serve } = await setup()
    serve(node.randomBytes(32))
    await expect(orgKeyForWrite(organization, context)).rejects.toThrow(/64-byte/)
    await expect(trustOrgKey(organization, context)).rejects.toThrow(/64-byte/)
    serve(node.randomBytes(64))
    await expect(orgKeyForWrite(organization, { ...context, pinKey: null })).rejects.toThrow(/can't verify/)
  })
})

describe("comparing the fingerprint phrase", () => {
  async function setup(evidence = { verified: 2, failed: 0 }) {
    const realKey = node.randomBytes(64)
    const store = createTrustStore(() => undefined)
    let served: Buffer = realKey
    const pinKey = await derivePinKey(bytes(node.randomBytes(64)))
    const asked: string[] = []
    const context = {
      pinKey,
      unwrap: async () => bytes(served),
      store,
      confirm: async (request: WriteConfirmationRequest) => {
        asked.push(request.organizationId)
        return "not-compared" as const
      },
    }
    const organization = { id: ORG, name: "PoliNetwork", encryptedKey: "4.unused", evidence }
    const namespace = await trustNamespace(pinKey)
    return {
      context,
      organization,
      asked,
      record: () => store.load(namespace)?.orgs[ORG],
      serve: (key: Buffer) => (served = key),
    }
  }

  it("confirms writing with the compared key, and a trusted key change clears the mark", async () => {
    const { context, organization, asked, record, serve } = await setup()
    const shown = await orgKeyFingerprint(organization, context)
    expect(shown.words).toHaveLength(6)
    await markOrgKeyCompared(organization, context, shown.pin)
    expect(record()).toMatchObject({ pin: shown.pin, confirmed: "compared" })
    // Compared beforehand: the first write doesn't need to ask.
    await expect(orgKeyForWrite(organization, context)).resolves.toBeTruthy()
    expect(asked).toEqual([])

    serve(node.randomBytes(64))
    const changed = await orgKeyFingerprint(organization, context)
    expect(changed.words).not.toEqual(shown.words)
    // A changed key is never trusted by a comparison: the review does that.
    await expect(markOrgKeyCompared(organization, context, changed.pin)).rejects.toBeInstanceOf(OrgKeyChangedError)
    await trustOrgKey(organization, context)
    expect(record()).toMatchObject({ pin: changed.pin, confirmed: null })
  })

  it("pins an unverified key the user compared, and refuses a mark for a key no longer served", async () => {
    const { context, organization, record, serve } = await setup({ verified: 0, failed: 0 })
    const shown = await orgKeyFingerprint(organization, context)
    serve(node.randomBytes(64))
    await expect(markOrgKeyCompared(organization, context, shown.pin)).rejects.toThrow(
      /changed while you were comparing/
    )
    expect(record()).toBeUndefined()

    const current = await orgKeyFingerprint(organization, context)
    await markOrgKeyCompared(organization, context, current.pin)
    expect(record()).toMatchObject({ pin: current.pin, confirmed: "compared" })
  })
})

describe("observeOrganizations", () => {
  async function keys() {
    const raw = node.randomBytes(64)
    return {
      raw,
      pinKey: await derivePinKey(bytes(raw)),
      userKey: (await importSymmetricKey(bytes(raw))) as SymmetricKey,
    }
  }

  it("keeps names encrypted under the user key, and survives a new user id from the server", async () => {
    const account = await keys()
    const storage = mapStorage()
    const store = createTrustStore(() => storage)
    const evidence = { verified: 1, failed: 0 }
    const current = [{ id: ORG, name: "PoliNetwork", pin: "p", evidence }]
    await observeOrganizations(store, account, "user", current)
    const stored = storage.data.get(`org-trust:${nodeNamespace(account.raw)}`)!
    expect(stored).not.toContain("PoliNetwork")
    expect(JSON.parse(stored).orgs[ORG].name).toMatch(/^2\./)

    // The server renames the account: nothing is new, nothing is gone.
    const again = await observeOrganizations(store, account, "renamed-user", [
      ...current,
      { id: OTHER, name: "PoliNetwork", pin: "q", evidence },
    ])
    expect(again.organizations.get(ORG)).toMatchObject({ isNew: false, lookalike: false })
    expect(again.organizations.get(OTHER)).toMatchObject({ isNew: true, lookalike: true })

    // Another account on the same device has records of its own.
    const other = await keys()
    const theirs = await observeOrganizations(store, other, "user", current)
    expect(theirs.organizations.get(ORG)?.isNew).toBe(false)
    expect(storage.data.size).toBe(2)
  })

  it("announces a rename across syncs until the user acknowledges it", async () => {
    const account = await keys()
    const storage = mapStorage()
    const store = createTrustStore(() => storage)
    const evidence = { verified: 1, failed: 0 }
    await observeOrganizations(store, account, "user", [{ id: ORG, name: "PoliNetwork", pin: "p", evidence }])
    const current = [{ id: ORG, name: "PoliNetwork APS", pin: "p", evidence }]
    for (let sync = 0; sync < 2; sync++) {
      const result = await observeOrganizations(store, account, "user", current)
      expect(result.organizations.get(ORG)).toMatchObject({ renamedFrom: "PoliNetwork", lookalike: false })
    }
    const stored = storage.data.get(`org-trust:${nodeNamespace(account.raw)}`)!
    expect(stored).not.toContain("PoliNetwork")
    expect(JSON.parse(stored).orgs[ORG].renamedFrom).toMatch(/^2\./)
    await acknowledgeOrganizations([ORG], { pinKey: account.pinKey, unwrap: async () => bytes(account.raw), store })
    const acknowledged = await observeOrganizations(store, account, "user", current)
    expect(acknowledged.organizations.get(ORG)?.renamedFrom).toBeNull()
  })

  // CR-9: every unlock pins the account's user id into the book before the first sync, so a migration that ran only
  // into an empty namespace never ran for an upgrading user, and their pins and comparisons were silently dropped.
  it("keeps an upgrading user's pins and comparisons: unlock, then sync", async () => {
    const account = await keys()
    const orgKey = node.randomBytes(64)
    const otherKey = node.randomBytes(64)
    // Where `main` keeps pins: org-key-pin:<user id>:<organization id>, the pin alone or with its comparison.
    const storage = mapStorage(
      new Map([
        [`org-key-pin:user-1:${ORG}`, JSON.stringify({ pin: nodePin(account.raw, ORG, orgKey), compared: true })],
        [`org-key-pin:user-1:${OTHER}`, nodePin(account.raw, OTHER, otherKey)],
      ])
    )
    const store = createTrustStore(() => storage)
    await pinAccountId(account.pinKey, "user-1", "first-unlock", store)
    const evidence = { verified: 0, failed: 0 }
    const result = await observeOrganizations(store, account, "user-1", [
      { id: ORG, name: "PoliNetwork", pin: await orgKeyPin(account.pinKey, ORG, bytes(orgKey)), evidence },
      { id: OTHER, name: "Board", pin: await orgKeyPin(account.pinKey, OTHER, bytes(otherKey)), evidence },
    ])
    expect(result.organizations.get(ORG)).toMatchObject({ trust: { status: "trusted" }, confirmed: "compared" })
    expect(result.organizations.get(OTHER)).toMatchObject({ trust: { status: "trusted" }, confirmed: null })
    expect([...storage.data.keys()]).toEqual([`org-trust:${nodeNamespace(account.raw)}`])
    const book = store.load(nodeNamespace(account.raw))!
    expect(book.account?.origin).toBe("first-unlock")
    expect(book.legacyMigrated).toBe(true)
  })

  it("blocks a key the server swapped at the upgrade as changed, not a first sighting", async () => {
    const account = await keys()
    const orgKey = node.randomBytes(64)
    const storage = mapStorage(new Map([[`org-key-pin:user-1:${ORG}`, nodePin(account.raw, ORG, orgKey)]]))
    const store = createTrustStore(() => storage)
    await pinAccountId(account.pinKey, "user-1", "first-unlock", store)
    const forged = node.randomBytes(64)
    const result = await observeOrganizations(store, account, "user-1", [
      {
        id: ORG,
        name: "PoliNetwork",
        pin: await orgKeyPin(account.pinKey, ORG, bytes(forged)),
        // The server serves data under its own key: a first sighting would pin it on reading.
        evidence: { verified: 3, failed: 0 },
      },
    ])
    expect(result.organizations.get(ORG)?.trust).toEqual({ status: "changed" })
  })

  // Review 3, F-1 (case C of its PoC): the deployed client left a bare pin under the real user id; the first sync
  // after the upgrade names another user id, with a swapped key and data the server encrypted under it.
  it("blocks a key swapped at the upgrade even when the server names another user id", async () => {
    const account = await keys()
    const orgKey = node.randomBytes(64)
    const storage = mapStorage(new Map([[`org-key-pin:${REAL}:${ORG}`, nodePin(account.raw, ORG, orgKey)]]))
    const store = createTrustStore(() => storage)
    await pinAccountId(account.pinKey, REAL, "first-unlock", store)
    const forged = node.randomBytes(64)
    const pin = await orgKeyPin(account.pinKey, ORG, bytes(forged))
    const evidence = { verified: 3, failed: 0 }
    const sync = async (userId: string) => {
      const result = await observeOrganizations(store, account, userId, [
        { id: ORG, name: "PoliNetwork", pin, evidence },
      ])
      const record = store.load(nodeNamespace(account.raw))?.orgs[ORG]
      return { trust: result.organizations.get(ORG)?.trust.status, gate: writeGate(record, pin, evidence).kind }
    }
    expect(await sync("dddddddd-dddd-4ddd-8ddd-dddddddddddd")).toEqual({ trust: "changed", gate: "changed" })
    // Not settled by the lie: the old record stays until the real id's sync moves it and marks the book.
    expect(storage.data.has(`org-key-pin:${REAL}:${ORG}`)).toBe(true)
    expect(store.load(nodeNamespace(account.raw))?.legacyMigrated).toBeUndefined()
    expect(await sync(REAL)).toEqual({ trust: "changed", gate: "changed" })
    expect(store.load(nodeNamespace(account.raw))?.legacyMigrated).toBe(true)
    expect([...storage.data.keys()]).toEqual([`org-trust:${nodeNamespace(account.raw)}`])
  })

  // CodeRabbit round 2: a remembered name the bounded retry never opened could be the one a newcomer imitates.
  it("blocks writes to an organization whose name it couldn't check against every remembered one, until a sync can", async () => {
    const account = await keys()
    const storage = mapStorage()
    const store = createTrustStore(() => storage)
    const key = `org-trust:${nodeNamespace(account.raw)}`
    const evidence = { verified: 1, failed: 0 }
    await observeOrganizations(store, account, "user", [{ id: ORG, name: "PoliNetwork", pin: "p", evidence }])
    // Another tab keeps rewriting the book while this one decrypts: each read holds a name not opened yet, here
    // the known organization's own, sealed afresh.
    const busy: typeof store = {
      ...store,
      load: (namespace) => {
        const book = store.load(namespace)
        if (book?.orgs[ORG]) {
          const sealed = encryptString("PoliNetwork", account.userKey)
          void sealed.then((name) => {
            const next = store.load(namespace)!
            next.orgs[ORG]!.name = name
            storage.data.set(key, serializeBook(next))
          })
        }
        return book
      },
    }
    // The known organization left the sync (only the device remembers its name); a newcomer takes that name.
    const newcomer = { id: OTHER, name: "PoliNetwork", pin: "q", evidence }
    // The newcomer imitates a name this read couldn't open: undecided, so not stored, and blocked.
    const result = await quietlyAsync(() => observeOrganizations(busy, account, "user", [newcomer]))
    expect(result.organizations.get(OTHER)?.lookalike).toBe(false)
    const record = store.load(nodeNamespace(account.raw))?.orgs[OTHER]
    expect(record).toMatchObject({ unresolved: true, name: null })
    expect(writeGate(record, "q", evidence)).toEqual({ kind: "unresolved" })
    // A full read decides: the newcomer is a look-alike, and stays blocked until reviewed.
    const next = await observeOrganizations(store, account, "user", [newcomer])
    expect(next.organizations.get(OTHER)?.lookalike).toBe(true)
    const decided = store.load(nodeNamespace(account.raw))?.orgs[OTHER]
    expect(decided?.unresolved).toBeUndefined()
    expect(writeGate(decided, "q", evidence)).toEqual({ kind: "lookalike" })
  })

  it("takes the stored names from the read it writes back, never from an earlier one", async () => {
    const account = await keys()
    const storage = mapStorage()
    const store = createTrustStore(() => storage)
    const evidence = { verified: 1, failed: 0 }
    const key = `org-trust:${nodeNamespace(account.raw)}`
    const record = (name: string) => ({ ...emptyRecord(), pin: "p", name })
    storage.data.set(key, serializeBook({ orgs: { [ORG]: record(await encryptString("Old name", account.userKey)) } }))
    // Another tab records the rename (and its acknowledgement) while this one decrypts the names it read.
    const renamed = serializeBook({
      orgs: { [ORG]: record(await encryptString("Board", account.userKey)) },
      legacyMigrated: true,
    })
    let loads = 0
    const racing: typeof store = {
      ...store,
      load: (namespace) => {
        const book = store.load(namespace)
        // The first read is the old layout's migration; the second is the one whose names are decrypted.
        if (++loads === 2) storage.data.set(key, renamed)
        return book
      },
    }
    const result = await observeOrganizations(racing, account, "user", [{ id: ORG, name: "Board", pin: "p", evidence }])
    expect(result.organizations.get(ORG)).toMatchObject({ renamedFrom: null, lookalike: false })
  })

  it("names a departed organization from its stored name", async () => {
    const account = await keys()
    const storage = mapStorage()
    const store = createTrustStore(() => storage)
    const evidence = { verified: 1, failed: 0 }
    await observeOrganizations(store, account, "user", [
      { id: ORG, name: "PoliNetwork", pin: "p", evidence },
      { id: OTHER, name: "Board", pin: "q", evidence },
    ])
    const result = await observeOrganizations(store, account, "user", [
      { id: ORG, name: "PoliNetwork", pin: "p", evidence },
    ])
    expect(result.departed).toEqual([{ id: OTHER, name: "Board" }])
  })
})
