// The organization-key guardrail: pins checked against Node's crypto (an independent HKDF and HMAC), and the
// decisions that block or allow writes.
import * as node from "node:crypto"

import { describe, expect, it } from "vite-plus/test"

import {
  OrgKeyChangedError,
  OrgKeyUnverifiedError,
  type PinStore,
  assessOrgKey,
  createPinStore,
  derivePinKey,
  markOrgKeyCompared,
  orgKeyFingerprint,
  orgKeyForWrite,
  orgKeyPin,
  parsePinRecord,
  trustOrgKey,
} from "./org-trust"

const INFO = "PoliNetwork Vault organization key pin v1"
const ORG = "6f1c0a4e-0000-4000-8000-000000000001"

/** The pin as Node computes it: HKDF-SHA256(userKey, salt = "", info) → HMAC-SHA256(pinKey, orgId ‖ orgKey). */
function nodePin(userKey: Buffer, organizationId: string, orgKey: Buffer): string {
  const pinKey = Buffer.from(node.hkdfSync("sha256", userKey, Buffer.alloc(0), INFO, 32))
  return node.createHmac("sha256", pinKey).update(organizationId, "utf8").update(orgKey).digest("base64")
}

const bytes = (buffer: Buffer) => new Uint8Array(buffer)

function memoryStore(): PinStore & { entries: Map<string, string> } {
  const entries = new Map<string, string>()
  return {
    entries,
    get: (userId, organizationId) => entries.get(`${userId}:${organizationId}`) ?? null,
    set: (userId, organizationId, pin) => void entries.set(`${userId}:${organizationId}`, pin),
    compared: (userId, organizationId, pin) => entries.get(`${userId}:${organizationId}:compared`) === pin,
    markCompared: (userId, organizationId, pin) => {
      if (entries.get(`${userId}:${organizationId}`) !== pin) return false
      entries.set(`${userId}:${organizationId}:compared`, pin)
      return true
    },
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
    expect(await orgKeyPin(pinKey, `${ORG.slice(0, -1)}2`, bytes(orgKey))).not.toBe(pin)
    expect(await orgKeyPin(pinKey, ORG, bytes(node.randomBytes(64)))).not.toBe(pin)
  })

  it("don't contain the key", async () => {
    const orgKey = node.randomBytes(64)
    const pin = await orgKeyPin(await derivePinKey(bytes(node.randomBytes(64))), ORG, bytes(orgKey))
    expect(Buffer.from(pin, "base64")).toHaveLength(32)
    expect(pin).not.toContain(orgKey.toString("base64").slice(0, 8))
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
  it("trusts a first sighting only when the organization's data verifies", () => {
    expect(assessOrgKey("a", null, some)).toEqual({ status: "trusted" })
    expect(assessOrgKey("a", null, { verified: 0, failed: 0 })).toEqual({ status: "unverified", reason: "no-data" })
    expect(assessOrgKey("a", null, { verified: 4, failed: 1 })).toEqual({ status: "unverified", reason: "failed" })
  })
  it("reports a key that couldn't be opened", () => {
    expect(assessOrgKey(null, "a", some)).toEqual({ status: "unavailable" })
  })
})

describe("orgKeyForWrite", () => {
  async function setup(evidence = { verified: 2, failed: 0 }) {
    const userKey = node.randomBytes(64)
    const realKey = node.randomBytes(64)
    const store = memoryStore()
    let served: Buffer = realKey
    const context = {
      userId: "user",
      pinKey: await derivePinKey(bytes(userKey)),
      unwrap: async () => bytes(served),
      store,
    }
    const organization = { id: ORG, name: "PoliNetwork", encryptedKey: "4.unused", evidence }
    const serve = (key: Buffer) => (served = key)
    return { userKey, realKey, store, context, organization, serve }
  }

  it("pins a first sighting whose data verifies, then keeps allowing the same key", async () => {
    const { userKey, realKey, store, context, organization } = await setup()
    await expect(orgKeyForWrite(organization, context)).resolves.toBeTruthy()
    expect(store.get("user", ORG)).toBe(nodePin(userKey, ORG, realKey))
    await expect(orgKeyForWrite(organization, context)).resolves.toBeTruthy()
  })

  it("blocks a swapped key, and allows it only after the user trusts it", async () => {
    const { userKey, store, context, organization, serve } = await setup()
    await orgKeyForWrite(organization, context)
    const swapped = node.randomBytes(64)
    serve(swapped)
    await expect(orgKeyForWrite(organization, context)).rejects.toBeInstanceOf(OrgKeyChangedError)
    // Even with data that "verifies": the server knows a key it minted and can encrypt data under it.
    await expect(orgKeyForWrite({ ...organization, evidence: { verified: 9, failed: 0 } }, context)).rejects.toThrow(
      OrgKeyChangedError
    )
    await trustOrgKey(organization, context)
    expect(store.get("user", ORG)).toBe(nodePin(userKey, ORG, swapped))
    await expect(orgKeyForWrite(organization, context)).resolves.toBeTruthy()
  })

  it("asks for a confirmation when nothing verifies the key, and pins it once confirmed", async () => {
    for (const evidence of [
      { verified: 0, failed: 0 },
      { verified: 2, failed: 1 },
    ]) {
      const { store, context, organization } = await setup(evidence)
      await expect(orgKeyForWrite(organization, context)).rejects.toBeInstanceOf(OrgKeyUnverifiedError)
      expect(store.get("user", ORG)).toBeNull()
      await trustOrgKey(organization, context)
      await expect(orgKeyForWrite(organization, context)).resolves.toBeTruthy()
    }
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
    const store = createPinStore(() => undefined)
    let served: Buffer = realKey
    const context = {
      userId: "user",
      pinKey: await derivePinKey(bytes(node.randomBytes(64))),
      unwrap: async () => bytes(served),
      store,
    }
    const organization = { id: ORG, name: "PoliNetwork", encryptedKey: "4.unused", evidence }
    return { store, context, organization, serve: (key: Buffer) => (served = key) }
  }

  it("marks the pinned key as compared, and a trusted key change clears the mark", async () => {
    const { store, context, organization, serve } = await setup()
    await orgKeyForWrite(organization, context)
    const shown = await orgKeyFingerprint(organization, context)
    expect(shown.words).toHaveLength(6)
    expect(store.compared("user", ORG, shown.pin)).toBe(false)
    await markOrgKeyCompared(organization, context, shown.pin)
    expect(store.compared("user", ORG, shown.pin)).toBe(true)
    // The mark doesn't change what writes may do.
    await expect(orgKeyForWrite(organization, context)).resolves.toBeTruthy()

    serve(node.randomBytes(64))
    const changed = await orgKeyFingerprint(organization, context)
    expect(changed.words).not.toEqual(shown.words)
    // A changed key is never trusted by a comparison: the review does that.
    await expect(markOrgKeyCompared(organization, context, changed.pin)).rejects.toBeInstanceOf(OrgKeyChangedError)
    await trustOrgKey(organization, context)
    expect(store.compared("user", ORG, changed.pin)).toBe(false)
  })

  it("pins an unverified key the user compared, and refuses a mark for a key no longer served", async () => {
    const { store, context, organization, serve } = await setup({ verified: 0, failed: 0 })
    const shown = await orgKeyFingerprint(organization, context)
    expect(store.get("user", ORG)).toBeNull()
    serve(node.randomBytes(64))
    await expect(markOrgKeyCompared(organization, context, shown.pin)).rejects.toThrow(
      /changed while you were comparing/
    )
    expect(store.get("user", ORG)).toBeNull()

    const current = await orgKeyFingerprint(organization, context)
    await markOrgKeyCompared(organization, context, current.pin)
    expect(store.get("user", ORG)).toBe(current.pin)
    expect(store.compared("user", ORG, current.pin)).toBe(true)
    await expect(orgKeyForWrite(organization, context)).resolves.toBeTruthy()
  })

  it("reads records written before the mark existed, and ignores damaged ones", () => {
    expect(parsePinRecord("cGlu")).toEqual({ pin: "cGlu", compared: false })
    expect(parsePinRecord('{"pin":"cGlu","compared":true}')).toEqual({ pin: "cGlu", compared: true })
    expect(parsePinRecord('{"pin":"cGlu"}')).toEqual({ pin: "cGlu", compared: false })
    const errors = console.error
    console.error = () => undefined
    try {
      expect(parsePinRecord("{broken")).toBeNull()
    } finally {
      console.error = errors
    }
    expect(parsePinRecord('{"compared":true}')).toBeNull()
    expect(parsePinRecord(null)).toBeNull()
  })
})

describe("createPinStore", () => {
  it("keeps pins in storage, per account and organization", () => {
    const data = new Map<string, string>()
    const storage = {
      getItem: (key: string) => data.get(key) ?? null,
      setItem: (key: string, value: string) => void data.set(key, value),
    } as Storage
    const store = createPinStore(() => storage)
    store.set("user", ORG, "pin")
    expect(data.get(`org-key-pin:user:${ORG}`)).toBe("pin")
    expect(createPinStore(() => storage).get("user", ORG)).toBe("pin")
    expect(store.get("other", ORG)).toBeNull()

    // The comparison mark lives in the same record; a new pin starts without it.
    expect(store.markCompared("user", ORG, "other pin")).toBe(false)
    expect(store.markCompared("user", ORG, "pin")).toBe(true)
    expect(JSON.parse(data.get(`org-key-pin:user:${ORG}`)!)).toEqual({ pin: "pin", compared: true })
    expect(createPinStore(() => storage).compared("user", ORG, "pin")).toBe(true)
    expect(store.get("user", ORG)).toBe("pin")
    store.set("user", ORG, "new pin")
    expect(store.compared("user", ORG, "new pin")).toBe(false)
    expect(data.get(`org-key-pin:user:${ORG}`)).toBe("new pin")
  })

  it("falls back to memory when storage refuses", () => {
    const refusing = {
      getItem: () => {
        throw new Error("denied")
      },
      setItem: () => {
        throw new Error("denied")
      },
    } as unknown as Storage
    const errors = console.error
    console.error = () => undefined
    try {
      const store = createPinStore(() => refusing)
      store.set("user", ORG, "pin")
      expect(store.get("user", ORG)).toBe("pin")
    } finally {
      console.error = errors
    }
  })
})
