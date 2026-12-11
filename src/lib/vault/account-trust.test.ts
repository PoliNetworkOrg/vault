// The account's user id pinned on this device (A-02): the fingerprint phrase is shown only while the server keeps
// naming the account by the id this device first saw with its keys. HMACs checked against Node's crypto.
import * as node from "node:crypto"

import { describe, expect, it } from "vite-plus/test"

import { importSymmetricKey } from "@/lib/crypto/symmetric-key"

import { accountIdPin, checkAccountId, itemKeySupportSeen, pinAccountId, rememberItemKeySupport } from "./account-trust"
import { derivePinKey, observeOrganizations } from "./org-trust"
import { createTrustStore, parseBook, serializeBook, trustNamespace } from "./org-trust-store"

const INFO = "PoliNetwork Vault organization key pin v1"
const SUB = "5b2a8f3c-1111-4a4a-9b9b-000000000001"

function memoryStorage(): Storage {
  const data = new Map<string, string>()
  return {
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

async function setup() {
  const userKey = node.randomBytes(64)
  const pinKey = await derivePinKey(new Uint8Array(userKey))
  const storage = memoryStorage()
  return { userKey, pinKey, store: createTrustStore(() => storage) }
}

describe("the account's user id pin", () => {
  it("is HMAC-SHA256 under the pin key of a label and the id, as Node computes it", async () => {
    const { userKey, pinKey } = await setup()
    const nodePinKey = Buffer.from(node.hkdfSync("sha256", userKey, Buffer.alloc(0), INFO, 32))
    const expected = node
      .createHmac("sha256", nodePinKey)
      .update(`pnvault account user id v1\u0000${SUB}`, "utf8")
      .digest("base64")
    expect(await accountIdPin(pinKey, SUB)).toBe(expected)
  })

  it("vouches for the id pinned at set-password, and for nothing else", async () => {
    const { pinKey, store } = await setup()
    expect(await checkAccountId(pinKey, SUB, store)).toEqual({ status: "unknown" })
    await pinAccountId(pinKey, SUB, "set-password", store)
    expect(await checkAccountId(pinKey, SUB, store)).toEqual({ status: "pinned", origin: "set-password" })
    // A server that serves another `sub` later, to make the phrase match a key of its own.
    expect(await checkAccountId(pinKey, "5b2a8f3c-1111-4a4a-9b9b-00000000beef", store)).toEqual({ status: "changed" })
    expect(await checkAccountId(pinKey, null, store)).toEqual({ status: "unknown" })
    expect(await checkAccountId(null, SUB, store)).toEqual({ status: "unknown" })
  })

  it("keeps the first sighting: a later unlock under another id doesn't move the pin", async () => {
    const { pinKey, store } = await setup()
    await pinAccountId(pinKey, SUB, "first-unlock", store)
    await pinAccountId(pinKey, "chosen-by-the-server", "first-unlock", store)
    await pinAccountId(pinKey, "chosen-by-the-server", "set-password", store)
    expect(await checkAccountId(pinKey, SUB, store)).toEqual({ status: "pinned", origin: "first-unlock" })
    expect(await checkAccountId(pinKey, "chosen-by-the-server", store)).toEqual({ status: "changed" })
  })

  it("is not vouched for under another account's pin key, or after a forged record", async () => {
    const { pinKey, store } = await setup()
    await pinAccountId(pinKey, SUB, "set-password", store)
    const other = await derivePinKey(new Uint8Array(node.randomBytes(64)))
    expect(await checkAccountId(other, SUB, store)).toEqual({ status: "unknown" })
    // A storage writer without the user key can't compute the pin.
    const namespace = await trustNamespace(pinKey)
    store.save(namespace, { orgs: {}, account: { pin: "Zm9yZ2Vk", origin: "set-password" } })
    expect(await checkAccountId(pinKey, SUB, store)).toEqual({ status: "changed" })
  })

  it("survives the sync writing the organizations' records, and a round trip through storage", async () => {
    const { pinKey, store, userKey } = await setup()
    await pinAccountId(pinKey, SUB, "set-password", store)
    await observeOrganizations(store, { pinKey, userKey: await importSymmetricKey(new Uint8Array(userKey)) }, SUB, [
      { id: "org-1", name: "PoliNetwork", pin: "pin", evidence: { verified: 1, failed: 0 } },
    ])
    expect(await checkAccountId(pinKey, SUB, store)).toEqual({ status: "pinned", origin: "set-password" })
    const book = store.load(await trustNamespace(pinKey))!
    expect(parseBook(serializeBook(book))).toEqual(book)
    // Damaged account records are dropped, never trusted.
    expect(parseBook(JSON.stringify({ orgs: {}, account: { pin: "x", origin: "trusted" } }))?.account).toBeUndefined()
  })
})

describe("a full storage quota", () => {
  /** localStorage that answers reads but refuses every write, as one over its quota does. */
  function fullStorage(): Storage {
    const storage = memoryStorage()
    return {
      get length() {
        return storage.length
      },
      key: (index: number) => storage.key(index),
      getItem: (key: string) => storage.getItem(key),
      setItem: () => {
        throw new DOMException("quota", "QuotaExceededError")
      },
      removeItem: (key: string) => storage.removeItem(key),
      clear: () => storage.clear(),
    }
  }

  const quietly = async <T>(run: () => Promise<T>): Promise<T> => {
    const errors = console.error
    console.error = () => undefined
    try {
      return await run()
    } finally {
      console.error = errors
    }
  }

  it("keeps the account pin and the item keys flag for this page, read from memory", async () => {
    const { pinKey } = await setup()
    const store = createTrustStore(fullStorage)
    const other = "5b2a8f3c-1111-4a4a-9b9b-00000000beef"
    await quietly(async () => {
      expect(store.save(await trustNamespace(pinKey), { orgs: {} })).toBe(false)
      await pinAccountId(pinKey, SUB, "set-password", store)
      await rememberItemKeySupport(pinKey, store)
      // A later unlock under another id finds the pin this page recorded, not the empty storage.
      await pinAccountId(pinKey, other, "first-unlock", store)
    })
    expect(await checkAccountId(pinKey, SUB, store)).toEqual({ status: "pinned", origin: "set-password" })
    expect(await checkAccountId(pinKey, other, store)).toEqual({ status: "changed" })
    expect(await itemKeySupportSeen(pinKey, store)).toBe(true)
  })
})
