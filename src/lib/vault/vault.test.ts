import * as node from "node:crypto"

import { describe, expect, it } from "vite-plus/test"

import { type Cipher, CipherType, type SyncResponse } from "@/lib/api/types"
import { PrivateKey } from "@/lib/crypto/enc-string"
import { importSymmetricKey } from "@/lib/crypto/symmetric-key"

import { decryptVault } from "./decrypt"
import { filterCounts, matchesFilter, matchesQuery, parseFilter } from "./filter"
import { derivePinKey, orgKeyPin } from "./org-trust"
import { createTrustStore, trustNamespace } from "./org-trust-store"

const b64 = (bytes: Uint8Array) => Buffer.from(bytes).toString("base64")

/** Encrypts like a Bitwarden client: AES-256-CBC, then HMAC-SHA256 over IV and ciphertext. */
function encrypt(plaintext: string | Buffer, key: Buffer): string {
  const iv = node.randomBytes(16)
  const cipher = node.createCipheriv("aes-256-cbc", key.subarray(0, 32), iv)
  const data = Buffer.concat([cipher.update(plaintext), cipher.final()])
  const mac = node.createHmac("sha256", key.subarray(32)).update(iv).update(data).digest()
  return `2.${b64(iv)}|${b64(data)}|${b64(mac)}`
}

function cipher(overrides: Partial<Cipher> & Pick<Cipher, "id" | "name">): Cipher {
  return {
    type: CipherType.Login,
    organizationId: null,
    folderId: null,
    notes: null,
    favorite: false,
    reprompt: 0,
    revisionDate: "2026-12-01T10:00:00Z",
    deletedDate: null,
    ...overrides,
  }
}

async function fixture() {
  const userKey = node.randomBytes(64)
  const orgKey = node.randomBytes(64)
  const itemKey = node.randomBytes(64)
  const { publicKey, privateKey } = node.generateKeyPairSync("rsa", { modulusLength: 2048 })
  const der = privateKey.export({ type: "pkcs8", format: "der" })

  const sync: SyncResponse = {
    profile: {
      id: "user",
      name: "Someone",
      email: "someone@example.org",
      key: "unused here",
      privateKey: encrypt(der, userKey),
      organizations: [
        {
          id: "org",
          name: "PoliNetwork",
          key: `4.${b64(node.publicEncrypt({ key: publicKey, oaepHash: "sha1" }, orgKey))}`,
        },
      ],
    },
    folders: [{ id: "folder", name: encrypt("Università", userKey) }],
    collections: [{ id: "collection", organizationId: "org", name: encrypt("Admins", orgKey) }],
    ciphers: [
      cipher({
        id: "personal",
        folderId: "folder",
        name: encrypt("Webmail", userKey),
        favorite: true,
        login: {
          username: encrypt("someone", userKey),
          password: encrypt("hunter2", userKey),
          totp: null,
          uris: [{ uri: encrypt("https://mail.example.org/login", userKey) }],
        },
        fields: [{ name: encrypt("PIN", userKey), value: encrypt("1234", userKey), type: 1 }],
      }),
      cipher({
        id: "shared",
        type: CipherType.SecureNote,
        organizationId: "org",
        collectionIds: ["collection"],
        key: encrypt(itemKey, orgKey),
        name: encrypt("Server notes", itemKey),
        notes: encrypt("Ask before rebooting", itemKey),
      }),
      cipher({ id: "broken", name: encrypt("Unreadable", node.randomBytes(64)) }),
      cipher({ id: "deleted", name: encrypt("Old", userKey), deletedDate: "2026-12-02T10:00:00Z" }),
    ],
  }

  const keys = {
    userKey: await importSymmetricKey(new Uint8Array(userKey)),
    privateKey: new PrivateKey(new Uint8Array(der)),
    localPasswordHash: "",
    pinKey: await derivePinKey(new Uint8Array(userKey)),
  }
  return { sync, keys, orgKey, publicKey }
}

/** A trust store over a Map, with a way to read the account's records. */
function memoryStore() {
  const data = new Map<string, string>()
  const storage = {
    get length() {
      return data.size
    },
    key: (index: number) => [...data.keys()][index] ?? null,
    getItem: (key: string) => data.get(key) ?? null,
    setItem: (key: string, value: string) => void data.set(key, value),
    removeItem: (key: string) => void data.delete(key),
  } as Storage
  const store = createTrustStore(() => storage)
  return {
    ...store,
    data,
    record: async (pinKey: CryptoKey, id = "org") => store.load(await trustNamespace(pinKey))?.orgs[id],
  }
}

describe("decryptVault", () => {
  it("opens personal items, organization items with their own key, folders and collections", async () => {
    const { sync, keys } = await fixture()
    const vault = await decryptVault(sync, keys)
    const byId = Object.fromEntries(vault.items.map((item) => [item.id, item]))

    expect(byId.personal).toMatchObject({
      name: "Webmail",
      favorite: true,
      broken: false,
      login: { username: "someone", password: "hunter2", uris: ["https://mail.example.org/login"] },
      fields: [{ name: "PIN", value: "1234", type: 1 }],
    })
    expect(byId.shared).toMatchObject({ name: "Server notes", notes: "Ask before rebooting", broken: false })
    expect(vault.folders).toEqual([{ id: "folder", name: "Università" }])
    expect(vault.collections).toEqual([
      { id: "collection", organizationId: "org", name: "Admins", readOnly: false, hidePasswords: false, manage: false },
    ])
    expect(vault.organizations).toMatchObject([{ id: "org", name: "PoliNetwork", role: null }])
    expect(vault.policies).toEqual([])
  })

  it("pins an organization key on first sight when its data verifies, and flags a changed key", async () => {
    const { sync, keys, orgKey, publicKey } = await fixture()
    const store = memoryStore()
    const first = await decryptVault(sync, keys, store)
    expect(first.organizations[0]).toMatchObject({
      trust: { status: "trusted" },
      evidence: { verified: 2, failed: 0 },
      // Pinned for reading; the first write still asks.
      confirmed: null,
      compared: false,
      isNew: false,
      lookalike: false,
    })
    const pin = await orgKeyPin(keys.pinKey, "org", new Uint8Array(orgKey))
    expect(await store.record(keys.pinKey)).toMatchObject({ pin, confirmed: null, seen: "known" })
    expect(first.departedOrganizations).toEqual([])

    // The server swaps in a key of its own, wrapped to the account's public key, with data it encrypted under it.
    const swapped = node.randomBytes(64)
    const tampered: SyncResponse = {
      ...sync,
      profile: {
        ...sync.profile,
        organizations: [
          {
            id: "org",
            name: "PoliNetwork",
            key: `4.${b64(node.publicEncrypt({ key: publicKey, oaepHash: "sha1" }, swapped))}`,
          },
        ],
      },
      collections: [{ id: "collection", organizationId: "org", name: encrypt("Admins", swapped) }],
      ciphers: [],
    }
    const namespace = await trustNamespace(keys.pinKey)
    const book = store.load(namespace)!
    store.save(namespace, { orgs: { org: { ...book.orgs.org!, confirmed: "compared" } } })
    expect((await decryptVault(sync, keys, store)).organizations[0]).toMatchObject({
      compared: true,
      confirmed: "compared",
    })

    const second = await decryptVault(tampered, keys, store)
    expect(second.organizations[0]?.trust).toEqual({ status: "changed" })
    // The comparison was of the pinned key, not of this one.
    expect(second.organizations[0]).toMatchObject({ compared: false, confirmed: null })
    expect(second.collections[0]?.name).toBe("Admins")
    // The pin is left as it was: only the user can trust the new key.
    expect((await store.record(keys.pinKey))?.pin).toBe(pin)
  })

  it("doesn't pin a first sighting whose data doesn't verify", async () => {
    const { sync, keys } = await fixture()
    const store = memoryStore()
    const unreadable = { ...sync, collections: [{ ...sync.collections[0]!, name: encrypt("x", node.randomBytes(64)) }] }
    const vault = await decryptVault({ ...unreadable, ciphers: [] }, keys, store)
    expect(vault.organizations[0]?.trust).toEqual({ status: "unverified", reason: "failed" })
    const empty = await decryptVault({ ...sync, collections: [], ciphers: [] }, keys, store)
    expect(empty.organizations[0]?.trust).toEqual({ status: "unverified", reason: "no-data" })
    expect((await store.record(keys.pinKey))?.pin).toBeNull()
  })

  it("keeps trust when the server changes the account's user id, and flags organizations that come and go", async () => {
    const { sync, keys } = await fixture()
    const store = memoryStore()
    await decryptVault(sync, keys, store)
    const namespace = await trustNamespace(keys.pinKey)
    const book = store.load(namespace)!
    store.save(namespace, { orgs: { org: { ...book.orgs.org!, confirmed: "compared" } } })

    const renamed = await decryptVault({ ...sync, profile: { ...sync.profile, id: "someone-else" } }, keys, store)
    expect(renamed.organizations[0]).toMatchObject({ trust: { status: "trusted" }, confirmed: "compared" })
    expect([...store.data.keys()]).toEqual([`org-trust:${namespace}`])

    // The real organization hidden, an impostor with its name (and a key of the server's) shown instead.
    const impostor = await decryptVault(
      {
        ...sync,
        profile: {
          ...sync.profile,
          organizations: [{ ...sync.profile.organizations[0]!, id: "impostor", name: "polinetwork" }],
        },
        collections: [],
        ciphers: sync.ciphers.filter((cipher) => !cipher.organizationId),
      },
      keys,
      store
    )
    expect(impostor.organizations[0]).toMatchObject({ id: "impostor", isNew: true, lookalike: true, confirmed: null })
    expect(impostor.departedOrganizations).toEqual([{ id: "org", name: "PoliNetwork" }])
  })

  it("marks an item it can't decrypt instead of failing the vault", async () => {
    const { sync, keys } = await fixture()
    const vault = await decryptVault(sync, keys)
    expect(vault.items.find((item) => item.id === "broken")).toMatchObject({ broken: true, login: null })
  })

  it("filters and searches", async () => {
    const { sync, keys } = await fixture()
    const { items } = await decryptVault(sync, keys)
    const ids = (filter: string, query = "") =>
      items
        .filter((item) => matchesFilter(item, parseFilter(filter)) && matchesQuery(item, query))
        .map((item) => item.id)
        .sort()

    expect(ids("all")).toEqual(["broken", "personal", "shared"])
    expect(ids("favorites")).toEqual(["personal"])
    expect(ids("trash")).toEqual(["deleted"])
    expect(ids("folder:folder")).toEqual(["personal"])
    expect(ids("folder:none")).toEqual(["broken"])
    expect(ids("collection:collection")).toEqual(["shared"])
    expect(ids("my-vault")).toEqual(["broken", "personal"])
    expect(ids("org:org")).toEqual(["shared"])
    expect(ids(`type:${CipherType.SecureNote}`)).toEqual(["shared"])
    expect(ids("all", "mail.example SOMEONE")).toEqual(["personal"])
    expect(ids("all", "nothing")).toEqual([])
    expect(parseFilter("type:99")).toBe("all")
  })

  it("counts each filter the way it filters", async () => {
    const { sync, keys } = await fixture()
    const { items } = await decryptVault(sync, keys)
    const counts = filterCounts(items)
    for (const filter of [
      "all",
      "favorites",
      "trash",
      "folder:folder",
      "folder:none",
      "collection:collection",
      "my-vault",
      "org:org",
    ]) {
      const parsed = parseFilter(filter)
      expect(counts.get(parsed) ?? 0).toBe(items.filter((item) => matchesFilter(item, parsed)).length)
    }
    expect(counts.get(`type:${CipherType.SecureNote}`)).toBe(1)
    expect(counts.get(`type:${CipherType.Card}`)).toBeUndefined()
  })
})
