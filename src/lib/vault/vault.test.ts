import * as node from "node:crypto"

import { describe, expect, it } from "vite-plus/test"

import { type Cipher, CipherType, type SyncResponse } from "@/lib/api/types"
import { PrivateKey } from "@/lib/crypto/enc-string"
import { importSymmetricKey } from "@/lib/crypto/symmetric-key"

import { decryptVault } from "./decrypt"
import { filterCounts, matchesFilter, matchesQuery, parseFilter } from "./filter"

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
  }
  return { sync, keys }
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
    expect(vault.collections).toEqual([{ id: "collection", organizationId: "org", name: "Admins" }])
    expect(vault.organizations).toEqual([{ id: "org", name: "PoliNetwork" }])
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
    expect(ids(`type:${CipherType.SecureNote}`)).toEqual(["shared"])
    expect(ids("all", "mail.example SOMEONE")).toEqual(["personal"])
    expect(ids("all", "nothing")).toEqual([])
    expect(parseFilter("type:99")).toBe("all")
  })

  it("counts each filter the way it filters", async () => {
    const { sync, keys } = await fixture()
    const { items } = await decryptVault(sync, keys)
    const counts = filterCounts(items)
    for (const filter of ["all", "favorites", "trash", "folder:folder", "folder:none", "collection:collection"]) {
      const parsed = parseFilter(filter)
      expect(counts.get(parsed) ?? 0).toBe(items.filter((item) => matchesFilter(item, parsed)).length)
    }
    expect(counts.get(`type:${CipherType.SecureNote}`)).toBe(1)
    expect(counts.get(`type:${CipherType.Card}`)).toBeUndefined()
  })
})
