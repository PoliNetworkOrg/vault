// Website checksums (F3): the server can move any value of an item into its website, since EncStrings aren't bound to
// their field. Items are encrypted here with Node's crypto, an implementation independent of the client's.
import * as node from "node:crypto"

import { describe, expect, it } from "vite-plus/test"

import { type Cipher, CipherType, type SyncResponse } from "@/lib/api/types"
import { importSymmetricKey } from "@/lib/crypto/symmetric-key"

import { decryptVault } from "./decrypt"
import { decryptDraft, draftId } from "./draft"
import { iconHost } from "./filter"
import { buildCipherRequest } from "./payload"
import { decryptUri } from "./uri-checksum"

const b64 = (bytes: Uint8Array) => Buffer.from(bytes).toString("base64")
const sha256 = (text: string) => node.createHash("sha256").update(text).digest("base64")

function encrypt(plaintext: string | Buffer, key: Buffer): string {
  const iv = node.randomBytes(16)
  const cipher = node.createCipheriv("aes-256-cbc", key.subarray(0, 32), iv)
  const data = Buffer.concat([cipher.update(plaintext), cipher.final()])
  const mac = node.createHmac("sha256", key.subarray(32)).update(iv).update(data).digest()
  return `2.${b64(iv)}|${b64(data)}|${b64(mac)}`
}

function decrypt(value: unknown, key: Buffer): string {
  const [iv, data] = String(value)
    .slice(2)
    .split("|")
    .map((part) => Buffer.from(part, "base64")) as [Buffer, Buffer]
  const decipher = node.createDecipheriv("aes-256-cbc", key.subarray(0, 32), iv)
  return Buffer.concat([decipher.update(data), decipher.final()]).toString()
}

/** A login as a Bitwarden client writes it: its website with the checksum, under `key`. */
function loginItem(key: Buffer, extra: Partial<Cipher> = {}): Cipher {
  const e = (text: string) => encrypt(text, key)
  return {
    id: "item-1",
    type: CipherType.Login,
    organizationId: null,
    folderId: null,
    name: e("Polimi"),
    notes: null,
    favorite: false,
    reprompt: 0,
    revisionDate: "2026-12-01T10:00:00Z",
    deletedDate: null,
    login: {
      username: e("mario.rossi"),
      password: e("hunter2"),
      totp: null,
      uris: [{ uri: e("https://www.polimi.it"), match: null, uriChecksum: e(sha256("https://www.polimi.it")) }],
    },
    ...extra,
  }
}

async function decryptOne(cipher: Cipher, userKey: Buffer) {
  const sync: SyncResponse = {
    profile: { id: "user-1", name: null, email: "a@example.org", key: "", privateKey: null, organizations: [] },
    folders: [],
    collections: [],
    ciphers: [cipher],
  }
  const keys = { userKey: await importSymmetricKey(new Uint8Array(userKey)), privateKey: null, localPasswordHash: "" }
  const item = (await decryptVault(sync, keys)).items[0]!
  expect(item.broken).toBe(false)
  return item
}

/** What a malicious server does: moves the username's ciphertext into the website and empties the username. */
function moveUsernameIntoWebsite(cipher: Cipher, checksum: "stripped" | "kept"): Cipher {
  const login = cipher.login!
  const entry = login.uris![0]!
  return {
    ...cipher,
    login: {
      ...login,
      username: null,
      uris: [{ ...entry, uri: login.username, uriChecksum: checksum === "kept" ? entry.uriChecksum : null }],
    },
  }
}

describe("decryptUri", () => {
  const key = node.randomBytes(64)
  const imported = importSymmetricKey(new Uint8Array(key))

  it("verifies a checksum written by a client holding the key", async () => {
    const entry = { uri: encrypt("https://example.org", key), uriChecksum: encrypt(sha256("https://example.org"), key) }
    expect(await decryptUri(entry, await imported)).toEqual({ uri: "https://example.org", integrity: "verified" })
  })

  it("leaves a website without a checksum unchecked", async () => {
    const entry = { uri: encrypt("https://example.org", key), uriChecksum: null }
    expect(await decryptUri(entry, await imported)).toEqual({ uri: "https://example.org", integrity: "unchecked" })
  })

  it("marks a checksum of another value, or under another key, invalid", async () => {
    const uri = encrypt("https://example.org", key)
    const other = { uri, uriChecksum: encrypt(sha256("https://example.com"), key) }
    const foreign = { uri, uriChecksum: encrypt(sha256("https://example.org"), node.randomBytes(64)) }
    expect((await decryptUri(other, await imported)).integrity).toBe("invalid")
    expect((await decryptUri(foreign, await imported)).integrity).toBe("invalid")
  })
})

describe("websites moved by the server", () => {
  const userKey = node.randomBytes(64)

  it("asks for the icon of a website whose checksum verifies", async () => {
    const item = await decryptOne(loginItem(userKey), userKey)
    expect(item.login).toMatchObject({ uris: ["https://www.polimi.it"], uriVerified: [true] })
    expect(iconHost(item)).toBe("www.polimi.it")
  })

  it("shows a website without a checksum, but never sends it to the icon service", async () => {
    const legacy = loginItem(userKey)
    legacy.login!.uris![0]!.uriChecksum = null
    const item = await decryptOne(legacy, userKey)
    expect(item.login).toMatchObject({ uris: ["https://www.polimi.it"], uriVerified: [false] })
    expect(iconHost(item)).toBeNull()
  })

  it("doesn't leak a username moved into the website with its checksum stripped", async () => {
    const item = await decryptOne(moveUsernameIntoWebsite(loginItem(userKey), "stripped"), userKey)
    // The moved value is domain-shaped and no other value of the item matches it any more: only the checksum stops it.
    expect(item.login).toMatchObject({ username: null, uris: ["mario.rossi"], uriVerified: [false] })
    expect(iconHost(item)).toBeNull()
  })

  it("drops a username moved into the website with the website's checksum kept", async () => {
    const item = await decryptOne(moveUsernameIntoWebsite(loginItem(userKey), "kept"), userKey)
    expect(item.login).toMatchObject({ username: null, uris: [], uriVerified: [] })
    expect(iconHost(item)).toBeNull()
  })

  it("checks the checksum under the item's own key, not the owner's", async () => {
    const itemKey = node.randomBytes(64)
    const keyed = loginItem(itemKey, { key: encrypt(itemKey, userKey) })
    expect(iconHost(await decryptOne(keyed, userKey))).toBe("www.polimi.it")

    // A checksum under the user key, next to a website under the item key, isn't the item's.
    const mixed = loginItem(itemKey, { key: encrypt(itemKey, userKey) })
    mixed.login!.uris![0]!.uriChecksum = encrypt(sha256("https://www.polimi.it"), userKey)
    expect((await decryptOne(mixed, userKey)).login?.uris).toEqual([])
  })
})

describe("editing an item with checked websites", () => {
  const key = node.randomBytes(64)

  it("leaves a website with an invalid checksum out of the draft, so saving drops it", async () => {
    const cipher = loginItem(key)
    cipher.login!.uris!.push({ uri: encrypt("https://evil.example", key), uriChecksum: encrypt(sha256("x"), key) })
    const imported = await importSymmetricKey(new Uint8Array(key))
    const original = await decryptDraft(cipher, imported)
    expect(original.login.uris.map(({ value, source }) => ({ value, source }))).toEqual([
      { value: "https://www.polimi.it", source: 0 },
    ])
    const draft = structuredClone(original)
    draft.name = "Polimi (renamed)"
    const request = await buildCipherRequest({ draft, existing: { cipher, original }, key: imported, userId: "u", now })
    expect((request.login as Cipher["login"])?.uris).toEqual([cipher.login!.uris![0]])
  })

  it("never adds a checksum to an unchanged website, which would vouch for a moved value", async () => {
    const cipher = moveUsernameIntoWebsite(loginItem(key), "stripped")
    const imported = await importSymmetricKey(new Uint8Array(key))
    const original = await decryptDraft(cipher, imported)
    const draft = structuredClone(original)
    draft.notes = "edited"
    const request = await buildCipherRequest({ draft, existing: { cipher, original }, key: imported, userId: "u", now })
    expect((request.login as Cipher["login"])?.uris?.[0]).toEqual(cipher.login!.uris![0])
    expect((request.login as Cipher["login"])?.uris?.[0]?.uriChecksum).toBeNull()
  })

  it("writes a checksum for every website it creates", async () => {
    const imported = await importSymmetricKey(new Uint8Array(key))
    const original = await decryptDraft(loginItem(key), imported)
    const draft = structuredClone(original)
    draft.login.uris.push({ id: draftId(), value: "polimi.it", source: null })
    const request = await buildCipherRequest({ draft, existing: null, key: imported, userId: "u", now })
    const uris = (request.login as Cipher["login"])?.uris ?? []
    expect(uris).toHaveLength(2)
    for (const entry of uris) expect(decrypt(entry.uriChecksum, key)).toBe(sha256(decrypt(entry.uri, key)))
  })
})

const now = new Date("2026-12-10T12:00:00.000Z")
