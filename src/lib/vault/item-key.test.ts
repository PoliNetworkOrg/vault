// Item keys checked with Node's crypto, an implementation independent of the client's: the wrap, values under the
// key, a new item's request, and the version gate.
import * as node from "node:crypto"

import { afterEach, describe, expect, it, vi } from "vite-plus/test"

import { CipherType } from "@/lib/api/types"
import { decryptBytes, decryptString, encryptString } from "@/lib/crypto/enc-string"
import { importSymmetricKey } from "@/lib/crypto/symmetric-key"

import { emptyDraft } from "./draft"
import {
  ShareRefusedError,
  itemKeysEnabled,
  newItemKey,
  rekeyItem,
  resetItemKeySupport,
  serverStoresItemKeys,
} from "./item-key"
import { buildCipherRequest } from "./payload"

const b64 = (bytes: Uint8Array) => Buffer.from(bytes).toString("base64")

function nodeEncrypt(plaintext: string | Buffer, key: Buffer): string {
  const iv = node.randomBytes(16)
  const cipher = node.createCipheriv("aes-256-cbc", key.subarray(0, 32), iv)
  const data = Buffer.concat([cipher.update(plaintext), cipher.final()])
  const mac = node.createHmac("sha256", key.subarray(32)).update(iv).update(data).digest()
  return `2.${b64(iv)}|${b64(data)}|${b64(mac)}`
}

function nodeDecrypt(value: unknown, key: Buffer): Buffer {
  if (typeof value !== "string") throw new Error(`Not an EncString: ${String(value)}`)
  const match = /^2\.([^|]+)\|([^|]+)\|([^|]+)$/.exec(value)
  if (!match) throw new Error("Not a type 2 EncString")
  const [iv, data, mac] = match.slice(1).map((part) => Buffer.from(part!, "base64")) as [Buffer, Buffer, Buffer]
  expect(iv).toHaveLength(16)
  const expected = node.createHmac("sha256", key.subarray(32)).update(iv).update(data).digest()
  if (!node.timingSafeEqual(mac, expected)) throw new Error("MAC mismatch")
  const decipher = node.createDecipheriv("aes-256-cbc", key.subarray(0, 32), iv)
  return Buffer.concat([decipher.update(data), decipher.final()])
}

const ivOf = (value: string) => value.slice(2).split("|")[0]

describe("newItemKey", () => {
  it("is 64 random bytes, wrapped as a type 2 EncString with a fresh IV that Node opens", async () => {
    const ownerRaw = node.randomBytes(64)
    const owner = await importSymmetricKey(new Uint8Array(ownerRaw))
    const first = await newItemKey(owner)
    const second = await newItemKey(owner)
    expect(first.wrapped.startsWith("2.")).toBe(true)
    const raw = nodeDecrypt(first.wrapped, ownerRaw)
    expect(raw).toHaveLength(64)
    expect(raw.equals(nodeDecrypt(second.wrapped, ownerRaw))).toBe(false)
    expect(ivOf(first.wrapped)).not.toBe(ivOf(second.wrapped))
    // The client unwraps Node's view of it to the same key.
    expect(Buffer.from(await decryptBytes(first.wrapped, owner)).equals(raw)).toBe(true)

    // Values under the item key open with Node, and Node's values under it open in the client.
    const value = await encryptString("under the item key", first.key)
    expect(nodeDecrypt(value, raw).toString()).toBe("under the item key")
    expect(await decryptString(nodeEncrypt("from Node", raw), first.key)).toBe("from Node")
    // Not under the owner's key.
    expect(() => nodeDecrypt(value, ownerRaw)).toThrow(/MAC/)
  })

  it("refuses to wrap under a key without a MAC key", async () => {
    await expect(newItemKey(await importSymmetricKey(new Uint8Array(node.randomBytes(32))))).rejects.toThrow(/MAC/)
  })
})

describe("a new item with its own key", () => {
  it("encrypts every value under the item key and sends the key wrapped under the owner's", async () => {
    const ownerRaw = node.randomBytes(64)
    const itemKey = await newItemKey(await importSymmetricKey(new Uint8Array(ownerRaw)))
    const raw = nodeDecrypt(itemKey.wrapped, ownerRaw)
    const draft = emptyDraft(CipherType.Login)
    draft.name = "New"
    draft.notes = "Some notes"
    draft.login.username = "someone"
    draft.login.password = "secret"
    draft.login.uris[0]!.value = "https://new.example.org"
    draft.fields = [{ id: "f", source: null, name: "PIN", value: "1234", type: 1 }]
    const request = await buildCipherRequest({
      draft,
      existing: null,
      key: itemKey.key,
      wrappedItemKey: itemKey.wrapped,
      userId: "user-1",
      now: new Date(),
    })
    expect(request.key).toBe(itemKey.wrapped)
    const login = request.login as { username: string; password: string; uris: { uri: string; uriChecksum: string }[] }
    expect(nodeDecrypt(request.name, raw).toString()).toBe("New")
    expect(nodeDecrypt(request.notes, raw).toString()).toBe("Some notes")
    expect(nodeDecrypt(login.username, raw).toString()).toBe("someone")
    expect(nodeDecrypt(login.password, raw).toString()).toBe("secret")
    expect(nodeDecrypt(login.uris[0]!.uri, raw).toString()).toBe("https://new.example.org")
    expect(nodeDecrypt(login.uris[0]!.uriChecksum, raw).toString()).toBe(
      node.createHash("sha256").update("https://new.example.org").digest("base64")
    )
    const fields = request.fields as { name: string; value: string }[]
    expect(nodeDecrypt(fields[0]!.value, raw).toString()).toBe("1234")
    expect(() => nodeDecrypt(request.name, ownerRaw)).toThrow(/MAC/)
  })

  it("without a wrapped key, stays under the owner's key with no key field (older servers)", async () => {
    const owner = await importSymmetricKey(new Uint8Array(node.randomBytes(64)))
    const draft = { ...emptyDraft(CipherType.SecureNote), name: "Plain" }
    const request = await buildCipherRequest({ draft, existing: null, key: owner, userId: "u", now: new Date() })
    expect(request.key).toBeNull()
    expect(await decryptString(request.name, owner)).toBe("Plain")
  })
})

describe("rekeyItem", () => {
  it("moves every value to the new key and refuses what it can't open", async () => {
    const fromRaw = node.randomBytes(64)
    const from = await importSymmetricKey(new Uint8Array(fromRaw))
    const owner = await importSymmetricKey(new Uint8Array(node.randomBytes(64)))
    const to = await newItemKey(owner)
    const body = {
      key: null,
      name: nodeEncrypt("Name", fromRaw),
      login: { uris: [{ uri: nodeEncrypt("https://a.example.org", fromRaw), uriChecksum: null, match: 2 }] },
      revisionLike: "2026-12-01T10:00:00.000Z",
    }
    const rekeyed = await rekeyItem({ body, attachments: [], from, to, regenerateChecksums: true })
    expect(rekeyed.key).toBe(to.wrapped)
    expect(await decryptString(rekeyed.name as string, to.key)).toBe("Name")
    const uri = (rekeyed.login as { uris: { uriChecksum: string; match: number }[] }).uris[0]!
    expect(await decryptString(uri.uriChecksum, to.key)).toBe(
      node.createHash("sha256").update("https://a.example.org").digest("base64")
    )
    expect(uri.match).toBe(2)
    expect(rekeyed.revisionLike).toBe(body.revisionLike)
    expect(rekeyed).not.toHaveProperty("attachments2")

    const errors = console.error
    console.error = () => undefined
    try {
      await expect(
        rekeyItem({
          body: { ...body, notes: nodeEncrypt("other key", node.randomBytes(64)) },
          attachments: [],
          from,
          to,
          regenerateChecksums: false,
        })
      ).rejects.toBeInstanceOf(ShareRefusedError)
    } finally {
      console.error = errors
    }
  })
})

describe("the server gate", () => {
  afterEach(() => {
    vi.unstubAllGlobals()
    resetItemKeySupport()
  })

  it("compares the server's version with 2024.2.0", () => {
    expect(serverStoresItemKeys("2026.6.0")).toBe(true)
    expect(serverStoresItemKeys("2024.2.0")).toBe(true)
    expect(serverStoresItemKeys("2024.10.1")).toBe(true)
    expect(serverStoresItemKeys("2024.1.9")).toBe(false)
    expect(serverStoresItemKeys("2023.12.0")).toBe(false)
    expect(serverStoresItemKeys("1.37.5")).toBe(false)
    expect(serverStoresItemKeys("")).toBe(false)
    expect(serverStoresItemKeys(undefined)).toBe(false)
  })

  it("asks /api/config once, and again after a failure", async () => {
    const calls: string[] = []
    let answer: () => Response = () => new Response(JSON.stringify({ Version: "2026.6.0" }))
    vi.stubGlobal("fetch", async (input: string) => {
      calls.push(input)
      return answer()
    })
    expect(await itemKeysEnabled()).toBe(true)
    expect(await itemKeysEnabled()).toBe(true)
    expect(calls).toEqual(["/api/config"])

    resetItemKeySupport()
    answer = () => new Response("", { status: 500 })
    const errors = console.error
    console.error = () => undefined
    try {
      expect(await itemKeysEnabled()).toBe(false)
    } finally {
      console.error = errors
    }
    answer = () => new Response(JSON.stringify({ version: "2023.1.0" }))
    expect(await itemKeysEnabled()).toBe(false)
    expect(calls).toHaveLength(3)
  })
})
