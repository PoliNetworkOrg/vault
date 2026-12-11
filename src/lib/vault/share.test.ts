// Moving a personal item into an organization: every value is re-encrypted under the organization key and checked
// with Node's crypto, an implementation independent of the client's.
import * as node from "node:crypto"

import { describe, expect, it } from "vite-plus/test"

import { type Cipher, CipherType, FieldType } from "@/lib/api/types"
import { importSymmetricKey } from "@/lib/crypto/symmetric-key"

import { HISTORY_FILE_NAME, serializeHistoryFile } from "./history"
import { type BuildShareOptions, ShareRefusedError, buildShareRequest as build } from "./share"
import type { AttachmentReader } from "./share-guard"
import { unmodelledEncStrings } from "./share-guard"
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

function decrypt(value: unknown, key: Buffer): Buffer {
  if (typeof value !== "string") throw new Error(`Not an EncString: ${String(value)}`)
  const match = /^2\.([^|]+)\|([^|]+)\|([^|]+)$/.exec(value)
  if (!match) throw new Error("Not a type 2 EncString")
  const [iv, data, mac] = match.slice(1).map((part) => Buffer.from(part!, "base64")) as [Buffer, Buffer, Buffer]
  const expected = node.createHmac("sha256", key.subarray(32)).update(iv).update(data).digest()
  if (!node.timingSafeEqual(mac, expected)) throw new Error("MAC mismatch")
  const decipher = node.createDecipheriv("aes-256-cbc", key.subarray(0, 32), iv)
  return Buffer.concat([decipher.update(data), decipher.final()])
}

const isEncString = (value: unknown): value is string =>
  typeof value === "string" && /^2\.[^|]+\|[^|]+\|[^|]+$/.test(value)

/**
 * Walks the original item and the request side by side: every EncString must decrypt, under the new key, to what
 * the original held under the old one, with a fresh IV; everything else must be unchanged.
 */
function expectReencrypted(before: unknown, after: unknown, oldKey: Buffer, newKey: Buffer, path = "$"): number {
  if (isEncString(before)) {
    expect(isEncString(after), path).toBe(true)
    expect(after, path).not.toBe(before)
    expect(decrypt(after, newKey).equals(decrypt(before, oldKey)), path).toBe(true)
    return 1
  }
  if (Array.isArray(before)) {
    expect(Array.isArray(after), path).toBe(true)
    const list = after as unknown[]
    expect(list).toHaveLength(before.length)
    return before.reduce<number>(
      (count, entry, index) => count + expectReencrypted(entry, list[index], oldKey, newKey, `${path}[${index}]`),
      0
    )
  }
  if (before !== null && typeof before === "object") {
    const record = after as Record<string, unknown>
    return Object.entries(before).reduce(
      (count, [key, value]) => count + expectReencrypted(value, record[key], oldKey, newKey, `${path}.${key}`),
      0
    )
  }
  expect(after, path).toEqual(before)
  return 0
}

/** The item's version history file, as the server serves it: this item's, and empty. */
const historyContents = (id: string) => new TextEncoder().encode(serializeHistoryFile(id, []))
/** Downloads stand-in: every attachment holds this item's history (the real download is tested in edit-history). */
const readHistory: AttachmentReader = async (cipherId) => historyContents(cipherId)

function buildShareRequest(options: BuildShareOptions) {
  return build({ readAttachment: readHistory, ...options })
}

/** The raw 64-byte key of the history file in `personalItem`, wrapped under the key passed there. */
let historyKey: Buffer

function personalItem(userKey: Buffer): Cipher {
  const e = (text: string) => encrypt(text, userKey)
  historyKey = node.randomBytes(64)
  return {
    object: "cipherDetails",
    id: "item-1",
    type: CipherType.Login,
    organizationId: null,
    folderId: "folder-1",
    collectionIds: [],
    key: null,
    name: e("Webmail"),
    notes: e("Some notes"),
    favorite: true,
    reprompt: 1,
    edit: true,
    viewPassword: true,
    permissions: { delete: true, restore: true },
    creationDate: "2026-11-01T10:00:00.000Z",
    revisionDate: "2026-12-01T10:00:00.123456Z",
    deletedDate: null,
    archivedDate: null,
    futureTopLevel: { kept: true, label: "plain text stays" },
    attachments: [{ id: "att-1", fileName: e(HISTORY_FILE_NAME), key: encrypt(historyKey, userKey), size: "42" }],
    login: {
      username: e("someone"),
      password: e("hunter2"),
      totp: e("JBSWY3DPEHPK3PXP"),
      passwordRevisionDate: "2026-06-01T00:00:00.000Z",
      autofillOnPageLoad: true,
      uri: e("https://mail.example.org"),
      uris: [
        { uri: e("https://mail.example.org"), match: 3, uriChecksum: e(sha256("https://mail.example.org")) },
        { uri: e("androidapp://org.example.mail"), match: null, uriChecksum: null, futureUriField: 7 },
      ],
    },
    fields: [
      { name: e("PIN"), value: e("1234"), type: FieldType.Hidden, linkedId: null },
      { name: e("Linked"), value: null, type: FieldType.Linked, linkedId: 101 },
    ],
    passwordHistory: [{ password: e("older"), lastUsedDate: "2026-01-01T00:00:00.000Z" }],
  }
}

async function keys() {
  const userKey = node.randomBytes(64)
  const orgKey = node.randomBytes(64)
  return {
    userKey,
    orgKey,
    user: await importSymmetricKey(new Uint8Array(userKey)),
    org: await importSymmetricKey(new Uint8Array(orgKey)),
  }
}

const options = { organizationId: "org-1", collectionIds: ["col-1"], userId: "user-1", itemKey: null }

/** A new item key as `newItemKey` makes it, here with Node: 64 random bytes wrapped under the organization key. */
async function freshItemKey(orgKey: Buffer) {
  const raw = node.randomBytes(64)
  return { raw, itemKey: { key: await importSymmetricKey(new Uint8Array(raw)), wrapped: encrypt(raw, orgKey) } }
}

/** The parts of a request compared value by value: what the server computes and the move's own fields set aside. */
function storedParts(cipher: Cipher) {
  const { organizationId: _p, attachments: _a, object: _ob, id: _id, edit: _ed, viewPassword: _v, ...kept } = cipher
  const { permissions: _pe, creationDate: _c, revisionDate: _r, deletedDate: _d, collectionIds: _ci, ...stored } = kept
  return stored
}

function sentParts(request: Record<string, unknown>) {
  const { organizationId: _o, encryptedFor: _e, lastKnownRevisionDate: _l, attachments2, ...sent } = request
  return { sent, attachments2: attachments2 as Record<string, { fileName: string; key: string }> | undefined }
}

describe("buildShareRequest", () => {
  it("on an older server, re-encrypts every value of an item without its own key, keeping everything else", async () => {
    const { userKey, orgKey, user, org } = await keys()
    const cipher = personalItem(userKey)
    const request = await buildShareRequest({ cipher, userKey: user, orgKey: org, ...options })

    expect(request.collectionIds).toEqual(["col-1"])
    expect(request.cipher).toMatchObject({
      organizationId: "org-1",
      encryptedFor: "user-1",
      lastKnownRevisionDate: cipher.revisionDate,
      folderId: "folder-1",
      favorite: true,
      reprompt: 1,
      futureTopLevel: { kept: true, label: "plain text stays" },
    })
    // What the server computes and returns is not sent back.
    for (const field of ["id", "edit", "viewPassword", "permissions", "attachments", "revisionDate", "collectionIds"]) {
      expect(request.cipher).not.toHaveProperty(field)
    }

    const { organizationId: _o, encryptedFor: _e, lastKnownRevisionDate: _l, attachments2, ...sent } = request.cipher
    const { organizationId: _p, attachments: _a, object: _ob, id: _id, edit: _ed, viewPassword: _v, ...kept } = cipher
    const {
      permissions: _pe,
      creationDate: _c,
      revisionDate: _r,
      deletedDate: _d,
      collectionIds: _ci,
      ...stored
    } = kept
    // name, notes; username, password, totp, uri; 2 URIs and a checksum; 3 field values; history
    expect(expectReencrypted(stored, sent, userKey, orgKey)).toBe(13)

    // The history file's key is wrapped again, with its name; the file itself doesn't change.
    const rewrapped = (attachments2 as Record<string, { fileName: string; key: string }>)["att-1"]!
    expect(decrypt(rewrapped.fileName, orgKey).toString()).toBe(HISTORY_FILE_NAME)
    expect(decrypt(rewrapped.key, orgKey).equals(historyKey)).toBe(true)
  })

  it("on an older server, only wraps the item key again for an item with its own key", async () => {
    const { userKey, orgKey, user, org } = await keys()
    const itemKey = node.randomBytes(64)
    const withKey = { ...personalItem(itemKey), key: encrypt(itemKey, userKey) }
    const request = await buildShareRequest({ cipher: withKey, userKey: user, orgKey: org, ...options })

    expect(decrypt(request.cipher.key, orgKey).equals(itemKey)).toBe(true)
    // Every other value keeps its ciphertext: it is encrypted with the item key, which didn't change.
    expect(request.cipher.name).toBe(withKey.name)
    expect(request.cipher.login).toEqual(withKey.login)
    expect(request.cipher.fields).toEqual(withKey.fields)
    expect(request.cipher.passwordHistory).toEqual(withKey.passwordHistory)
    expect(request.cipher).not.toHaveProperty("attachments2")
  })

  it("gives an item without a key a new item key, and every value under it", async () => {
    const { userKey, orgKey, user, org } = await keys()
    const cipher = personalItem(userKey)
    const { raw, itemKey } = await freshItemKey(orgKey)
    const request = await buildShareRequest({ cipher, userKey: user, orgKey: org, ...options, itemKey })

    // The item key is the new one, wrapped under the organization key as a type 2 EncString.
    expect(request.cipher.key).toBe(itemKey.wrapped)
    expect(decrypt(request.cipher.key, orgKey).equals(raw)).toBe(true)

    const { sent, attachments2 } = sentParts(request.cipher)
    const { key: _key, ...stored } = storedParts(cipher)
    const { key: _sentKey, ...sentValues } = sent
    // name, notes; username, password, totp, uri; 2 URIs and a checksum; 3 field values; history.
    // The checksum that verified is carried over; the missing one stays missing (`vouchedUris`).
    expect(expectReencrypted(stored, sentValues, userKey, raw)).toBe(13)

    // The history file's key and name are wrapped under the new item key; the file doesn't change.
    expect(decrypt(attachments2!["att-1"]!.fileName, raw).toString()).toBe(HISTORY_FILE_NAME)
    expect(decrypt(attachments2!["att-1"]!.key, raw).equals(historyKey)).toBe(true)
    // Nothing is left under the organization key itself, but the item key.
    expect(() => decrypt(sent.name, orgKey)).toThrow(/MAC/)
  })

  it("gives an item with its own key a new one, keeping its checksums", async () => {
    const { userKey, orgKey, user, org } = await keys()
    const oldItemKey = node.randomBytes(64)
    const withKey = { ...personalItem(oldItemKey), key: encrypt(oldItemKey, userKey) }
    const { raw, itemKey } = await freshItemKey(orgKey)
    const request = await buildShareRequest({ cipher: withKey, userKey: user, orgKey: org, ...options, itemKey })

    expect(decrypt(request.cipher.key, orgKey).equals(raw)).toBe(true)
    const { sent, attachments2 } = sentParts(request.cipher)
    const { key: _key, ...stored } = storedParts(withKey)
    const { key: _sentKey, ...sentValues } = sent
    // Everything, checksums included, now under the new item key.
    expect(expectReencrypted(stored, sentValues, oldItemKey, raw)).toBe(13)
    expect(decrypt(attachments2!["att-1"]!.key, raw).equals(historyKey)).toBe(true)
  })

  it("refuses rather than lose part of the item", async () => {
    const { userKey, orgKey, user, org } = await keys()
    const cipher = personalItem(userKey)
    const { itemKey } = await freshItemKey(orgKey)
    const refuse = async (changed: Cipher) => {
      for (const key of [null, itemKey]) {
        await expect(
          buildShareRequest({ cipher: changed, userKey: user, orgKey: org, ...options, itemKey: key })
        ).rejects.toBeInstanceOf(ShareRefusedError)
      }
    }

    // An attachment from before attachment keys, or one without a name.
    await refuse({ ...cipher, attachments: [{ id: "old", fileName: cipher.name, key: null }] })
    await refuse({ ...cipher, attachments: [{ id: "old", fileName: null, key: cipher.name }] })
    // A value that doesn't open with the user key.
    await refuse({ ...cipher, notes: encrypt("someone else's", node.randomBytes(64)) })
    // An asymmetric value where a symmetric one belongs.
    await refuse({ ...cipher, notes: `4.${b64(node.randomBytes(256))}` })
    // An item key that doesn't open.
    await refuse({ ...cipher, key: encrypt(node.randomBytes(64), node.randomBytes(64)) })
    // Already an organization's, in the trash, or no collection.
    await refuse({ ...cipher, organizationId: "org-2" })
    await refuse({ ...cipher, deletedDate: "2026-12-01T00:00:00Z" })
    await expect(
      buildShareRequest({ cipher, userKey: user, orgKey: org, ...options, collectionIds: [] })
    ).rejects.toBeInstanceOf(ShareRefusedError)
  })
})

describe("values planted outside the modelled fields (NEW-3)", () => {
  /** Another personal item's password, as a malicious server could copy it: under the user key, like the moved item. */
  const planted = (userKey: Buffer) => encrypt("another item's password", userKey)

  it("finds nothing to refuse in an ordinary item", async () => {
    const { userKey } = await keys()
    expect(unmodelledEncStrings(personalItem(userKey))).toEqual([])
    // Plain text that merely starts like an EncString, and the server's attachment bookkeeping ("1.2 KB").
    const plain = { ...personalItem(userKey), futureVersion: "2.0 beta" }
    plain.attachments = [{ ...plain.attachments![0]!, sizeName: "1.2 KB" }]
    expect(unmodelledEncStrings(plain)).toEqual([])
  })

  it.each<[string, (cipher: Cipher, value: string) => Cipher]>([
    ["a new top-level field", (cipher, value) => ({ ...cipher, futureTopLevel: { secret: value } })],
    ["an unknown login field", (cipher, value) => ({ ...cipher, login: { ...cipher.login!, recovery: value } })],
    [
      "an unknown field of a website",
      (cipher, value) => ({
        ...cipher,
        login: { ...cipher.login!, uris: [{ ...cipher.login!.uris![0]!, futureUriField: value }] },
      }),
    ],
    [
      "an unknown field of a custom field",
      (cipher, value) => ({ ...cipher, fields: [{ ...cipher.fields![0]!, futureFieldX: value }] }),
    ],
    ["a list nested anywhere", (cipher, value) => ({ ...cipher, secureNote: { type: 0, notes: [value] } })],
    [
      "the password history's date",
      (cipher, value) => ({ ...cipher, passwordHistory: [{ password: value, lastUsedDate: value }] }),
    ],
  ])("refuses to move an item with an EncString in %s, and re-encrypts nothing", async (_, plant) => {
    const { userKey, user, org } = await keys()
    const cipher = plant(personalItem(userKey), planted(userKey))
    expect(unmodelledEncStrings(cipher)).toHaveLength(1)
    await expect(buildShareRequest({ cipher, userKey: user, orgKey: org, ...options })).rejects.toThrow(
      ShareRefusedError
    )
  })

  it("refuses for an item with its own key too", async () => {
    const { userKey, user, org } = await keys()
    const itemKey = node.randomBytes(64)
    const cipher = { ...personalItem(itemKey), key: encrypt(itemKey, userKey), futureTopLevel: planted(userKey) }
    await expect(buildShareRequest({ cipher, userKey: user, orgKey: org, ...options })).rejects.toThrow(
      ShareRefusedError
    )
  })

  it("refuses to move a website hidden for its invalid checksum", async () => {
    const { userKey, user, org } = await keys()
    const cipher = personalItem(userKey)
    const [first, ...rest] = cipher.login!.uris!
    // The server moved another item's password into the website, keeping the website's checksum.
    const moved = { ...cipher, login: { ...cipher.login!, uris: [{ ...first!, uri: planted(userKey) }, ...rest] } }
    await expect(buildShareRequest({ cipher: moved, userKey: user, orgKey: org, ...options })).rejects.toThrow(
      /integrity check/
    )
  })

  it("moves a website without a checksum, which the user can see in the item", async () => {
    const { userKey, user, org } = await keys()
    const cipher = personalItem(userKey)
    cipher.login!.uris![0]!.uriChecksum = null
    const request = await buildShareRequest({ cipher, userKey: user, orgKey: org, ...options })
    expect((request.cipher.login as Cipher["login"])?.uris?.[0]?.uriChecksum).toBeNull()
  })
})

describe("website checksums on a move (F3 with item keys)", () => {
  /** The websites of a request as the client reads them under `key`, with what their checksums say. */
  async function websites(request: { cipher: Record<string, unknown> }, raw: Buffer) {
    const key = await importSymmetricKey(new Uint8Array(raw))
    const login = request.cipher.login as NonNullable<Cipher["login"]>
    return {
      uris: await Promise.all((login.uris ?? []).map((entry) => decryptUri(entry, key))),
      first: decrypt(login.uri, raw).toString(),
    }
  }

  it("moves an item without a key without vouching for a website the server put there", async () => {
    const { userKey, orgKey, user, org } = await keys()
    for (const fresh of [true, false]) {
      const cipher = personalItem(userKey)
      const login = cipher.login!
      // The server moved another item's password (under the same user key) into the second website, which had no
      // checksum, and into `login.uri`, which the client doesn't show.
      const stolen = encrypt("another item's password", userKey)
      login.uris![1] = { ...login.uris![1]!, uri: stolen }
      login.uri = stolen
      const { raw, itemKey } = fresh ? await freshItemKey(orgKey) : { raw: orgKey, itemKey: null }
      const request = await buildShareRequest({ cipher, userKey: user, orgKey: org, ...options, itemKey })

      const { uris, first } = await websites(request, raw)
      expect(uris).toEqual([
        { uri: "https://mail.example.org", integrity: "verified" },
        // Shown, as before the move, but never verified, so never sent to the icon service.
        { uri: "another item's password", integrity: "unchecked" },
      ])
      // `login.uri` is the first website, not what the server put there.
      expect(first).toBe("https://mail.example.org")
    }
  })

  it("moves an item with its own key keeping only the checksums that verified", async () => {
    const { userKey, orgKey, user, org } = await keys()
    const oldItemKey = node.randomBytes(64)
    const cipher = { ...personalItem(oldItemKey), key: encrypt(oldItemKey, userKey) }
    const login = cipher.login!
    // The server moved the item's own password into the website without a checksum, and into `login.uri`.
    login.uris![1] = { ...login.uris![1]!, uri: login.password }
    login.uri = login.password
    const { raw, itemKey } = await freshItemKey(orgKey)
    const request = await buildShareRequest({ cipher, userKey: user, orgKey: org, ...options, itemKey })

    const { uris, first } = await websites(request, raw)
    expect(uris).toEqual([
      { uri: "https://mail.example.org", integrity: "verified" },
      { uri: "hunter2", integrity: "unchecked" },
    ])
    expect(first).toBe("https://mail.example.org")
  })
})
