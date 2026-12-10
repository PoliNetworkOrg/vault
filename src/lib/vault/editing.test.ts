// Building create and update requests from drafts. Ciphertexts are produced and checked with Node's crypto, an
// implementation independent of the client's.
import * as node from "node:crypto"

import { describe, expect, it } from "vite-plus/test"

import { type Cipher, CipherType, FieldType } from "@/lib/api/types"
import { importSymmetricKey } from "@/lib/crypto/symmetric-key"

import { type ItemDraft, decryptDraft, draftChanged, draftId, emptyDraft } from "./draft"
import { type CipherRequest, PASSWORD_HISTORY_LIMIT, buildCipherRequest } from "./payload"
import { safeHref, validUri, validateDraft } from "./validate"

const b64 = (bytes: Uint8Array) => Buffer.from(bytes).toString("base64")

function encrypt(plaintext: string | Buffer, key: Buffer): string {
  const iv = node.randomBytes(16)
  const cipher = node.createCipheriv("aes-256-cbc", key.subarray(0, 32), iv)
  const data = Buffer.concat([cipher.update(plaintext), cipher.final()])
  const mac = node.createHmac("sha256", key.subarray(32)).update(iv).update(data).digest()
  return `2.${b64(iv)}|${b64(data)}|${b64(mac)}`
}

function decrypt(value: unknown, key: Buffer): string {
  if (typeof value !== "string") throw new Error(`Not an EncString: ${String(value)}`)
  const match = /^2\.([^|]+)\|([^|]+)\|([^|]+)$/.exec(value)
  if (!match) throw new Error("Not a type 2 EncString")
  const [iv, data, mac] = match.slice(1).map((part) => Buffer.from(part!, "base64")) as [Buffer, Buffer, Buffer]
  const expected = node.createHmac("sha256", key.subarray(32)).update(iv).update(data).digest()
  if (!node.timingSafeEqual(mac, expected)) throw new Error("MAC mismatch")
  const decipher = node.createDecipheriv("aes-256-cbc", key.subarray(0, 32), iv)
  return Buffer.concat([decipher.update(data), decipher.final()]).toString("utf8")
}

const sha256 = (text: string) => node.createHash("sha256").update(text).digest("base64")

/** A login with everything this client doesn't model, as a newer server and other clients would store it. */
function fixture() {
  const userKey = node.randomBytes(64)
  const itemKey = node.randomBytes(64)
  const e = (text: string) => encrypt(text, itemKey)
  const history = Array.from({ length: PASSWORD_HISTORY_LIMIT }, (_, index) => ({
    password: e(`old-${index}`),
    lastUsedDate: `2026-0${index + 1}-01T00:00:00.000Z`,
  }))
  const cipher: Cipher = {
    object: "cipherDetails",
    id: "item-1",
    type: CipherType.Login,
    organizationId: null,
    folderId: "folder-1",
    collectionIds: [],
    key: encrypt(itemKey, userKey),
    name: e("Webmail"),
    notes: e("Some notes"),
    favorite: true,
    reprompt: 0,
    edit: true,
    viewPassword: true,
    permissions: { delete: true, restore: true },
    creationDate: "2026-11-01T10:00:00.000Z",
    revisionDate: "2026-12-01T10:00:00.123456Z",
    deletedDate: null,
    archivedDate: "2026-12-02T10:00:00.000Z",
    attachments: [{ id: "att-1", fileName: e("scan.pdf"), key: encrypt(node.randomBytes(64), itemKey), size: "42" }],
    futureTopLevel: { kept: true },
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
        { uri: null, match: 1 },
      ],
      fido2Credentials: [{ credentialId: e("credential"), keyType: e("public-key"), counter: e("0") }],
      futureLoginField: { nested: [1, 2, 3] },
    },
    fields: [
      { name: e("PIN"), value: e("1234"), type: FieldType.Hidden, linkedId: null },
      { name: e("Matricola"), value: e("10712345"), type: FieldType.Text, linkedId: null, futureFieldX: "x" },
      { name: e("Linked"), value: null, type: FieldType.Linked, linkedId: 101 },
    ],
    passwordHistory: history,
  }
  return { userKey, itemKey, cipher }
}

async function edit(change: (draft: ItemDraft) => void, now = new Date("2026-12-10T12:00:00.000Z")) {
  const { itemKey, cipher, ...rest } = fixture()
  const key = await importSymmetricKey(new Uint8Array(itemKey))
  const original = await decryptDraft(cipher, key)
  const draft = structuredClone(original)
  change(draft)
  const request = await buildCipherRequest({ draft, existing: { cipher, original }, key, userId: "user-1", now })
  return { request, cipher, itemKey, original, draft, ...rest }
}

const login = (request: CipherRequest) => request.login as NonNullable<Cipher["login"]>
const fields = (request: CipherRequest) => request.fields as NonNullable<Cipher["fields"]>

describe("decryptDraft", () => {
  it("decrypts every entry, empty ones included, remembering where each came from", async () => {
    const { original } = await edit(() => {})
    expect(original).toMatchObject({
      type: CipherType.Login,
      name: "Webmail",
      notes: "Some notes",
      favorite: true,
      reprompt: false,
      folderId: "folder-1",
      login: { username: "someone", password: "hunter2", totp: "JBSWY3DPEHPK3PXP" },
    })
    expect(original.login.uris.map(({ value, source }) => ({ value, source }))).toEqual([
      { value: "https://mail.example.org", source: 0 },
      { value: "androidapp://org.example.mail", source: 1 },
      { value: "", source: 2 },
    ])
    expect(original.fields.map(({ name, type, source }) => ({ name, type, source }))).toEqual([
      { name: "PIN", type: FieldType.Hidden, source: 0 },
      { name: "Matricola", type: FieldType.Text, source: 1 },
      { name: "Linked", type: FieldType.Linked, source: 2 },
    ])
  })
})

describe("an edit", () => {
  it("that changes nothing sends the item back exactly as stored, minus the server's bookkeeping", async () => {
    const { request, cipher } = await edit(() => {})
    const {
      object: _object,
      id: _id,
      edit: _edit,
      viewPassword: _viewPassword,
      permissions: _permissions,
      creationDate: _creationDate,
      revisionDate,
      deletedDate: _deletedDate,
      collectionIds: _collectionIds,
      attachments: _attachments,
      ...stored
    } = cipher
    expect(request).toEqual({
      ...stored,
      login: { ...stored.login, uri: stored.login?.uris?.[0]?.uri },
      encryptedFor: "user-1",
      lastKnownRevisionDate: revisionDate,
    })
  })

  it("re-encrypts only what changed and keeps every field it doesn't model", async () => {
    const { request, cipher, itemKey } = await edit((draft) => {
      draft.name = "Webmail (new)"
    })
    expect(request.name).not.toBe(cipher.name)
    expect(decrypt(request.name, itemKey)).toBe("Webmail (new)")

    // Unchanged values keep their ciphertext.
    expect(request.notes).toBe(cipher.notes)
    expect(login(request).username).toBe(cipher.login?.username)
    expect(login(request).password).toBe(cipher.login?.password)
    expect(login(request).totp).toBe(cipher.login?.totp)
    expect(login(request).uris).toEqual(cipher.login?.uris)
    expect(request.fields).toEqual(cipher.fields)
    expect(request.passwordHistory).toEqual(cipher.passwordHistory)

    // What the client doesn't model survives.
    expect(request.key).toBe(cipher.key)
    expect(request.archivedDate).toBe(cipher.archivedDate)
    expect(request.futureTopLevel).toEqual({ kept: true })
    expect(login(request).fido2Credentials).toEqual(cipher.login?.fido2Credentials)
    expect(login(request).futureLoginField).toEqual({ nested: [1, 2, 3] })
    expect(login(request).autofillOnPageLoad).toBe(true)
    expect(login(request).passwordRevisionDate).toBe("2026-06-01T00:00:00.000Z")

    // Bookkeeping and the guard against stale edits.
    expect(request.encryptedFor).toBe("user-1")
    expect(request.lastKnownRevisionDate).toBe(cipher.revisionDate)
    expect(request.organizationId).toBeNull()
    for (const field of ["object", "id", "edit", "permissions", "revisionDate", "collectionIds", "attachments"]) {
      expect(request).not.toHaveProperty(field)
    }
  })

  it("encrypts with the item's own key, not the user key", async () => {
    const { request, userKey } = await edit((draft) => {
      draft.notes = "New notes"
    })
    expect(() => decrypt(request.notes, userKey)).toThrow("MAC mismatch")
  })

  it("moves a changed password to the history with its old ciphertext, keeping five entries", async () => {
    const { request, cipher, itemKey } = await edit((draft) => {
      draft.login.password = "correct horse battery staple"
    })
    expect(decrypt(login(request).password, itemKey)).toBe("correct horse battery staple")
    expect(login(request).passwordRevisionDate).toBe("2026-12-10T12:00:00.000Z")

    const history = request.passwordHistory as NonNullable<Cipher["passwordHistory"]>
    expect(history).toHaveLength(PASSWORD_HISTORY_LIMIT)
    expect(history[0]).toEqual({ password: cipher.login?.password, lastUsedDate: "2026-12-10T12:00:00.000Z" })
    expect(decrypt(history[0]?.password, itemKey)).toBe("hunter2")
    // The oldest entry falls off.
    expect(history.slice(1)).toEqual(cipher.passwordHistory?.slice(0, PASSWORD_HISTORY_LIMIT - 1))
  })

  it("doesn't add an empty previous password to the history", async () => {
    const { request } = await edit((draft) => {
      draft.login.password = ""
    })
    expect(login(request).password).toBeNull()
    const { request: again, itemKey } = await (async () => {
      const { cipher, itemKey } = fixture()
      const key = await importSymmetricKey(new Uint8Array(itemKey))
      const stored = { ...cipher, login: { ...cipher.login!, password: null }, passwordHistory: null }
      const original = await decryptDraft(stored, key)
      const draft = structuredClone(original)
      draft.login.password = "first password"
      return {
        request: await buildCipherRequest({
          draft,
          existing: { cipher: stored, original },
          key,
          userId: "user-1",
          now: new Date(),
        }),
        itemKey,
      }
    })()
    expect(decrypt(login(again).password, itemKey)).toBe("first password")
    expect(again.passwordHistory).toBeNull()
    expect(request.passwordHistory).toHaveLength(PASSWORD_HISTORY_LIMIT)
  })

  it("records a changed or removed hidden field in the history as name: value", async () => {
    const { request, itemKey } = await edit((draft) => {
      draft.fields = draft.fields.filter((field) => field.name !== "PIN")
    })
    const history = request.passwordHistory as NonNullable<Cipher["passwordHistory"]>
    expect(decrypt(history[0]?.password, itemKey)).toBe("PIN: 1234")
    expect(history).toHaveLength(PASSWORD_HISTORY_LIMIT)
    expect(fields(request).map((field) => field.type)).toEqual([FieldType.Text, FieldType.Linked])
  })

  it("keeps a field's linked id, type and unknown properties when its name changes", async () => {
    const { request, cipher, itemKey } = await edit((draft) => {
      draft.fields[1]!.name = "Student number"
      draft.fields[2]!.name = "Linked (renamed)"
    })
    expect(fields(request)[1]).toMatchObject({
      type: FieldType.Text,
      futureFieldX: "x",
      value: cipher.fields?.[1]?.value,
    })
    expect(decrypt(fields(request)[1]?.name, itemKey)).toBe("Student number")
    expect(fields(request)[2]).toMatchObject({ type: FieldType.Linked, linkedId: 101, value: null })
  })

  it("adds new fields of each kind", async () => {
    const { request, itemKey } = await edit((draft) => {
      draft.fields.push(
        { id: draftId(), name: "Recovery", value: "abc", type: FieldType.Hidden, source: null },
        { id: draftId(), name: "Verified", value: "true", type: FieldType.Boolean, source: null },
        { id: draftId(), name: "", value: "", type: FieldType.Text, source: null }
      )
    })
    const added = fields(request).slice(3)
    expect(added).toHaveLength(2)
    expect(added.map((field) => [decrypt(field.name, itemKey), decrypt(field.value, itemKey), field.type])).toEqual([
      ["Recovery", "abc", FieldType.Hidden],
      ["Verified", "true", FieldType.Boolean],
    ])
  })

  it("re-encrypts a changed URI with a new checksum and keeps its match setting", async () => {
    const { request, cipher, itemKey } = await edit((draft) => {
      draft.login.uris[0]!.value = "https://webmail.example.org"
    })
    const uris = login(request).uris!
    expect(decrypt(uris[0]?.uri, itemKey)).toBe("https://webmail.example.org")
    expect(decrypt(uris[0]?.uriChecksum, itemKey)).toBe(sha256("https://webmail.example.org"))
    expect(uris[0]?.match).toBe(3)
    expect(uris.slice(1)).toEqual(cipher.login?.uris?.slice(1))
    expect(login(request).uri).toBe(uris[0]?.uri)
  })

  it("reorders, removes and adds URIs without losing the others' settings", async () => {
    const { request, cipher, itemKey } = await edit((draft) => {
      const [, second, third] = draft.login.uris
      draft.login.uris = [second!, third!, { id: draftId(), value: "  example.com  ", source: null }]
    })
    const uris = login(request).uris!
    expect(uris[0]).toEqual(cipher.login?.uris?.[1])
    expect(uris[1]).toEqual(cipher.login?.uris?.[2])
    expect(decrypt(uris[2]?.uri, itemKey)).toBe("example.com")
    expect(decrypt(uris[2]?.uriChecksum, itemKey)).toBe(sha256("example.com"))
    expect(uris[2]?.match).toBeNull()
    expect(login(request).uri).toBe(cipher.login?.uris?.[1]?.uri)
  })

  it("never takes the owner from the draft", async () => {
    const { request } = await edit((draft) => {
      ;(draft as ItemDraft & { organizationId?: string }).organizationId = "someone-elses-org"
    })
    expect(request.organizationId).toBeNull()
  })

  it("keeps an organization item in its organization", async () => {
    const { cipher, itemKey } = fixture()
    const key = await importSymmetricKey(new Uint8Array(itemKey))
    const shared = { ...cipher, organizationId: "org-1", collectionIds: ["collection-1"] }
    const original = await decryptDraft(shared, key)
    const request = await buildCipherRequest({
      draft: { ...original, name: "Renamed" },
      existing: { cipher: shared, original },
      key,
      userId: "user-1",
      now: new Date(),
    })
    expect(request.organizationId).toBe("org-1")
    expect(request).not.toHaveProperty("collectionIds")
  })

  it("refuses to change an item's type", async () => {
    await expect(
      edit((draft) => {
        draft.type = CipherType.Card
      })
    ).rejects.toThrow("type")
  })
})

describe("a new item", () => {
  it("is a personal item encrypted with the given key, without a revision date", async () => {
    const raw = node.randomBytes(64)
    const key = await importSymmetricKey(new Uint8Array(raw))
    const draft = emptyDraft(CipherType.Card, "folder-1")
    draft.name = "Prepaid"
    draft.card = { ...draft.card, cardholderName: "Mario Rossi", number: "4111 1111 1111 1111", expMonth: "7" }
    const request = await buildCipherRequest({ draft, existing: null, key, userId: "user-1", now: new Date() })

    expect(request).toMatchObject({
      type: CipherType.Card,
      organizationId: null,
      folderId: "folder-1",
      favorite: false,
      reprompt: 0,
      key: null,
      fields: null,
      passwordHistory: null,
      encryptedFor: "user-1",
    })
    expect(request).not.toHaveProperty("lastKnownRevisionDate")
    expect(request).not.toHaveProperty("login")
    const card = request.card as NonNullable<Cipher["card"]>
    expect(decrypt(request.name, raw)).toBe("Prepaid")
    expect(decrypt(card.number, raw)).toBe("4111 1111 1111 1111")
    expect(decrypt(card.expMonth, raw)).toBe("7")
    expect(card.code).toBeNull()
  })

  it("is a secure note with its note type", async () => {
    const key = await importSymmetricKey(new Uint8Array(node.randomBytes(64)))
    const draft = { ...emptyDraft(CipherType.SecureNote), name: "Note", notes: "Text" }
    const request = await buildCipherRequest({ draft, existing: null, key, userId: "u", now: new Date() })
    expect(request.secureNote).toEqual({ type: 0 })
  })

  it("drops blank URI rows", async () => {
    const key = await importSymmetricKey(new Uint8Array(node.randomBytes(64)))
    const draft = { ...emptyDraft(CipherType.Login), name: "Login" }
    const request = await buildCipherRequest({ draft, existing: null, key, userId: "u", now: new Date() })
    expect(login(request).uris).toBeNull()
    expect(login(request).uri).toBeNull()
  })

  it("needs a name", async () => {
    const key = await importSymmetricKey(new Uint8Array(node.randomBytes(64)))
    await expect(
      buildCipherRequest({ draft: emptyDraft(CipherType.Login), existing: null, key, userId: "u", now: new Date() })
    ).rejects.toThrow()
  })
})

describe("validateDraft", () => {
  const login = (patch: (draft: ItemDraft) => void) => {
    const draft = { ...emptyDraft(CipherType.Login), name: "Item" }
    patch(draft)
    return validateDraft(draft, null)
  }

  it("needs a name", () => {
    expect(validateDraft(emptyDraft(CipherType.SecureNote), null)).toHaveProperty("name")
    expect(login((draft) => (draft.name = "   "))).toHaveProperty("name")
    expect(login(() => {})).toEqual({})
  })

  it("checks TOTP keys with the same parser as the item view", () => {
    expect(login((draft) => (draft.login.totp = "JBSWY3DPEHPK3PXP"))).toEqual({})
    expect(login((draft) => (draft.login.totp = "otpauth://totp/X?secret=JBSWY3DPEHPK3PXP"))).toEqual({})
    expect(login((draft) => (draft.login.totp = "steam://JBSWY3DPEHPK3PXP"))).toEqual({})
    expect(login((draft) => (draft.login.totp = "not a key!"))).toHaveProperty(["login.totp"])
    expect(login((draft) => (draft.login.totp = "otpauth://totp/X"))).toHaveProperty(["login.totp"])
    expect(login((draft) => (draft.login.totp = "A"))).toHaveProperty(["login.totp"])
  })

  it("checks websites", () => {
    for (const uri of ["example.org", "https://example.org/login?x=1", "http://10.0.0.1:8080", "androidapp://a.b"]) {
      expect(validUri(uri)).toBe(true)
    }
    for (const uri of ["exa mple.org", "javascript:alert(1)", "https://", "line\nbreak", "tab\tbed"]) {
      expect(validUri(uri)).toBe(false)
    }
    const draft = { ...emptyDraft(CipherType.Login), name: "Item" }
    draft.login.uris[0]!.value = "not a website"
    expect(Object.keys(validateDraft(draft, null))).toEqual([`login.uris.${draft.login.uris[0]!.id}`])
  })

  it("makes only http(s) websites clickable", () => {
    expect(safeHref("example.org")).toBe("https://example.org/")
    expect(safeHref("http://example.org")).toBe("http://example.org/")
    expect(safeHref("javascript://alert(1)")).toBeNull()
    expect(safeHref("data://text/html,hi")).toBeNull()
    expect(safeHref("androidapp://a.b")).toBeNull()
  })

  it("checks card expiry, number and code", () => {
    const card = (patch: Partial<ItemDraft["card"]>) =>
      validateDraft({ ...emptyDraft(CipherType.Card), name: "Card", card: { ...emptyDraft(3).card, ...patch } }, null)
    expect(card({ expMonth: "7", expYear: "2029", number: "4111 1111 1111 1111", code: "123" })).toEqual({})
    expect(card({ expMonth: "13" })).toHaveProperty(["card.expMonth"])
    expect(card({ expMonth: "0" })).toHaveProperty(["card.expMonth"])
    expect(card({ expYear: "29" })).toHaveProperty(["card.expYear"])
    expect(card({ expYear: "1800" })).toHaveProperty(["card.expYear"])
    expect(card({ number: "4111-x" })).toHaveProperty(["card.number"])
    expect(card({ code: "12" })).toHaveProperty(["card.code"])
  })

  it("enforces the encrypted length limits", () => {
    expect(login((draft) => (draft.name = "a".repeat(700)))).toHaveProperty("name")
    expect(login((draft) => (draft.name = "a".repeat(600)))).toEqual({})
    expect(login((draft) => (draft.notes = "a".repeat(7400)))).toEqual({})
    expect(login((draft) => (draft.notes = "a".repeat(7500)))).toHaveProperty("notes")
  })

  it("doesn't block saving over a stored value it wouldn't accept, if the user left it alone", async () => {
    const { original } = await edit(() => {})
    const stored = { ...original, login: { ...original.login, totp: "not a key!" } }
    expect(validateDraft({ ...stored, name: "Renamed" }, stored)).toEqual({})
    expect(validateDraft({ ...stored, login: { ...stored.login, totp: "still not a key!" } }, stored)).toHaveProperty([
      "login.totp",
    ])
  })
})

describe("draftChanged", () => {
  it("ignores list keys and notices real changes", async () => {
    const { original } = await edit(() => {})
    const copy = structuredClone(original)
    copy.login.uris = copy.login.uris.map((uri) => ({ ...uri, id: draftId() }))
    expect(draftChanged(original, copy)).toBe(false)
    copy.login.uris.reverse()
    expect(draftChanged(original, copy)).toBe(true)
  })
})
