// The order of an edit with its version history, against an in-memory server: the history file is written before
// the edit, replaces the old file only once the edit has landed, and is removed when the edit is refused, so no
// version describes a change that never happened.
import * as node from "node:crypto"

import { afterEach, beforeEach, describe, expect, it, vi } from "vite-plus/test"

import { ApiError } from "@/lib/api/client"
import { type Cipher, CipherType, FieldType } from "@/lib/api/types"
import { encryptBytes, encryptString } from "@/lib/crypto/enc-string"
import { type SymmetricKey, importSymmetricKey } from "@/lib/crypto/symmetric-key"

const raw = node.randomBytes(64)
let userKey: SymmetricKey

vi.mock("@/lib/session", () => ({
  getKeys: () => ({ userKey, privateKey: null, localPasswordHash: "" }),
  getStatus: () => "unlocked",
  getEmail: () => "tester@example.org",
  authedFetch: (path: string, init?: RequestInit) => server.handle(path, init),
}))

const { cipherKey, decryptCipher } = await import("./decrypt")
const { decryptDraft } = await import("./draft")
const { HISTORY_FILE_NAME } = await import("./history")
const { loadHistory } = await import("./history-store")
const { ConflictError, updateItem } = await import("./mutations")
const { resetItemKeySupport } = await import("./item-key")
const { loadItemHistory, restoreVersion } = await import("./restore")
const { decryptUri } = await import("./uri-checksum")

type PutMode = "ok" | "refuse" | "lost-after-saving" | "lost-before-saving"

/** Just enough of Vaultwarden's cipher and attachment API, recording every call in order. */
class FakeServer {
  cipher!: Cipher
  files = new Map<string, Uint8Array>()
  calls: string[] = []
  putMode: PutMode = "ok"
  attachmentsEnabled = true
  /** What `/api/config` reports: older than 2024.2.0, the server doesn't store item keys. */
  version = "2023.1.0"
  /** The body of the last PUT, as sent. */
  lastPut: Record<string, unknown> | null = null
  #clock = Date.parse("2026-12-10T10:00:00.000Z")

  tick(): string {
    this.#clock += 1000
    return new Date(this.#clock).toISOString().replace("Z", "123Z")
  }

  async handle(path: string, init: RequestInit = {}): Promise<unknown> {
    const method = init.method ?? "GET"
    const id = this.cipher.id
    const base = `/api/ciphers/${id}`
    this.calls.push(`${method} ${path.replace(id, ":id").replace(/attachment\/(?!v2)[\w-]+/, "attachment/:file")}`)
    if (method === "GET" && path === base) return structuredClone(this.cipher)
    if (method === "PUT" && path === base) {
      if (this.putMode === "refuse") throw new ApiError(400, "The client copy of this cipher is out of date.", null)
      if (this.putMode === "lost-before-saving") throw new TypeError("Failed to fetch")
      const { attachments2, ...body } = JSON.parse(init.body as string) as Cipher & {
        attachments2?: Record<string, { fileName: string; key: string }>
      }
      this.lastPut = { ...body, attachments2 }
      // Like Vaultwarden: attachments named in `attachments2` get their key and name replaced, unknown ones are skipped.
      const attachments = (this.cipher.attachments ?? []).map((attachment) =>
        attachments2?.[attachment.id] ? { ...attachment, ...attachments2[attachment.id] } : attachment
      )
      this.cipher = { ...this.cipher, ...body, id, revisionDate: this.tick(), attachments }
      if (this.putMode === "lost-after-saving") throw new TypeError("Failed to fetch")
      return structuredClone(this.cipher)
    }
    if (method === "POST" && path === `${base}/attachment/v2`) {
      if (!this.attachmentsEnabled) throw new ApiError(400, "Attachments are disabled", null)
      const body = JSON.parse(init.body as string) as { key: string; fileName: string; fileSize: number }
      const attachmentId = node.randomBytes(10).toString("hex")
      this.cipher.attachments = [
        ...(this.cipher.attachments ?? []),
        { id: attachmentId, fileName: body.fileName, key: body.key, size: String(body.fileSize) },
      ]
      return { attachmentId, fileUploadType: 0 }
    }
    const file = /\/attachment\/([\w-]+)$/.exec(path)?.[1]
    if (file && method === "POST") {
      const data = (init.body as FormData).get("data") as Blob
      this.files.set(file, new Uint8Array(await data.arrayBuffer()))
      return null
    }
    if (file && method === "GET") return { url: `https://vault.example.org/attachments/${id}/${file}?token=t0k.en` }
    if (file && method === "DELETE") {
      this.cipher.attachments = (this.cipher.attachments ?? []).filter((attachment) => attachment.id !== file)
      this.files.delete(file)
      return null
    }
    throw new Error(`Unexpected call ${method} ${path}`)
  }

  download(path: string): Response {
    this.calls.push("GET /attachments/:file")
    const file = /^\/attachments\/[\w-]+\/([\w-]+)\?token=t0k\.en$/.exec(path)?.[1]
    const bytes = file ? this.files.get(file) : undefined
    return bytes ? new Response(new Uint8Array(bytes)) : new Response("", { status: 404 })
  }
}

let server: FakeServer

async function setup() {
  userKey = await importSymmetricKey(new Uint8Array(raw))
  server = new FakeServer()
  server.cipher = {
    id: "5f0c2a8e-1111-4a4a-9b9b-000000000001",
    type: CipherType.Login,
    organizationId: null,
    folderId: null,
    name: await encryptString("GitHub", userKey),
    notes: null,
    favorite: false,
    reprompt: 0,
    revisionDate: server.tick(),
    deletedDate: null,
    login: { username: await encryptString("bot", userKey), password: await encryptString("v1", userKey), totp: null },
    fields: null,
    passwordHistory: null,
    attachments: [],
  }
  resetItemKeySupport()
  vi.stubGlobal("fetch", (input: string) =>
    Promise.resolve(
      input === "/api/config" ? new Response(JSON.stringify({ version: server.version })) : server.download(input)
    )
  )
}

const vault = () => ({
  userId: "user-1",
  organizationKeys: {},
  items: [],
  folders: [],
  organizations: [],
  collections: [],
  policies: [],
  departedOrganizations: [],
})

/** Edits the password as the item form would, from the item as the server has it now. */
async function editPassword(password: string) {
  const item = await decryptCipher(structuredClone(server.cipher), userKey)
  const original = await decryptDraft(item.encrypted, await cipherKey(item.encrypted, userKey))
  const draft = structuredClone(original)
  draft.login.password = password
  return updateItem(item, original, draft, vault())
}

const historyFiles = () => server.cipher.attachments ?? []
const versions = async () => (await loadHistory(server.cipher, userKey)).versions

describe("an edit with version history", () => {
  beforeEach(setup)
  afterEach(() => vi.unstubAllGlobals())

  it("writes the version before the edit and replaces the old file after it", async () => {
    await editPassword("v2")
    server.calls = []
    const saved = await editPassword("v3")

    const put = server.calls.indexOf("PUT /api/ciphers/:id")
    const upload = server.calls.indexOf("POST /api/ciphers/:id/attachment/:file")
    const remove = server.calls.indexOf("DELETE /api/ciphers/:id/attachment/:file")
    expect(server.calls.indexOf("POST /api/ciphers/:id/attachment/v2")).toBeLessThan(upload)
    expect(upload).toBeLessThan(put)
    expect(put).toBeLessThan(remove)
    expect(saved.history).toBe("saved")
    expect(saved.before?.login?.password).toBe("v2")

    expect(historyFiles()).toHaveLength(1)
    expect(saved.cipher.attachments?.map((attachment) => attachment.id)).toEqual(historyFiles().map((file) => file.id))
    const list = await versions()
    expect(list.map((entry) => entry.snapshot.login?.password)).toEqual(["v2", "v1"])
    expect(list[0]).toMatchObject({ author: { id: "user-1", email: "tester@example.org" } })
  })

  it("removes the new version when the edit is refused, leaving the old file as it was", async () => {
    await editPassword("v2")
    const before = historyFiles().map((file) => file.id)
    server.putMode = "refuse"
    await expect(editPassword("v3")).rejects.toBeInstanceOf(ConflictError)

    expect(server.calls.slice(-1)).toEqual(["DELETE /api/ciphers/:id/attachment/:file"])
    expect(historyFiles().map((file) => file.id)).toEqual(before)
    expect((await versions()).map((entry) => entry.snapshot.login?.password)).toEqual(["v1"])
  })

  it("asks the server when the answer was lost, and keeps the version only if the edit landed", async () => {
    server.putMode = "lost-before-saving"
    await expect(editPassword("v2")).rejects.toThrow(TypeError)
    expect(historyFiles()).toHaveLength(0)

    server.putMode = "lost-after-saving"
    await expect(editPassword("v2")).rejects.toThrow(TypeError)
    expect(historyFiles()).toHaveLength(1)
    expect((await versions()).map((entry) => entry.snapshot.login?.password)).toEqual(["v1"])
  })

  it("doesn't show a version left behind by an edit that never landed", async () => {
    await editPassword("v2")
    // The cleanup of a refused edit couldn't run (the tab was closed): both files remain.
    server.putMode = "refuse"
    const remove = server.handle.bind(server)
    server.handle = async (path, init) => {
      if (init?.method === "DELETE") throw new TypeError("Failed to fetch")
      return remove(path, init)
    }
    await expect(editPassword("v3")).rejects.toThrow()
    expect(historyFiles()).toHaveLength(2)

    const item = await decryptCipher(structuredClone(server.cipher), userKey)
    const history = await loadItemHistory(item, vault())
    expect(history.versions.map((entry) => entry.snapshot.login?.password)).toEqual(["v1"])
  })

  it("still saves when the history can't be written, and says so", async () => {
    server.attachmentsEnabled = false
    const saved = await editPassword("v2")
    expect(saved.history).toBe("failed")
    expect(saved.before?.login?.password).toBe("v1")
    expect(server.cipher.revisionDate).toBe(saved.cipher.revisionDate)
  })

  it("restores a version through the same path, adding a version of its own", async () => {
    await editPassword("v2")
    await editPassword("v3")
    const item = await decryptCipher(structuredClone(server.cipher), userKey)
    const history = await loadItemHistory(item, vault())
    const v1 = history.versions.at(-1)!
    const restored = await restoreVersion(item, vault(), v1.snapshot)
    expect(restored.history).toBe("saved")

    const after = await decryptCipher(structuredClone(server.cipher), userKey)
    expect(after.login?.password).toBe("v1")
    expect((await versions()).map((entry) => entry.snapshot.login?.password)).toEqual(["v3", "v2", "v1"])
    // Bitwarden's password history recorded each replaced password as well.
    expect(server.cipher.passwordHistory).toHaveLength(3)
    expect(historyFiles()).toHaveLength(1)
  })

  it("finds the history by its encrypted name and ignores other attachments", async () => {
    await editPassword("v2")
    server.cipher.attachments!.push({
      id: "other",
      fileName: await encryptString("invoice.pdf", userKey),
      key: null,
      size: "10",
    })
    expect((await versions()).length).toBe(1)
    const names = await Promise.all(
      historyFiles().map(async (file) =>
        (await import("@/lib/crypto/enc-string")).decryptString(file.fileName!, userKey)
      )
    )
    expect(names).toEqual([HISTORY_FILE_NAME, "invoice.pdf"])
  })
})

describe("an edit that gives an item its own key", () => {
  beforeEach(setup)
  afterEach(() => vi.unstubAllGlobals())

  /** Moves to a server that stores item keys. */
  function upgrade() {
    server.version = "2026.6.0"
    resetItemKeySupport()
  }

  it("re-encrypts the item under a new key, writing the version under it before the edit", async () => {
    await editPassword("v2")
    const oldFile = historyFiles()[0]!.id
    upgrade()
    server.calls = []
    const saved = await editPassword("v3")
    expect(saved.history).toBe("saved")

    // The same order as any edit: the new file, then the edit, then the old file goes.
    const calls = server.calls.filter((call) => !call.startsWith("GET"))
    expect(calls).toEqual([
      "POST /api/ciphers/:id/attachment/v2",
      "POST /api/ciphers/:id/attachment/:file",
      "PUT /api/ciphers/:id",
      "DELETE /api/ciphers/:id/attachment/:file",
    ])

    // The item now has a 64-byte key of its own under the user key, and its values are under that key.
    expect(server.cipher.key).toBeTruthy()
    const itemKey = await cipherKey(server.cipher, userKey)
    const { decryptBytes, decryptString } = await import("@/lib/crypto/enc-string")
    expect(await decryptBytes(server.cipher.key!, userKey)).toHaveLength(64)
    expect(await decryptString(server.cipher.name, itemKey)).toBe("GitHub")
    await expect(decryptString(server.cipher.name, userKey)).rejects.toThrow()
    const item = await decryptCipher(structuredClone(server.cipher), userKey)
    expect(item.login?.password).toBe("v3")
    // The previous password, in Bitwarden's password history, moved to the item key with everything else.
    expect(await decryptString(server.cipher.passwordHistory![1]!.password, itemKey)).toBe("v1")

    // The old file was re-wrapped with the edit (and then replaced); the new one was written under the item key.
    expect(Object.keys(server.lastPut?.attachments2 as object)).toEqual([oldFile])
    expect(historyFiles()).toHaveLength(1)
    expect((await loadHistory(server.cipher, itemKey)).versions.map((entry) => entry.snapshot.login?.password)).toEqual(
      ["v2", "v1"]
    )

    // The next edit keeps the key: no new key, nothing re-wrapped.
    const key = server.cipher.key
    await editPassword("v4")
    expect(server.cipher.key).toBe(key)
    expect(server.lastPut?.attachments2).toBeUndefined()
    expect((await loadHistory(server.cipher, itemKey)).versions.map((entry) => entry.snapshot.login?.password)).toEqual(
      ["v3", "v2", "v1"]
    )
  })

  it("leaves the item and its history as they were when the edit is refused", async () => {
    await editPassword("v2")
    const before = structuredClone(server.cipher)
    upgrade()
    server.putMode = "refuse"
    await expect(editPassword("v3")).rejects.toBeInstanceOf(ConflictError)
    expect(server.cipher).toEqual(before)
    expect((await versions()).map((entry) => entry.snapshot.login?.password)).toEqual(["v1"])
  })

  it("deletes the history file a refused edit couldn't, at the next edit, which then gives the item its key", async () => {
    await editPassword("v2")
    upgrade()
    server.putMode = "refuse"
    const handle = server.handle.bind(server)
    let deletesFail = true
    server.handle = async (path, init) => {
      if (init?.method === "DELETE" && deletesFail) throw new TypeError("Failed to fetch")
      return handle(path, init)
    }
    const errors = console.error
    console.error = () => undefined
    try {
      await expect(editPassword("v3")).rejects.toBeInstanceOf(ConflictError)
    } finally {
      console.error = errors
    }
    // Left behind: a file under the item key the refused edit would have given the item, which no one can open.
    expect(historyFiles()).toHaveLength(2)
    expect(server.cipher.key).toBeFalsy()

    server.putMode = "ok"
    deletesFail = false
    server.calls = []
    await editPassword("v3")
    expect(server.calls.filter((call) => !call.startsWith("GET"))[0]).toBe("DELETE /api/ciphers/:id/attachment/:file")
    expect(server.cipher.key).toBeTruthy()
    const itemKey = await cipherKey(server.cipher, userKey)
    expect(historyFiles()).toHaveLength(1)
    expect((await loadHistory(server.cipher, itemKey)).versions.map((entry) => entry.snapshot.login?.password)).toEqual(
      ["v2", "v1"]
    )
  })

  /**
   * Two websites: a genuine one with its checksum, and the item's password, which the server moved into a second
   * website without a checksum (F3). Both under the user key, as on any item without a key of its own.
   */
  async function withMovedWebsite() {
    const sha256 = (text: string) => node.createHash("sha256").update(text, "utf8").digest("base64")
    const genuine = await encryptString("https://github.com", userKey)
    server.cipher.login = {
      ...server.cipher.login!,
      uri: genuine,
      uris: [
        { uri: genuine, uriChecksum: await encryptString(sha256("https://github.com"), userKey), match: null },
        { uri: server.cipher.login!.password, uriChecksum: null, match: null },
      ],
    }
  }

  /** The item's websites as the client reads them after the edit, under its new key. */
  async function websitesNow() {
    expect(server.cipher.key).toBeTruthy()
    const itemKey = await cipherKey(server.cipher, userKey)
    return Promise.all((server.cipher.login?.uris ?? []).map((entry) => decryptUri(entry, itemKey)))
  }

  it("doesn't vouch for a website the server moved there (F3)", async () => {
    await withMovedWebsite()
    upgrade()
    await editPassword("v2")
    expect(await websitesNow()).toEqual([
      { uri: "https://github.com", integrity: "verified" },
      // The moved value is still shown, as before the edit, but never verified, so never sent to the icon service.
      { uri: "v1", integrity: "unchecked" },
    ])
    expect((await decryptCipher(structuredClone(server.cipher), userKey)).login?.uriVerified).toEqual([true, false])
  })

  it("gives a fresh checksum to the websites the user typed, and only to them", async () => {
    await withMovedWebsite()
    upgrade()
    const item = await decryptCipher(structuredClone(server.cipher), userKey)
    const original = await decryptDraft(item.encrypted, await cipherKey(item.encrypted, userKey))
    const draft = structuredClone(original)
    draft.login.uris[0]!.value = "https://github.com/login"
    draft.login.uris.push({ id: "typed", value: "https://example.org", source: null })
    await updateItem(item, original, draft, vault())

    expect(await websitesNow()).toEqual([
      { uri: "https://github.com/login", integrity: "verified" },
      { uri: "v1", integrity: "unchecked" },
      { uri: "https://example.org", integrity: "verified" },
    ])
  })

  it.each([
    [
      "an attachment holding another item's key",
      async () => {
        server.cipher.attachments = [
          {
            id: "planted",
            fileName: await encryptString(HISTORY_FILE_NAME, userKey),
            key: await encryptString("another item's key", userKey),
            size: "10",
          },
        ]
      },
    ],
    [
      "a passkey",
      async () => {
        server.cipher.login = {
          ...server.cipher.login!,
          fido2Credentials: [{ keyValue: await encryptString("the account's private key", userKey) }],
        }
      },
    ],
    [
      "another type's section",
      async () => {
        server.cipher.identity = { ssn: await encryptString("another item's password", userKey) }
      },
    ],
    [
      // The password history is decrypted only when opened, so the item view shows the item as usual (B-1).
      "the account's private key in its password history",
      async () => {
        server.cipher.passwordHistory = [
          { password: await encryptBytes(new Uint8Array(node.randomBytes(1200)), userKey), lastUsedDate: "2026-01-01" },
        ]
      },
    ],
    [
      "control characters in a hidden field",
      async () => {
        server.cipher.fields = [
          {
            type: FieldType.Hidden,
            name: await encryptString("PIN", userKey),
            value: await encryptString("\u0001\u0002\u0003", userKey),
            linkedId: null,
          },
        ]
      },
    ],
  ])("doesn't give a key to an item holding %s, so nothing planted is laundered (A-01)", async (_, plant) => {
    await plant()
    const planted = structuredClone(server.cipher)
    upgrade()
    const saved = await editPassword("v2")
    // Edited without the migration: everything the user didn't change keeps its ciphertext under the user key.
    expect(saved.cipher.key ?? null).toBeNull()
    expect(server.lastPut?.attachments2).toBeUndefined()
    expect(server.lastPut?.identity ?? null).toEqual(planted.identity ?? null)
    expect((server.lastPut?.login as Cipher["login"])?.fido2Credentials).toEqual(planted.login?.fido2Credentials)
    expect((await decryptCipher(structuredClone(server.cipher), userKey)).login?.password).toBe("v2")
  })

  it("restores a website the server moved there without vouching for it, and a verified one with a checksum (A-05)", async () => {
    await withMovedWebsite()
    // The user removes both websites and changes the password: the version before records them, one verified.
    const item = await decryptCipher(structuredClone(server.cipher), userKey)
    const original = await decryptDraft(item.encrypted, await cipherKey(item.encrypted, userKey))
    const draft = structuredClone(original)
    draft.login.uris = []
    draft.login.password = "v2"
    await updateItem(item, original, draft, vault())
    const edited = await decryptCipher(structuredClone(server.cipher), userKey)
    const [before] = (await loadItemHistory(edited, vault())).versions
    expect(before?.snapshot.login).toMatchObject({ uris: ["https://github.com", "v1"], uriVerified: [true, false] })

    // Restoring the version brings both back: only the verified one gets a checksum again.
    await restoreVersion(edited, vault(), before!.snapshot)
    const restored = await decryptCipher(structuredClone(server.cipher), userKey)
    expect(restored.login?.password).toBe("v1")
    const websites = await Promise.all((server.cipher.login?.uris ?? []).map((entry) => decryptUri(entry, userKey)))
    expect(websites).toEqual([
      { uri: "https://github.com", integrity: "verified" },
      { uri: "v1", integrity: "unchecked" },
    ])
  })

  it("still saves, without a key, an item that can't be re-encrypted faithfully", async () => {
    server.cipher.attachments = [
      { id: "legacy", fileName: await encryptString("scan.pdf", userKey), key: null, size: "10" },
    ]
    upgrade()
    const errors = console.error
    console.error = () => undefined
    try {
      const saved = await editPassword("v2")
      expect(saved.cipher.key ?? null).toBeNull()
    } finally {
      console.error = errors
    }
    expect((await decryptCipher(structuredClone(server.cipher), userKey)).login?.password).toBe("v2")
    expect(server.lastPut?.attachments2).toBeUndefined()
  })
})
