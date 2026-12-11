// The order of an edit with its version history, against an in-memory server: the history file is written before
// the edit, replaces the old file only once the edit has landed, and is removed when the edit is refused, so no
// version describes a change that never happened.
import * as node from "node:crypto"

import { afterEach, beforeEach, describe, expect, it, vi } from "vite-plus/test"

import { ApiError } from "@/lib/api/client"
import { type Cipher, CipherType } from "@/lib/api/types"
import { encryptString } from "@/lib/crypto/enc-string"
import { type SymmetricKey, importSymmetricKey } from "@/lib/crypto/symmetric-key"

const raw = node.randomBytes(64)
let userKey: SymmetricKey

vi.mock("@/lib/session", () => ({
  getKeys: () => ({ userKey, privateKey: null, localPasswordHash: "" }),
  getEmail: () => "tester@example.org",
  authedFetch: (path: string, init?: RequestInit) => server.handle(path, init),
}))

const { decryptCipher } = await import("./decrypt")
const { decryptDraft } = await import("./draft")
const { HISTORY_FILE_NAME } = await import("./history")
const { loadHistory } = await import("./history-store")
const { ConflictError, updateItem } = await import("./mutations")
const { loadItemHistory, restoreVersion } = await import("./restore")

type PutMode = "ok" | "refuse" | "lost-after-saving" | "lost-before-saving"

/** Just enough of Vaultwarden's cipher and attachment API, recording every call in order. */
class FakeServer {
  cipher!: Cipher
  files = new Map<string, Uint8Array>()
  calls: string[] = []
  putMode: PutMode = "ok"
  attachmentsEnabled = true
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
      const body = JSON.parse(init.body as string) as Cipher
      this.cipher = { ...this.cipher, ...body, id, revisionDate: this.tick(), attachments: this.cipher.attachments }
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
  vi.stubGlobal("fetch", (input: string) => Promise.resolve(server.download(input)))
}

const vault = () => ({
  userId: "user-1",
  organizationKeys: {},
  items: [],
  folders: [],
  organizations: [],
  collections: [],
  policies: [],
})

/** Edits the password as the item form would, from the item as the server has it now. */
async function editPassword(password: string) {
  const item = await decryptCipher(structuredClone(server.cipher), userKey)
  const original = await decryptDraft(item.encrypted, userKey)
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
