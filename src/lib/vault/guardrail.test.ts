// Every write that encrypts under an organization key, or changes an organization item's collections, takes the key
// from `orgWriteKey` (`org-guard.ts`), and only an item's stored owner decides whose key that is: checked here with a
// fake guardrail, no server. A refusal from the guardrail sends nothing.
import * as node from "node:crypto"

import { afterEach, beforeEach, describe, expect, it, vi } from "vite-plus/test"

import { type Cipher, CipherType } from "@/lib/api/types"
import { decryptString, encryptString } from "@/lib/crypto/enc-string"
import { type SymmetricKey, importSymmetricKey } from "@/lib/crypto/symmetric-key"

let userKey: SymmetricKey
let orgKey: SymmetricKey
const sent: { call: string; body: Record<string, unknown> | null }[] = []
let stored: Cipher
const orgWriteKey = vi.fn()

vi.mock("@/lib/session", () => ({
  // No private key: an organization key can only come from the (fake) guardrail.
  getKeys: () => ({ userKey, privateKey: null, localPasswordHash: "", pinKey: null }),
  getStatus: () => "unlocked",
  getEmail: () => "tester@example.org",
  authedFetch: async (path: string, init: RequestInit = {}) => {
    const call = `${init.method ?? "GET"} ${path}`
    sent.push({ call, body: typeof init.body === "string" ? JSON.parse(init.body) : null })
    if (call === `GET /api/ciphers/${stored.id}`) return structuredClone(stored)
    if (call === `PUT /api/ciphers/${stored.id}`)
      return { ...structuredClone(stored), ...JSON.parse(init.body as string) }
    if (call === `PUT /api/ciphers/${stored.id}/collections`) return structuredClone(stored)
    throw new Error(`Unexpected ${call}`)
  },
}))
vi.mock("./org-guard", () => ({ orgWriteKey }))
vi.mock("./item-key", async (original) => ({
  ...(await original<typeof import("./item-key")>()),
  itemKeysEnabled: async () => false,
}))
vi.mock("./history-store", () => ({
  removeOrphanedHistory: async (_id: string, attachments: unknown) => attachments,
  prepareHistory: async () => {
    throw new Error("No history in this test")
  },
}))

const { decryptCipher } = await import("./decrypt")
const { decryptDraft } = await import("./draft")
const { updateItem } = await import("./mutations")
const { updateItemCollections } = await import("./org-writes")
const { buildCipherRequest } = await import("./payload")

const ORG = "6f1c0a4e-0000-4000-8000-000000000001"
const vault = {
  userId: "user-1",
  organizationKeys: { [ORG]: "4.wrapped-for-this-account" },
  items: [],
  folders: [],
  organizations: [{ id: ORG, name: "PoliNetwork", role: 2 }],
  collections: [
    { id: "col-1", organizationId: ORG, name: "Social", readOnly: false, hidePasswords: false, manage: false },
    { id: "col-2", organizationId: ORG, name: "Board", readOnly: false, hidePasswords: false, manage: false },
  ],
  policies: [],
  departedOrganizations: [],
} as unknown as Parameters<typeof updateItem>[3]

async function item(organizationId: string | null): Promise<Cipher> {
  const key = organizationId ? orgKey : userKey
  return {
    id: "5f0c2a8e-1111-4a4a-9b9b-000000000001",
    type: CipherType.Login,
    organizationId,
    collectionIds: organizationId ? ["col-1"] : [],
    folderId: null,
    name: await encryptString("Webmail", key),
    notes: null,
    favorite: false,
    reprompt: 0,
    revisionDate: "2026-12-01T10:00:00.000Z",
    deletedDate: null,
    edit: true,
    viewPassword: true,
    login: { username: await encryptString("someone", key), password: null, totp: null, uris: [] },
    fields: null,
    passwordHistory: null,
    attachments: [],
  } as Cipher
}

/** An edit of the username, as the item form makes it. */
async function editUsername(cipher: Cipher, username: string) {
  stored = cipher
  const view = await decryptCipher(structuredClone(cipher), cipher.organizationId ? orgKey : userKey)
  const original = await decryptDraft(view.encrypted, cipher.organizationId ? orgKey : userKey)
  const draft = structuredClone(original)
  draft.login.username = username
  return updateItem(view, original, draft, vault)
}

const writes = () => sent.filter((entry) => !entry.call.startsWith("GET")).map((entry) => entry.call)

beforeEach(async () => {
  userKey = await importSymmetricKey(new Uint8Array(node.randomBytes(64)))
  orgKey = await importSymmetricKey(new Uint8Array(node.randomBytes(64)))
  sent.length = 0
  orgWriteKey.mockReset()
})
afterEach(() => vi.clearAllMocks())

describe("an edit of an organization's item", () => {
  it("takes the key from the guardrail, for the item's stored organization", async () => {
    orgWriteKey.mockResolvedValue(orgKey)
    await editUsername(await item(ORG), "someone else")
    expect(orgWriteKey).toHaveBeenCalledWith(vault, ORG)
    expect(writes()).toEqual([`PUT /api/ciphers/${stored.id}`])
    const body = sent.at(-1)!.body as unknown as Cipher
    expect(body.organizationId).toBe(ORG)
    expect(await decryptString(body.login!.username!, orgKey)).toBe("someone else")
  })

  it("sends nothing when the guardrail refuses", async () => {
    orgWriteKey.mockRejectedValue(new Error("The key of PoliNetwork changed"))
    await expect(editUsername(await item(ORG), "someone else")).rejects.toThrow("changed")
    expect(writes()).toEqual([])
  })
})

describe("an edit of a personal item", () => {
  it("stays personal and never asks for an organization key", async () => {
    await editUsername(await item(null), "someone else")
    expect(orgWriteKey).not.toHaveBeenCalled()
    expect((sent.at(-1)!.body as unknown as Cipher).organizationId).toBeNull()
  })
})

describe("an edit's owner", () => {
  it("is the stored item's, whatever else is asked for", async () => {
    for (const [owner, asked] of [
      [ORG, "another-org"],
      [ORG, null],
      [null, ORG],
    ] as const) {
      const cipher = await item(owner)
      const draft = await decryptDraft(cipher, owner ? orgKey : userKey)
      const body = await buildCipherRequest({
        draft,
        existing: { cipher, original: structuredClone(draft) },
        key: owner ? orgKey : userKey,
        userId: "user-1",
        now: new Date(),
        newItemOrganizationId: asked,
      })
      expect(body.organizationId).toBe(owner)
    }
  })
})

describe("a change of an organization item's collections", () => {
  it("goes through the guardrail first, and sends nothing when it refuses", async () => {
    stored = await item(ORG)
    const view = await decryptCipher(structuredClone(stored), orgKey)
    orgWriteKey.mockRejectedValue(new Error("Nothing was saved."))
    await expect(updateItemCollections(view, vault, ["col-2"])).rejects.toThrow("Nothing was saved.")
    expect(sent).toEqual([])

    orgWriteKey.mockResolvedValue(orgKey)
    await updateItemCollections(view, vault, ["col-2"])
    expect(orgWriteKey).toHaveBeenLastCalledWith(vault, ORG)
    expect(sent).toEqual([{ call: `PUT /api/ciphers/${stored.id}/collections`, body: { collectionIds: ["col-2"] } }])
  })
})
