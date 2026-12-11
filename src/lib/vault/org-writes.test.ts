// The order of a move into an organization: the move guard (`share-guard.ts`, NEW-3) refuses before the first-write
// gate (`org-guard.ts`, F4) asks anything, so a refused move records no confirmation and sends nothing.
import * as node from "node:crypto"

import { afterEach, beforeEach, describe, expect, it, vi } from "vite-plus/test"

import { type Cipher, CipherType } from "@/lib/api/types"
import { encryptString } from "@/lib/crypto/enc-string"
import { type SymmetricKey, importSymmetricKey } from "@/lib/crypto/symmetric-key"

let userKey: SymmetricKey
const sent: string[] = []
const orgWriteKey = vi.fn()

vi.mock("@/lib/session", () => ({
  getKeys: () => ({ userKey, privateKey: null, localPasswordHash: "" }),
  authedFetch: (path: string, init?: RequestInit) => {
    sent.push(`${init?.method ?? "GET"} ${path}`)
    return Promise.reject(new Error("No server in this test"))
  },
}))
vi.mock("./org-guard", () => ({ orgWriteKey }))

const { decryptCipher } = await import("./decrypt")
const { shareItem } = await import("./org-writes")
const { ShareRefusedError } = await import("./share")

const vault = {
  userId: "user-1",
  organizationKeys: {},
  items: [],
  folders: [],
  organizations: [],
  collections: [
    { id: "col-1", organizationId: "org-1", name: "Social", readOnly: false, hidePasswords: false, manage: false },
  ],
  policies: [],
  departedOrganizations: [],
} as unknown as Parameters<typeof shareItem>[1]

async function personalItem(extra: Partial<Cipher> = {}): Promise<Cipher> {
  return {
    id: "item-1",
    type: CipherType.Login,
    organizationId: null,
    folderId: null,
    name: await encryptString("Webmail", userKey),
    notes: null,
    favorite: false,
    reprompt: 0,
    revisionDate: "2026-12-01T10:00:00.000Z",
    deletedDate: null,
    login: { username: await encryptString("someone", userKey), password: null, totp: null, uris: [] },
    fields: null,
    passwordHistory: null,
    attachments: [],
    ...extra,
  }
}

describe("moving an item into an organization", () => {
  beforeEach(async () => {
    userKey = await importSymmetricKey(new Uint8Array(node.randomBytes(64)))
    sent.length = 0
    orgWriteKey.mockReset()
  })
  afterEach(() => vi.clearAllMocks())

  it("refuses an item with planted encrypted data before asking to confirm the organization", async () => {
    // Another item's password, copied by the server into a field this client doesn't show.
    const planted = await personalItem({
      futureTopLevel: await encryptString("another item's password", userKey),
    } as Partial<Cipher>)
    const item = await decryptCipher(planted, userKey)
    await expect(shareItem(item, vault, { organizationId: "org-1", collectionIds: ["col-1"] })).rejects.toBeInstanceOf(
      ShareRefusedError
    )
    expect(orgWriteKey).not.toHaveBeenCalled()
    expect(sent).toEqual([])
  })

  it("asks the guardrail for the key of a move it doesn't refuse", async () => {
    orgWriteKey.mockRejectedValue(new Error("cancelled"))
    const item = await decryptCipher(await personalItem(), userKey)
    await expect(shareItem(item, vault, { organizationId: "org-1", collectionIds: ["col-1"] })).rejects.toThrow(
      "cancelled"
    )
    expect(orgWriteKey).toHaveBeenCalledWith(vault, "org-1")
    expect(sent).toEqual([])
  })
})
