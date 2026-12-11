// A build that requires item keys (`VITE_REQUIRE_ITEM_KEYS`, the published image) sends no keyless item, whatever the
// server reports (A-08).
import * as node from "node:crypto"

import { afterEach, describe, expect, it, vi } from "vite-plus/test"

import { CipherType } from "@/lib/api/types"
import { type SymmetricKey, importSymmetricKey } from "@/lib/crypto/symmetric-key"

let userKey: SymmetricKey
const sent: string[] = []

vi.mock("@/lib/build-config", () => ({ SSO_ONLY: true, REQUIRE_ITEM_KEYS: true }))
vi.mock("@/lib/session", () => ({
  getKeys: () => ({ userKey, privateKey: null, localPasswordHash: "", pinKey: null }),
  getStatus: () => "unlocked",
  getEmail: () => "tester@example.org",
  authedFetch: async (path: string, init?: RequestInit) => {
    sent.push(`${init?.method ?? "GET"} ${path}`)
    return { id: "new" }
  },
}))

const { emptyDraft } = await import("./draft")
const { ItemKeysRefusedError, resetItemKeySupport } = await import("./item-key")
const { createItem } = await import("./mutations")

const vault = {
  userId: "user-1",
  organizationKeys: {},
  items: [],
  folders: [],
  organizations: [],
  collections: [],
  policies: [],
  departedOrganizations: [],
}

describe("a build that requires item keys", () => {
  afterEach(() => {
    vi.unstubAllGlobals()
    resetItemKeySupport()
    sent.length = 0
  })

  it("refuses to create an item on a server that reports no item keys, sending nothing", async () => {
    userKey = await importSymmetricKey(new Uint8Array(node.randomBytes(64)))
    vi.stubGlobal("fetch", async () => new Response(JSON.stringify({ version: "2023.1.0" })))
    const draft = { ...emptyDraft(CipherType.SecureNote), name: "Note" }
    await expect(createItem(draft, vault)).rejects.toBeInstanceOf(ItemKeysRefusedError)
    expect(sent).toEqual([])
  })

  it("creates it with a key of its own where the server stores them", async () => {
    userKey = await importSymmetricKey(new Uint8Array(node.randomBytes(64)))
    vi.stubGlobal("fetch", async () => new Response(JSON.stringify({ version: "2026.6.0" })))
    await createItem({ ...emptyDraft(CipherType.SecureNote), name: "Note" }, vault)
    expect(sent).toEqual(["POST /api/ciphers"])
  })
})
