// Writes into an organization against a real Vaultwarden, seeded with `pnpm seed` and `pnpm seed:org`: creating in
// a collection, moving a personal item in, changing collections, read-only collections, the personal ownership
// policy and the organization-key guardrail. Opt-in, like `integration.test.ts`:
//   VAULT_TEST_SERVER=http://127.0.0.1:8099 VAULT_TEST_EMAIL=tester@example.org VAULT_TEST_MEMBER_EMAIL=member@…
//   VAULT_TEST_PASSWORD=… pnpm test:integration
// Use test accounts on a disposable server, never a real one.
import * as node from "node:crypto"

import { afterAll, beforeAll, describe, expect, it, vi } from "vite-plus/test"

import { ApiError } from "@/lib/api/client"
import { type Cipher, CipherType, FieldType, type SyncResponse } from "@/lib/api/types"
import { decryptBytes, decryptString, encryptBytes, encryptString } from "@/lib/crypto/enc-string"
import { type Vault, cipherKey, decryptVault, ownerKey } from "@/lib/vault/decrypt"
import { decryptDraft, emptyDraft } from "@/lib/vault/draft"
import { createItem, deleteItemPermanently, updateItem } from "@/lib/vault/mutations"
import { OrgKeyChangedError } from "@/lib/vault/org-trust"
import { createOrgItem, shareItem, updateItemCollections } from "@/lib/vault/org-writes"
import { itemAccess, personalOwnershipRestricted } from "@/lib/vault/organizations"

import { authedFetch, completeSignIn, getKeys, startSignIn } from "./session"

const server = process.env.VAULT_TEST_SERVER
const ownerEmail = process.env.VAULT_TEST_EMAIL ?? ""
const memberEmail = process.env.VAULT_TEST_MEMBER_EMAIL ?? ""
const password = process.env.VAULT_TEST_PASSWORD ?? ""

const realFetch = globalThis.fetch
const serverFetch = (input: string, init?: RequestInit) => realFetch(new URL(input, server), init)

const storage = () => {
  const stored = new Map<string, string>()
  return {
    getItem: (key: string) => stored.get(key) ?? null,
    setItem: (key: string, value: string) => void stored.set(key, value),
    removeItem: (key: string) => void stored.delete(key),
    clear: () => stored.clear(),
  }
}

const json = (body: unknown, method = "POST"): RequestInit => ({
  method,
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify(body),
})

const signInAs = async (email: string) => completeSignIn(await startSignIn(email, password))
const sync = async () => decryptVault(await authedFetch<SyncResponse>("/api/sync?excludeDomains=true"), getKeys())
const raw = (id: string) => authedFetch<Cipher>(`/api/ciphers/${id}`)

function find(vault: Vault, predicate: (item: Vault["items"][number]) => boolean, what: string) {
  const item = vault.items.find(predicate)
  if (!item) throw new Error(`${what} is not in the vault`)
  return item
}
const byName = (vault: Vault, name: string) => find(vault, (item) => item.name === name && !item.deletedDate, name)
const byId = (vault: Vault, id: string) => find(vault, (item) => item.id === id, id)
const organization = (vault: Vault) => {
  const found = vault.organizations.find((entry) => entry.name === "PoliNetwork")
  if (!found) throw new Error("Run `pnpm seed:org` first")
  return found
}
const collectionId = (vault: Vault, name: string) => {
  const found = vault.collections.find((entry) => entry.name === name)
  if (!found) throw new Error(`No collection ${name}`)
  return found.id
}

/** Bitwarden's encrypted file format: type byte (2), IV, MAC, then the AES-CBC ciphertext. */
function encryptFile(data: Buffer, key: Buffer): Buffer {
  const iv = node.randomBytes(16)
  const cipher = node.createCipheriv("aes-256-cbc", key.subarray(0, 32), iv)
  const body = Buffer.concat([cipher.update(data), cipher.final()])
  const mac = node.createHmac("sha256", key.subarray(32)).update(iv).update(body).digest()
  return Buffer.concat([Buffer.from([2]), iv, mac, body])
}

function decryptFile(file: Buffer, key: Buffer): Buffer {
  const iv = file.subarray(1, 17)
  const mac = file.subarray(17, 49)
  const body = file.subarray(49)
  const expected = node.createHmac("sha256", key.subarray(32)).update(iv).update(body).digest()
  if (!node.timingSafeEqual(mac, expected)) throw new Error("Attachment MAC mismatch")
  const decipher = node.createDecipheriv("aes-256-cbc", key.subarray(0, 32), iv)
  return Buffer.concat([decipher.update(body), decipher.final()])
}

/** The attachment's file, opened with its key as the item now stores it, the way any client would. */
async function readAttachment(vault: Vault, cipher: Cipher, attachmentId: string): Promise<Buffer> {
  const attachment = cipher.attachments?.find((entry) => entry.id === attachmentId)
  if (!attachment?.key) throw new Error("No attachment key")
  const itemKey = await cipherKey(cipher, await ownerKey(cipher, vault, getKeys()))
  const attachmentKey = Buffer.from(await decryptBytes(attachment.key, itemKey))
  const { url } = await authedFetch<{ url: string }>(`/api/ciphers/${cipher.id}/attachment/${attachmentId}`)
  // Vaultwarden builds the link from its DOMAIN setting; keep only the path, on the test server.
  const link = new URL(url, server)
  const response = await realFetch(new URL(link.pathname + link.search, server))
  expect(response.ok).toBe(true)
  return decryptFile(Buffer.from(await response.arrayBuffer()), attachmentKey)
}

describe.skipIf(!server || !memberEmail)("organizations, against a Vaultwarden server", () => {
  const created: string[] = []

  beforeAll(() => {
    vi.stubGlobal("fetch", serverFetch)
    vi.stubGlobal("sessionStorage", storage())
    vi.stubGlobal("localStorage", storage())
  })
  afterAll(async () => {
    await signInAs(ownerEmail)
    for (const id of created) await deleteItemPermanently({ id }).catch(() => undefined)
    vi.unstubAllGlobals()
  })

  it("pins the organization key on first sight and reads the member's access", async () => {
    await signInAs(memberEmail)
    const vault = await sync()
    expect(organization(vault).trust).toEqual({ status: "trusted" })
    expect(vault.items.filter((item) => item.broken)).toEqual([])
    expect(personalOwnershipRestricted(vault)).toBe(true)

    const board = byName(vault, "Board minutes")
    expect(itemAccess(board, vault)).toMatchObject({ readOnly: true, canEditCollections: false })
    const bank = byName(vault, "Bank")
    expect(bank.viewPassword).toBe(false)
    expect(itemAccess(bank, vault)).toMatchObject({ readOnly: false, passwordHidden: true })
    // Admins isn't shared with the member at all.
    expect(vault.items.some((item) => item.name === "Proxmox")).toBe(false)
  })

  it("creates an item in a collection, readable by the other members of it", async () => {
    await signInAs(ownerEmail)
    let vault = await sync()
    const draft = emptyDraft(CipherType.Login)
    draft.name = "Created in Social"
    draft.login.username = "social-account"
    draft.login.password = "created-password"
    draft.login.uris[0]!.value = "https://social.example.org"
    const social = collectionId(vault, "Social")
    const cipher = await createOrgItem(draft, vault, {
      organizationId: organization(vault).id,
      collectionIds: [social],
    })
    created.push(cipher.id)
    expect(cipher.organizationId).toBe(organization(vault).id)

    vault = await sync()
    expect(byId(vault, cipher.id)).toMatchObject({ collectionIds: [social], broken: false, name: "Created in Social" })

    await signInAs(memberEmail)
    const memberVault = await sync()
    expect(byId(memberVault, cipher.id)).toMatchObject({
      broken: false,
      login: { username: "social-account", password: "created-password" },
    })
  })

  it("refuses to create without a collection, or in a collection the member can only read", async () => {
    await signInAs(memberEmail)
    const vault = await sync()
    const organizationId = organization(vault).id
    const draft = { ...emptyDraft(CipherType.SecureNote), name: "Not allowed" }
    await expect(createOrgItem(draft, vault, { organizationId, collectionIds: [] })).rejects.toThrow(/at least one/)
    await expect(
      createOrgItem(draft, vault, { organizationId, collectionIds: [collectionId(vault, "Board")] })
    ).rejects.toThrow(/can't add items/)

    // The server refuses it too, when asked directly.
    const key = getKeys()
    const orgKey = await ownerKey({ organizationId }, vault, key)
    const direct = authedFetch(
      "/api/ciphers/create",
      json({
        cipher: {
          type: CipherType.SecureNote,
          organizationId,
          name: await encryptString("Not allowed", orgKey),
          notes: null,
          secureNote: { type: 0 },
          favorite: false,
          reprompt: 0,
          folderId: null,
          encryptedFor: vault.userId,
        },
        collectionIds: [collectionId(vault, "Board")],
      })
    )
    await expect(direct).rejects.toBeInstanceOf(ApiError)
  })

  it("refuses edits to an item of a read-only collection", async () => {
    await signInAs(memberEmail)
    const vault = await sync()
    const board = byName(vault, "Board minutes")
    const key = await cipherKey(board.encrypted, await ownerKey(board.encrypted, vault, getKeys()))
    const original = await decryptDraft(board.encrypted, key)
    await expect(updateItem(board, original, { ...original, notes: "Changed" }, vault)).rejects.toThrow(/can't edit/)
    // Asked directly, the server refuses as well.
    const direct = authedFetch(
      `/api/ciphers/${board.id}`,
      json({ ...board.encrypted, notes: await encryptString("Changed", key), encryptedFor: vault.userId }, "PUT")
    )
    await expect(direct).rejects.toThrow(/not write accessible/)
  })

  it("keeps personal items out under the personal ownership policy", async () => {
    await signInAs(memberEmail)
    const vault = await sync()
    await expect(
      createItem({ ...emptyDraft(CipherType.SecureNote), name: "Personal under policy" }, vault)
    ).rejects.toThrow(/Enterprise Policy/)
  })

  it("moves a personal item into the organization, keeping what it doesn't model and its attachment", async () => {
    await signInAs(ownerEmail)
    let vault = await sync()
    const userKey = getKeys().userKey
    const e = (text: string) => encryptString(text, userKey)
    const personal = await authedFetch<Cipher>(
      "/api/ciphers",
      json({
        encryptedFor: vault.userId,
        type: CipherType.Login,
        name: await e("Moved to the organization"),
        notes: await e("Notes travel too"),
        favorite: true,
        reprompt: 0,
        folderId: null,
        organizationId: null,
        login: {
          username: await e("mover"),
          password: await e("current"),
          totp: await e("JBSWY3DPEHPK3PXP"),
          uris: [{ uri: await e("https://move.example.org"), match: 3, uriChecksum: null }],
          fido2Credentials: [
            {
              credentialId: await e("credential-id"),
              keyType: await e("public-key"),
              keyAlgorithm: await e("ECDSA"),
              keyCurve: await e("P-256"),
              keyValue: await e("private-key-material"),
              rpId: await e("move.example.org"),
              counter: await e("7"),
              discoverable: await e("true"),
              creationDate: "2026-01-01T00:00:00.000Z",
            },
          ],
          futureLoginField: { nested: [1, 2, 3] },
        },
        fields: [
          { name: await e("PIN"), value: await e("2468"), type: FieldType.Hidden, linkedId: null },
          { name: await e("Linked"), value: null, type: FieldType.Linked, linkedId: 101 },
        ],
        passwordHistory: [{ password: await e("previous"), lastUsedDate: "2026-01-01T00:00:00.000Z" }],
      })
    )
    created.push(personal.id)

    // An attachment, its key wrapped under the user key (no item key), uploaded the v2 way.
    const fileKey = node.randomBytes(64)
    const file = Buffer.from("A scanned receipt.")
    const encryptedFile = encryptFile(file, fileKey)
    const upload = await authedFetch<{ attachmentId: string }>(
      `/api/ciphers/${personal.id}/attachment/v2`,
      json({
        key: await encryptBytes(new Uint8Array(fileKey), userKey),
        fileName: await e("receipt.pdf"),
        fileSize: encryptedFile.length,
        adminRequest: false,
      })
    )
    const form = new FormData()
    form.append("data", new Blob([new Uint8Array(encryptedFile)]), "receipt.pdf")
    await authedFetch(`/api/ciphers/${personal.id}/attachment/${upload.attachmentId}`, { method: "POST", body: form })

    vault = await sync()
    const before = await raw(personal.id)
    const instagram = collectionId(vault, "Social/Instagram")
    const shared = await shareItem(byId(vault, personal.id), vault, {
      organizationId: organization(vault).id,
      collectionIds: [instagram],
    })
    expect(shared.organizationId).toBe(organization(vault).id)

    vault = await sync()
    const moved = byId(vault, personal.id)
    expect(moved).toMatchObject({
      broken: false,
      collectionIds: [instagram],
      name: "Moved to the organization",
      notes: "Notes travel too",
      login: { username: "mover", password: "current", totp: "JBSWY3DPEHPK3PXP" },
      fields: [
        { name: "PIN", value: "2468", type: FieldType.Hidden },
        { name: "Linked", value: "", type: FieldType.Linked },
      ],
    })
    const after = await raw(personal.id)
    // Every value was encrypted again, under the organization key, and opens to what it was.
    const orgKeyNow = await ownerKey(after, vault, getKeys())
    const fido = after.login?.fido2Credentials as Record<string, string>[]
    expect(await decryptString(fido[0]!.keyValue!, orgKeyNow)).toBe("private-key-material")
    expect(await decryptString(fido[0]!.counter!, orgKeyNow)).toBe("7")
    expect(fido[0]!.creationDate).toBe("2026-01-01T00:00:00.000Z")
    expect(await decryptString(after.passwordHistory![0]!.password, orgKeyNow)).toBe("previous")
    expect(after.login?.futureLoginField).toEqual({ nested: [1, 2, 3] })
    expect(after.login?.uris?.[0]?.match).toBe(3)
    expect(after.fields?.[1]?.linkedId).toBe(101)
    expect(after.login?.password).not.toBe(before.login?.password)
    expect(await readAttachment(vault, after, upload.attachmentId)).toEqual(file)

    // A member of the collection reads all of it, the attachment included.
    await signInAs(memberEmail)
    const memberVault = await sync()
    expect(byId(memberVault, personal.id)).toMatchObject({ broken: false, login: { password: "current" } })
    expect(await readAttachment(memberVault, await raw(personal.id), upload.attachmentId)).toEqual(file)
  }, 20_000)

  it("changes the collections of an organization's item", async () => {
    await signInAs(ownerEmail)
    let vault = await sync()
    const draft = { ...emptyDraft(CipherType.SecureNote), name: "Moving between collections", notes: "x" }
    const organizationId = organization(vault).id
    const cipher = await createOrgItem(draft, vault, {
      organizationId,
      collectionIds: [collectionId(vault, "Admins")],
    })
    created.push(cipher.id)
    vault = await sync()

    const events = collectionId(vault, "Events")
    await updateItemCollections(byId(vault, cipher.id), vault, [events])
    vault = await sync()
    expect(byId(vault, cipher.id).collectionIds).toEqual([events])

    await signInAs(memberEmail)
    expect(byId(await sync(), cipher.id).collectionIds).toEqual([events])
  })

  it("blocks every write when the organization's key changes, and sends nothing", async () => {
    await signInAs(ownerEmail)
    const response = await authedFetch<SyncResponse>("/api/sync?excludeDomains=true")
    const vault = await decryptVault(response, getKeys())
    expect(organization(vault).trust).toEqual({ status: "trusted" })

    // A tampered server: the organization's key swapped for one of its own, wrapped to this account's public key.
    const { publicKey } = await authedFetch<{ publicKey: string }>(`/api/users/${vault.userId}/public-key`)
    const swapped = node.randomBytes(64)
    const wrapped = node.publicEncrypt(
      {
        key: node.createPublicKey({ key: Buffer.from(publicKey, "base64"), format: "der", type: "spki" }),
        oaepHash: "sha1",
      },
      swapped
    )
    const tampered: SyncResponse = {
      ...response,
      profile: {
        ...response.profile,
        organizations: response.profile.organizations.map((entry) =>
          entry.name === "PoliNetwork" ? { ...entry, key: `4.${wrapped.toString("base64")}` } : entry
        ),
      },
    }
    const tamperedVault = await decryptVault(tampered, getKeys())
    expect(organization(tamperedVault).trust).toEqual({ status: "changed" })

    const sent: string[] = []
    vi.stubGlobal("fetch", (input: string, init?: RequestInit) => {
      if (init?.method && init.method !== "GET") sent.push(`${init.method} ${input}`)
      return serverFetch(input, init)
    })
    try {
      const organizationId = organization(vault).id
      await expect(
        createOrgItem({ ...emptyDraft(CipherType.SecureNote), name: "Never sent" }, tamperedVault, {
          organizationId,
          collectionIds: [collectionId(vault, "Social")],
        })
      ).rejects.toBeInstanceOf(OrgKeyChangedError)

      // The tampered key opens nothing, so names come from the real vault.
      const existing = byId(tamperedVault, byName(vault, "Instagram").id)
      const draft = await decryptDraft(
        existing.encrypted,
        await cipherKey(existing.encrypted, await ownerKey(existing.encrypted, vault, getKeys()))
      )
      await expect(
        updateItem(existing, draft, { ...draft, notes: "Never sent" }, tamperedVault)
      ).rejects.toBeInstanceOf(OrgKeyChangedError)
      await expect(
        updateItemCollections(existing, tamperedVault, [collectionId(vault, "Events")])
      ).rejects.toBeInstanceOf(OrgKeyChangedError)

      expect(sent).toEqual([])

      const mine = await createItem({ ...emptyDraft(CipherType.SecureNote), name: "Personal, never shared" }, vault)
      created.push(mine.id)
      sent.length = 0
      const fresh = await decryptVault(tampered, getKeys())
      await expect(
        shareItem(byId(await sync(), mine.id), fresh, {
          organizationId,
          collectionIds: [collectionId(vault, "Social")],
        })
      ).rejects.toBeInstanceOf(OrgKeyChangedError)
      expect(sent).toEqual([])
    } finally {
      vi.stubGlobal("fetch", serverFetch)
    }

    // The real key is still the pinned one.
    expect(organization(await sync()).trust).toEqual({ status: "trusted" })
  }, 20_000)
})
