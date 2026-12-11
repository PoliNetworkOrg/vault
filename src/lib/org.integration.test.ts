// Writes into an organization against a real Vaultwarden: creating in a collection, moving a personal item in,
// changing collections, read-only collections, the personal ownership policy and the organization-key guardrail.
// Opt-in, like `integration.test.ts`: `pnpm test:integration` registers fresh accounts for each run (`seed.mjs`,
// `seed-org.mjs`) and runs both files against them.
// Use test accounts on a disposable server, never a real one.
import * as node from "node:crypto"

import { QueryClient } from "@tanstack/react-query"
import { afterAll, beforeAll, describe, expect, it, vi } from "vite-plus/test"

import { undoEdit } from "@/features/vault/history/undo"
import { ApiError } from "@/lib/api/client"
import { type Cipher, CipherType, FieldType, type SyncResponse } from "@/lib/api/types"
import { decryptBytes, decryptString, encryptBytes, encryptString } from "@/lib/crypto/enc-string"
import { expectSameValues } from "@/lib/testing/reencrypted"
import { dismissAllToasts, getToasts } from "@/lib/toast"
import { type Vault, cipherKey, decryptVault, ownerKey } from "@/lib/vault/decrypt"
import { type ItemDraft, decryptDraft, emptyDraft } from "@/lib/vault/draft"
import { HISTORY_FILE_NAME } from "@/lib/vault/history"
import { createItem, deleteItemPermanently, trashItem, updateItem } from "@/lib/vault/mutations"
import { orgWriteKey, setWriteConfirmer } from "@/lib/vault/org-guard"
import {
  OrgKeyChangedError,
  OrgLookalikeError,
  OrgWriteConfirmationError,
  WriteCancelledError,
  type WriteConfirmationRequest,
} from "@/lib/vault/org-trust"
import type { WriteConfirmation } from "@/lib/vault/org-trust-store"
import { createOrgItem, shareItem, updateItemCollections } from "@/lib/vault/org-writes"
import { itemAccess, personalOwnershipRestricted } from "@/lib/vault/organizations"
import { vaultQuery } from "@/lib/vault/query"
import { canRestoreHere, loadItemHistory, restorePasswordHistory, restoreVersion } from "@/lib/vault/restore"
import { RestoreError } from "@/lib/vault/snapshot"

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

/** A tampered server's sync: the organization's key swapped for one of its own, wrapped to this account's public key. */
async function withSwappedOrgKey(response: SyncResponse, userId: string): Promise<SyncResponse> {
  const { publicKey } = await authedFetch<{ publicKey: string }>(`/api/users/${userId}/public-key`)
  const wrapped = node.publicEncrypt(
    {
      key: node.createPublicKey({ key: Buffer.from(publicKey, "base64"), format: "der", type: "spki" }),
      oaepHash: "sha1",
    },
    node.randomBytes(64)
  )
  return {
    ...response,
    profile: {
      ...response.profile,
      organizations: response.profile.organizations.map((entry) =>
        entry.name === "PoliNetwork" ? { ...entry, key: `4.${wrapped.toString("base64")}` } : entry
      ),
    },
  }
}

/** A tampered server's sync with one more organization: a new id, the given name, a key of the server's own. */
async function withInjectedOrg(response: SyncResponse, userId: string, name: string): Promise<SyncResponse> {
  const { publicKey } = await authedFetch<{ publicKey: string }>(`/api/users/${userId}/public-key`)
  const wrapped = node.publicEncrypt(
    {
      key: node.createPublicKey({ key: Buffer.from(publicKey, "base64"), format: "der", type: "spki" }),
      oaepHash: "sha1",
    },
    node.randomBytes(64)
  )
  const real = response.profile.organizations.find((entry) => entry.name === "PoliNetwork")!
  return {
    ...response,
    profile: {
      ...response.profile,
      organizations: [
        ...response.profile.organizations,
        { ...real, id: node.randomUUID(), name, key: `4.${wrapped.toString("base64")}` },
      ],
    },
  }
}

/** Records every request that changes something, while `run` runs. */
async function sentDuring(run: () => Promise<void>): Promise<string[]> {
  const sent: string[] = []
  vi.stubGlobal("fetch", (input: string, init?: RequestInit) => {
    if (init?.method && init.method !== "GET") sent.push(`${init.method} ${input}`)
    return serverFetch(input, init)
  })
  try {
    await run()
  } finally {
    vi.stubGlobal("fetch", serverFetch)
  }
  return sent
}

/** The item's values as the item form would load them, with the key that reads it. */
async function draftOf(vault: Vault, item: Vault["items"][number]): Promise<ItemDraft> {
  return decryptDraft(item.encrypted, await cipherKey(item.encrypted, await ownerKey(item.encrypted, vault, getKeys())))
}

/** Edits the login's password as the item form would. */
async function editPassword(vault: Vault, id: string, password: string) {
  const item = byId(vault, id)
  const original = await draftOf(vault, item)
  return updateItem(item, original, { ...original, login: { ...original.login, password } }, vault)
}

describe.skipIf(!server || !memberEmail)("organizations, against a Vaultwarden server", () => {
  const created: string[] = []
  /** The first-write confirmations asked, as the UI would show them; answered "I've compared it". */
  const asked: WriteConfirmationRequest[] = []
  const answerCompared = async (request: WriteConfirmationRequest): Promise<WriteConfirmation> => {
    asked.push(request)
    return "compared"
  }

  beforeAll(() => {
    vi.stubGlobal("fetch", serverFetch)
    vi.stubGlobal("sessionStorage", storage())
    vi.stubGlobal("localStorage", storage())
    setWriteConfirmer(answerCompared)
  })
  afterAll(async () => {
    setWriteConfirmer(null)
    await signInAs(ownerEmail)
    // Deleting is trash first (`deleteItemPermanently` refuses anything else).
    for (const id of created) {
      await trashItem({ id })
        .then((trashed) => deleteItemPermanently(trashed))
        .catch(() => undefined)
    }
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

  it("asks before the first write to an organization on this device, and sends nothing without a yes", async () => {
    await signInAs(ownerEmail)
    const vault = await sync()
    const organizationId = organization(vault).id
    // Pinned on reading (its data verifies), but never confirmed for writing.
    expect(organization(vault)).toMatchObject({ trust: { status: "trusted" }, confirmed: null, compared: false })
    const owner = { organizationId, collectionIds: [collectionId(vault, "Social")] }
    const draft = { ...emptyDraft(CipherType.SecureNote), name: "First write" }

    // No one to ask (no UI): refused. The user cancels: refused. Neither sends anything.
    let sent = await sentDuring(async () => {
      setWriteConfirmer(null)
      await expect(createOrgItem(draft, vault, owner)).rejects.toBeInstanceOf(OrgWriteConfirmationError)
      setWriteConfirmer(async () => null)
      await expect(createOrgItem(draft, vault, owner)).rejects.toBeInstanceOf(WriteCancelledError)
      const existing = byName(vault, "Instagram")
      const original = await draftOf(vault, existing)
      await expect(updateItem(existing, original, { ...original, notes: "Never sent" }, vault)).rejects.toBeInstanceOf(
        WriteCancelledError
      )
      await expect(updateItemCollections(existing, vault, [collectionId(vault, "Events")])).rejects.toBeInstanceOf(
        WriteCancelledError
      )
    })
    expect(sent).toEqual([])

    // "Save without comparing": saved, recorded as not compared; the next write doesn't ask again.
    const requests: WriteConfirmationRequest[] = []
    setWriteConfirmer(async (request) => {
      requests.push(request)
      return "not-compared"
    })
    try {
      const cipher = await createOrgItem(draft, vault, owner)
      created.push(cipher.id)
      expect(requests).toHaveLength(1)
      expect(requests[0]).toMatchObject({ organizationId, name: "PoliNetwork", unverified: null })
      expect(requests[0]?.words).toHaveLength(6)
      const again = await createOrgItem({ ...draft, name: "Second write" }, vault, owner)
      created.push(again.id)
      expect(requests).toHaveLength(1)
      expect(organization(await sync())).toMatchObject({ confirmed: "not-compared", compared: false })
    } finally {
      setWriteConfirmer(answerCompared)
    }
  })

  it("keeps this device's trust when the server changes the account's user id", async () => {
    await signInAs(ownerEmail)
    const response = await authedFetch<SyncResponse>("/api/sync?excludeDomains=true")
    const before = await decryptVault(response, getKeys())
    expect(organization(before).confirmed).toBe("not-compared")

    const renamed = await decryptVault(
      { ...response, profile: { ...response.profile, id: node.randomUUID() } },
      getKeys()
    )
    expect(organization(renamed)).toMatchObject({
      trust: { status: "trusted" },
      confirmed: "not-compared",
      isNew: false,
      lookalike: false,
    })
    expect(renamed.departedOrganizations).toEqual([])
    // Writing still needs no new confirmation: nothing looks first-seen.
    const count = asked.length
    await expect(orgWriteKey(renamed, organization(renamed).id)).resolves.toBeTruthy()
    expect(asked).toHaveLength(count)
    // Records are kept under the account's namespace only, never under a user id.
    expect(JSON.stringify(Object.keys(localStorage))).not.toContain(before.userId)
  })

  it("flags a new organization with a known organization's name, and blocks writes to it", async () => {
    await signInAs(ownerEmail)
    const response = await authedFetch<SyncResponse>("/api/sync?excludeDomains=true")
    const vault = await decryptVault(response, getKeys())
    const tampered = await decryptVault(await withInjectedOrg(response, vault.userId, "PoliNetwork"), getKeys())
    const impostor = tampered.organizations.find(
      (entry) => entry.name === "PoliNetwork" && entry.id !== organization(vault).id
    )!
    expect(impostor).toMatchObject({ isNew: true, lookalike: true, confirmed: null })
    // The real one is untouched.
    expect(tampered.organizations.find((entry) => entry.id === organization(vault).id)).toMatchObject({
      isNew: false,
      lookalike: false,
      trust: { status: "trusted" },
    })

    const count = asked.length
    const sent = await sentDuring(async () => {
      await expect(orgWriteKey(tampered, impostor.id)).rejects.toBeInstanceOf(OrgLookalikeError)
    })
    expect(sent).toEqual([])
    expect(asked).toHaveLength(count)

    // A new organization with another name is announced, not blocked.
    const other = await decryptVault(await withInjectedOrg(response, vault.userId, "Another association"), getKeys())
    expect(other.organizations.find((entry) => entry.name === "Another association")).toMatchObject({
      isNew: true,
      lookalike: false,
    })
  })

  it("flags an organization that disappears from the sync", async () => {
    await signInAs(ownerEmail)
    const response = await authedFetch<SyncResponse>("/api/sync?excludeDomains=true")
    const vault = await decryptVault(response, getKeys())
    const id = organization(vault).id
    const hidden = await decryptVault(
      {
        ...response,
        profile: {
          ...response.profile,
          organizations: response.profile.organizations.filter((entry) => entry.id !== id),
        },
      },
      getKeys()
    )
    expect(hidden.departedOrganizations).toContainEqual({ id, name: "PoliNetwork" })
    // Back in the next honest sync: no longer announced, its pin and confirmation intact.
    const back = await sync()
    expect(back.departedOrganizations.some((entry) => entry.id === id)).toBe(false)
    expect(organization(back)).toMatchObject({ trust: { status: "trusted" }, confirmed: "not-compared" })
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
    // A key of its own, wrapped under the organization key, which every value is encrypted under.
    const orgKey = await ownerKey(cipher, vault, getKeys())
    expect(await decryptBytes(cipher.key!, orgKey)).toHaveLength(64)
    expect(await decryptString(cipher.name, await cipherKey(cipher, orgKey))).toBe("Created in Social")
    await expect(decryptString(cipher.name, orgKey)).rejects.toThrow()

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

  it("moves a personal item into the organization, keeping what it doesn't model", async () => {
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
          uris: [
            {
              uri: await e("https://move.example.org"),
              match: 3,
              uriChecksum: await e(node.createHash("sha256").update("https://move.example.org").digest("base64")),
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
    // The item got a new key of its own, wrapped under the organization key; every value was encrypted again under
    // it and opens to what it was.
    const orgKeyNow = await ownerKey(after, vault, getKeys())
    expect(before.key ?? null).toBeNull()
    expect(await decryptBytes(after.key!, orgKeyNow)).toHaveLength(64)
    const itemKey = await cipherKey(after, orgKeyNow)
    const { revisionDate: _r, organizationId: _o, collectionIds: _c, attachments: _a, key: _k, ...values } = before
    expect(
      await expectSameValues(values, userKey, after, itemKey)
      // name, notes; username, password, totp, the URI, its checksum and its copy in `login.uri`; 3 of the fields;
      // the password history
    ).toBe(12)
    await expect(decryptString(after.name, orgKeyNow)).rejects.toThrow()
    expect(await decryptString(after.passwordHistory![0]!.password, itemKey)).toBe("previous")
    // The URI's checksum verified under the user key, so it is carried over: Bitwarden clients keep the URI.
    expect(await decryptString(after.login!.uris![0]!.uriChecksum!, itemKey)).toBe(
      node.createHash("sha256").update("https://move.example.org").digest("base64")
    )
    expect(after.login?.futureLoginField).toEqual({ nested: [1, 2, 3] })
    expect(after.login?.uris?.[0]?.match).toBe(3)
    expect(after.fields?.[1]?.linkedId).toBe(101)
    expect(after.login?.password).not.toBe(before.login?.password)

    // A member of the collection reads all of it and edits it under the same key.
    await signInAs(memberEmail)
    let memberVault = await sync()
    expect(byId(memberVault, personal.id)).toMatchObject({ broken: false, login: { password: "current" } })
    expect((await editPassword(memberVault, personal.id, "edited after the move")).history).toBe("saved")
    const edited = await raw(personal.id)
    expect(edited.key).toBe(after.key)
    memberVault = await sync()
    expect(byId(memberVault, personal.id).login?.password).toBe("edited after the move")
    const memberHistory = await loadItemHistory(byId(memberVault, personal.id), memberVault)
    expect(memberHistory.versions.map((version) => version.snapshot.login?.password)).toEqual(["current"])

    await signInAs(ownerEmail)
    expect(byId(await sync(), personal.id).login?.password).toBe("edited after the move")
  }, 30_000)

  it("refuses to move an item holding a passkey or an attachment other than its history, sending nothing (A-01)", async () => {
    await signInAs(ownerEmail)
    let vault = await sync()
    const userKey = getKeys().userKey
    const e = (text: string) => encryptString(text, userKey)
    const personal = async (name: string, login: Record<string, unknown> = {}) => {
      const cipher = await authedFetch<Cipher>(
        "/api/ciphers",
        json({
          encryptedFor: vault.userId,
          type: CipherType.Login,
          name: await e(name),
          notes: null,
          favorite: false,
          reprompt: 0,
          folderId: null,
          organizationId: null,
          login: { username: await e("mover"), password: await e("current"), totp: null, uris: [], ...login },
        })
      )
      created.push(cipher.id)
      return cipher
    }
    const withPasskey = await personal("With a passkey", {
      fido2Credentials: [
        {
          credentialId: await e("credential-id"),
          keyType: await e("public-key"),
          keyValue: await e("private-key-material"),
          rpId: await e("move.example.org"),
          counter: await e("7"),
          creationDate: "2026-01-01T00:00:00.000Z",
        },
      ],
    })
    const withReceipt = await personal("With a receipt")
    // An attachment, its key wrapped under the user key (no item key), uploaded the v2 way.
    const fileKey = node.randomBytes(64)
    const encryptedFile = encryptFile(Buffer.from("A scanned receipt."), fileKey)
    const upload = await authedFetch<{ attachmentId: string }>(
      `/api/ciphers/${withReceipt.id}/attachment/v2`,
      json({
        key: await encryptBytes(new Uint8Array(fileKey), userKey),
        fileName: await e("receipt.pdf"),
        fileSize: encryptedFile.length,
        adminRequest: false,
      })
    )
    const form = new FormData()
    form.append("data", new Blob([new Uint8Array(encryptedFile)]), "receipt.pdf")
    await authedFetch(`/api/ciphers/${withReceipt.id}/attachment/${upload.attachmentId}`, {
      method: "POST",
      body: form,
    })

    vault = await sync()
    const instagram = collectionId(vault, "Social/Instagram")
    for (const [cipher, reason] of [
      [withPasskey, /passkey/],
      [withReceipt, /attachments/],
    ] as const) {
      const before = await raw(cipher.id)
      const sent = await sentDuring(async () => {
        await expect(
          shareItem(byId(vault, cipher.id), vault, {
            organizationId: organization(vault).id,
            collectionIds: [instagram],
          })
        ).rejects.toThrow(reason)
      })
      expect(sent).toEqual([])
      expect(await raw(cipher.id)).toEqual(before)
    }
  }, 30_000)

  it("gives an organization's item without a key its own with the next edit, readable by the other members", async () => {
    await signInAs(ownerEmail)
    let vault = await sync()
    const organizationId = organization(vault).id
    const orgKey = await ownerKey({ organizationId }, vault, getKeys())
    // As an older client stores it: every value under the organization key, no item key.
    const e = (text: string) => encryptString(text, orgKey)
    const legacy = await authedFetch<Cipher>(
      "/api/ciphers/create",
      json({
        cipher: {
          type: CipherType.Login,
          organizationId,
          name: await e("Organization item without a key"),
          notes: await e("Notes"),
          login: {
            username: await e("shared-account"),
            password: await e("first"),
            totp: null,
            uris: [{ uri: await e("https://legacy.example.org"), match: null, uriChecksum: null }],
          },
          favorite: false,
          reprompt: 0,
          folderId: null,
          encryptedFor: vault.userId,
        },
        collectionIds: [collectionId(vault, "Social")],
      })
    )
    created.push(legacy.id)
    expect(legacy.key ?? null).toBeNull()

    vault = await sync()
    expect((await editPassword(vault, legacy.id, "second")).history).toBe("saved")
    const after = await raw(legacy.id)
    expect(await decryptBytes(after.key!, orgKey)).toHaveLength(64)
    const itemKey = await cipherKey(after, orgKey)
    expect(await decryptString(after.notes!, itemKey)).toBe("Notes")
    expect(await decryptString(after.passwordHistory![0]!.password, itemKey)).toBe("first")
    expect(after.attachments).toHaveLength(1)
    expect(await decryptString(after.attachments![0]!.fileName!, itemKey)).toBe(HISTORY_FILE_NAME)

    await signInAs(memberEmail)
    const memberVault = await sync()
    expect(byId(memberVault, legacy.id)).toMatchObject({
      broken: false,
      notes: "Notes",
      login: { username: "shared-account", password: "second", uris: ["https://legacy.example.org"] },
    })
    const history = await loadItemHistory(byId(memberVault, legacy.id), memberVault)
    expect(history.versions.map((version) => version.snapshot.login?.password)).toEqual(["first"])
  }, 30_000)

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

    const tampered = await withSwappedOrgKey(response, vault.userId)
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

      // The tampered key opens nothing, so names come from the real vault. Instagram was seeded without an item key,
      // so this edit would also give it one: the guard stops that too, before the revision check or any upload.
      const existing = byId(tamperedVault, byName(vault, "Instagram").id)
      expect(existing.encrypted.key ?? null).toBeNull()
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

  // Version history (an encrypted attachment written with every edit) combined with writes into organizations.
  describe("version history", () => {
    let createdInOrg = ""
    let moved = ""

    it("records the history of an item created in an organization, readable by the other members", async () => {
      await signInAs(ownerEmail)
      let vault = await sync()
      const draft = emptyDraft(CipherType.Login)
      draft.name = "History in Social"
      draft.login.password = "first-password"
      const cipher = await createOrgItem(draft, vault, {
        organizationId: organization(vault).id,
        collectionIds: [collectionId(vault, "Social")],
      })
      created.push(cipher.id)
      createdInOrg = cipher.id

      vault = await sync()
      const edit = await editPassword(vault, cipher.id, "second-password")
      expect(edit.history).toBe("saved")
      expect(edit.before?.login?.password).toBe("first-password")

      // The item has its own key, wrapped under the organization's; the history file's key and name are under it.
      const stored = await raw(cipher.id)
      expect(stored.attachments).toHaveLength(1)
      const file = stored.attachments![0]!
      const orgKey = await ownerKey(stored, vault, getKeys())
      expect(await decryptBytes(stored.key!, orgKey)).toHaveLength(64)
      expect(await decryptString(file.fileName!, await cipherKey(stored, orgKey))).toBe(HISTORY_FILE_NAME)
      await expect(decryptString(file.fileName!, orgKey)).rejects.toThrow()
      await expect(decryptString(file.fileName!, getKeys().userKey)).rejects.toThrow()
      const contents = JSON.parse((await readAttachment(vault, stored, file.id)).toString()) as { itemId: string }
      expect(contents.itemId).toBe(cipher.id)

      vault = await sync()
      const history = await loadItemHistory(byId(vault, cipher.id), vault)
      expect(history.versions.map((version) => version.snapshot.login?.password)).toEqual(["first-password"])

      // A member of Social reads the same history and, with edit access, restores from it.
      await signInAs(memberEmail)
      const memberVault = await sync()
      const shared = byId(memberVault, cipher.id)
      expect(canRestoreHere(shared, memberVault)).toBe(true)
      const memberHistory = await loadItemHistory(shared, memberVault)
      expect(memberHistory.versions.map((version) => version.snapshot.login?.password)).toEqual(["first-password"])
      const restored = await restoreVersion(shared, memberVault, memberHistory.versions[0]!.snapshot)
      expect(restored.history).toBe("saved")

      await signInAs(ownerEmail)
      vault = await sync()
      expect(byId(vault, cipher.id).login?.password).toBe("first-password")
      const after = await loadItemHistory(byId(vault, cipher.id), vault)
      expect(after.versions.map((version) => version.snapshot.login?.password)).toEqual([
        "second-password",
        "first-password",
      ])
      expect(after.versions[0]?.author.id).not.toBe(vault.userId)
    }, 30_000)

    it("keeps the history of a personal item moved into the organization", async () => {
      await signInAs(ownerEmail)
      let vault = await sync()
      const draft = emptyDraft(CipherType.Login)
      draft.name = "Personal with history"
      draft.login.password = "personal-v1"
      const cipher = await createItem(draft, vault)
      created.push(cipher.id)
      moved = cipher.id
      vault = await sync()
      expect((await editPassword(vault, cipher.id, "personal-v2")).history).toBe("saved")

      vault = await sync()
      await shareItem(byId(vault, cipher.id), vault, {
        organizationId: organization(vault).id,
        collectionIds: [collectionId(vault, "Social")],
      })

      // The attachment's key and name were wrapped again under the organization key; the file itself is untouched.
      vault = await sync()
      const item = byId(vault, cipher.id)
      expect(item.organizationId).toBe(organization(vault).id)
      const history = await loadItemHistory(item, vault)
      expect(history.damaged).toBe(false)
      expect(history.versions.map((version) => version.snapshot.login?.password)).toEqual(["personal-v1"])

      // The next edit, now in the organization, adds to it.
      expect((await editPassword(vault, cipher.id, "org-v3")).history).toBe("saved")
      vault = await sync()
      const stored = await raw(cipher.id)
      expect(stored.attachments).toHaveLength(1)
      const next = await loadItemHistory(byId(vault, cipher.id), vault)
      expect(next.versions.map((version) => version.snapshot.login?.password)).toEqual(["personal-v2", "personal-v1"])

      // Other members of the collection read it too.
      await signInAs(memberEmail)
      const memberVault = await sync()
      const memberHistory = await loadItemHistory(byId(memberVault, cipher.id), memberVault)
      expect(memberHistory.versions.map((version) => version.snapshot.login?.password)).toEqual([
        "personal-v2",
        "personal-v1",
      ])
    }, 30_000)

    it("blocks history restores and Undo when the organization's key changes, and sends nothing", async () => {
      expect(createdInOrg).not.toBe("")
      await signInAs(ownerEmail)
      const response = await authedFetch<SyncResponse>("/api/sync?excludeDomains=true")
      const vault = await decryptVault(response, getKeys())
      const tamperedVault = await decryptVault(await withSwappedOrgKey(response, vault.userId), getKeys())
      expect(organization(tamperedVault).trust).toEqual({ status: "changed" })
      const before = await raw(createdInOrg)

      // The tampered key opens nothing, so the item comes from the real vault, as in the test above.
      const item = byId(vault, createdInOrg)
      const tamperedItem = byId(tamperedVault, createdInOrg)
      const history = await loadItemHistory(byId(vault, createdInOrg), vault)
      const snapshot = history.versions[0]!.snapshot
      expect(canRestoreHere(item, tamperedVault)).toBe(false)

      const sent: string[] = []
      vi.stubGlobal("fetch", (input: string, init?: RequestInit) => {
        if (init?.method && init.method !== "GET") sent.push(`${init.method} ${input}`)
        return serverFetch(input, init)
      })
      try {
        await expect(restoreVersion(item, tamperedVault, snapshot)).rejects.toBeInstanceOf(OrgKeyChangedError)
        await expect(
          restorePasswordHistory(item, tamperedVault, "first-password", { kind: "password" })
        ).rejects.toBeInstanceOf(OrgKeyChangedError)

        // Undo after an edit takes the same path, with the vault as the query cache has it at that moment.
        const queryClient = new QueryClient()
        queryClient.setQueryData(vaultQuery.queryKey, {
          ...tamperedVault,
          items: tamperedVault.items.map((entry) => (entry.id === createdInOrg ? item : entry)),
        })
        dismissAllToasts()
        await undoEdit(queryClient, createdInOrg, snapshot)
        expect(getToasts().map((toast) => toast.tone)).toEqual(["error"])
        expect(getToasts()[0]?.title).toMatch(/changed since this device last saw it/)
        dismissAllToasts()

        expect(sent).toEqual([])
      } finally {
        vi.stubGlobal("fetch", serverFetch)
      }
      expect(tamperedItem.broken).toBe(true)
      expect((await raw(createdInOrg)).revisionDate).toBe(before.revisionDate)
      expect((await raw(createdInOrg)).attachments).toEqual(before.attachments)
    }, 30_000)

    it("denies restores to members who can only read an item or whose passwords are hidden", async () => {
      expect(moved).not.toBe("")
      // Give a read-only item and a hidden-password item a version each, as the owner.
      await signInAs(ownerEmail)
      let vault = await sync()
      for (const name of ["Board minutes", "Bank"]) {
        const item = byName(vault, name)
        const original = await draftOf(vault, item)
        const edit = await updateItem(item, original, { ...original, notes: `${original.notes} (edited)` }, vault)
        expect(edit.history).toBe("saved")
        vault = await sync()
      }

      await signInAs(memberEmail)
      const memberVault = await sync()
      const sent: string[] = []
      vi.stubGlobal("fetch", (input: string, init?: RequestInit) => {
        if (init?.method && init.method !== "GET") sent.push(`${init.method} ${input}`)
        return serverFetch(input, init)
      })
      try {
        for (const name of ["Board minutes", "Bank"]) {
          const item = byName(memberVault, name)
          expect(canRestoreHere(item, memberVault)).toBe(false)
          // Reading is allowed: anyone who can read the item can read its history.
          const history = await loadItemHistory(item, memberVault)
          expect(history.versions.length).toBeGreaterThan(0)
          await expect(restoreVersion(item, memberVault, history.versions[0]!.snapshot)).rejects.toBeInstanceOf(
            RestoreError
          )
          await expect(
            restorePasswordHistory(item, memberVault, "anything", { kind: "password" })
          ).rejects.toBeInstanceOf(RestoreError)
        }
        expect(sent).toEqual([])
      } finally {
        vi.stubGlobal("fetch", serverFetch)
      }
    }, 30_000)
  })
})
