import * as nodeCrypto from "node:crypto"

// Signs in to a real Vaultwarden server and decrypts the vault, through the same code the pages use. Opt-in:
//   VAULT_TEST_SERVER=http://127.0.0.1:8099 VAULT_TEST_EMAIL=… VAULT_TEST_PASSWORD=… pnpm test
// Use a test account on a disposable server, never a real one.
import { afterAll, beforeAll, describe, expect, it, vi } from "vite-plus/test"

import { ApiError } from "@/lib/api/client"
import { type Cipher, CipherType, FieldType, type SyncResponse } from "@/lib/api/types"
import { decryptBytes, decryptString, encryptString } from "@/lib/crypto/enc-string"
import { type Vault, cipherKey, decryptVault, ownerKey } from "@/lib/vault/decrypt"
import { decryptDraft, draftId, emptyDraft } from "@/lib/vault/draft"
import { HISTORY_FILE_NAME } from "@/lib/vault/history"
import {
  ConflictError,
  createItem,
  deleteItemPermanently,
  restoreItem,
  trashItem,
  updateItem,
} from "@/lib/vault/mutations"
import { buildCipherRequest } from "@/lib/vault/payload"
import { loadItemHistory, restoreVersion } from "@/lib/vault/restore"

import {
  authedFetch,
  completeSignIn,
  getKeys,
  getStatus,
  lock,
  signOut,
  startSignIn,
  unlock,
  verifyPassword,
} from "./session"

const server = process.env.VAULT_TEST_SERVER
const email = process.env.VAULT_TEST_EMAIL ?? ""
const password = process.env.VAULT_TEST_PASSWORD ?? ""

const realFetch = globalThis.fetch
// The client calls same-origin paths; point them at the test server.
const serverFetch = (input: string, init?: RequestInit) => realFetch(new URL(input, server), init)

describe.skipIf(!server)("against a Vaultwarden server", () => {
  beforeAll(() => {
    vi.stubGlobal("fetch", serverFetch)
    const stored = new Map<string, string>()
    vi.stubGlobal("sessionStorage", {
      getItem: (key: string) => stored.get(key) ?? null,
      setItem: (key: string, value: string) => stored.set(key, value),
      removeItem: (key: string) => stored.delete(key),
    })
  })
  afterAll(() => vi.unstubAllGlobals())

  it("signs in, syncs, decrypts, locks and unlocks", async () => {
    const attempt = await startSignIn(email, password)
    expect(await completeSignIn(attempt)).toEqual({ status: "signed-in" })
    expect(getStatus()).toBe("unlocked")

    const vault = await decryptVault(await authedFetch<SyncResponse>("/api/sync?excludeDomains=true"), getKeys())
    expect(vault.items.length).toBeGreaterThan(0)
    expect(vault.items.filter((item) => item.broken)).toEqual([])

    expect(await verifyPassword(password)).toBe(true)
    expect(await verifyPassword(`${password}!`)).toBe(false)

    lock()
    expect(getStatus()).toBe("locked")
    await expect(unlock(`${password}!`)).rejects.toThrow("Wrong master password")
    await unlock(password)
    expect(getStatus()).toBe("unlocked")
  })

  it("rejects a wrong password at sign-in", async () => {
    const attempt = await startSignIn(email, `${password}!`)
    await expect(completeSignIn(attempt)).rejects.toThrow()
  })

  it("doesn't restore a session signed out while its token was refreshing", async () => {
    await completeSignIn(await startSignIn(email, password))

    let refreshStarted!: () => void
    const started = new Promise<void>((resolve) => (refreshStarted = resolve))
    let releaseRefresh!: () => void
    const gate = new Promise<void>((resolve) => (releaseRefresh = resolve))
    let refused = false
    vi.stubGlobal("fetch", async (input: string, init?: RequestInit) => {
      // The first sync is refused, which forces a refresh; the refresh is held until the user has signed out.
      if (input.startsWith("/api/sync") && !refused) {
        refused = true
        return new Response("", { status: 401 })
      }
      if (input === "/identity/connect/token") {
        refreshStarted()
        await gate
      }
      return serverFetch(input, init)
    })

    const sync = authedFetch("/api/sync?excludeDomains=true")
    await started
    signOut()
    releaseRefresh()
    await expect(sync).rejects.toThrow()
    expect(getStatus()).toBe("signed-out")
    expect(sessionStorage.getItem("session")).toBeNull()
    vi.stubGlobal("fetch", serverFetch)
  })

  describe("editing", () => {
    const sync = async () => decryptVault(await authedFetch<SyncResponse>("/api/sync?excludeDomains=true"), getKeys())
    const find = (vault: Vault, id: string) => {
      const item = vault.items.find((candidate) => candidate.id === id)
      if (!item) throw new Error(`Item ${id} is not in the vault`)
      return item
    }
    const draftOf = async (vault: Vault, id: string) => {
      const cipher = find(vault, id).encrypted
      return decryptDraft(cipher, await cipherKey(cipher, await ownerKey(cipher, vault, getKeys())))
    }
    const raw = (id: string) => authedFetch<Cipher>(`/api/ciphers/${id}`)
    const created: string[] = []

    beforeAll(async () => {
      await completeSignIn(await startSignIn(email, password))
    })
    afterAll(async () => {
      // Some are already gone (the trash test deletes its own item); the server answers 400 for those.
      for (const id of created) {
        await trashItem({ id }).catch(() => undefined)
        await deleteItemPermanently({ id, deletedDate: "trashed" }).catch(() => undefined)
      }
    })

    it("creates, edits and reads back an item through a sync", async () => {
      let vault = await sync()
      const draft = emptyDraft(CipherType.Login)
      draft.name = "Integration login"
      draft.login.username = "someone"
      draft.login.password = "first password"
      draft.login.totp = "JBSWY3DPEHPK3PXP"
      draft.login.uris[0]!.value = "https://example.org/login"
      draft.fields.push({ id: draftId(), name: "PIN", value: "1234", type: FieldType.Hidden, source: null })
      const cipher = await createItem(draft, vault)
      created.push(cipher.id)

      vault = await sync()
      expect(find(vault, cipher.id)).toMatchObject({
        name: "Integration login",
        broken: false,
        login: { username: "someone", password: "first password", uris: ["https://example.org/login"] },
        fields: [{ name: "PIN", value: "1234", type: FieldType.Hidden }],
      })

      const original = await draftOf(vault, cipher.id)
      const edited = structuredClone(original)
      edited.name = "Integration login (edited)"
      edited.login.password = "second password"
      edited.notes = "Edited"
      await updateItem(find(vault, cipher.id), original, edited, vault)

      vault = await sync()
      expect(find(vault, cipher.id)).toMatchObject({
        name: "Integration login (edited)",
        notes: "Edited",
        login: { username: "someone", password: "second password" },
      })
      const stored = await raw(cipher.id)
      expect(stored.passwordHistory).toHaveLength(1)
      const key = await cipherKey(stored, getKeys().userKey)
      expect(
        await decryptDraft(
          { ...stored, login: { ...stored.login!, password: stored.passwordHistory![0]!.password } },
          key
        )
      ).toMatchObject({ login: { password: "first password" } })
    })

    it("rejects a stale edit instead of overwriting the newer one", async () => {
      let vault = await sync()
      const cipher = await createItem({ ...emptyDraft(CipherType.SecureNote), name: "Conflict", notes: "v1" }, vault)
      created.push(cipher.id)
      vault = await sync()
      const stale = find(vault, cipher.id)
      const original = await draftOf(vault, cipher.id)

      // Someone else edits the item.
      await updateItem(stale, original, { ...original, notes: "v2 from elsewhere" }, vault)

      // The client's exact revision check catches the stale copy.
      await expect(updateItem(stale, original, { ...original, notes: "v2 from here" }, vault)).rejects.toBeInstanceOf(
        ConflictError
      )

      // So does the server's own check, once its one-second tolerance has passed.
      await new Promise((resolve) => setTimeout(resolve, 2200))
      const newer = await raw(cipher.id)
      await authedFetch(`/api/ciphers/${cipher.id}`, {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ ...newer, encryptedFor: vault.userId, lastKnownRevisionDate: newer.revisionDate }),
      })
      const body = await buildCipherRequest({
        draft: { ...original, notes: "v3 from here" },
        existing: { cipher: stale.encrypted, original },
        key: getKeys().userKey,
        userId: vault.userId,
        now: new Date(),
      })
      const refused = authedFetch(`/api/ciphers/${cipher.id}`, {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      })
      await expect(refused).rejects.toBeInstanceOf(ApiError)
      await expect(refused).rejects.toThrow(/out of date/)

      vault = await sync()
      expect(find(vault, cipher.id).notes).toBe("v2 from elsewhere")
    }, 15_000)

    it("moves an item to the trash, restores it and deletes it permanently", async () => {
      let vault = await sync()
      const cipher = await createItem({ ...emptyDraft(CipherType.SecureNote), name: "Trash me" }, vault)
      created.push(cipher.id)
      vault = await sync()

      const trashed = await trashItem(find(vault, cipher.id))
      expect(trashed.deletedDate).toBeTruthy()
      vault = await sync()
      expect(find(vault, cipher.id).deletedDate).toBeTruthy()

      const restored = await restoreItem(find(vault, cipher.id))
      expect(restored.deletedDate).toBeNull()
      vault = await sync()
      expect(find(vault, cipher.id).deletedDate).toBeNull()

      // Deleting forever is only for items in the trash.
      await expect(deleteItemPermanently(find(vault, cipher.id))).rejects.toThrow(/trash/)
      await trashItem(find(vault, cipher.id))
      vault = await sync()
      await deleteItemPermanently(find(vault, cipher.id))
      vault = await sync()
      expect(vault.items.some((item) => item.id === cipher.id)).toBe(false)
    })

    it("keeps the fields it doesn't model through an edit", async () => {
      const vault = await sync()
      const key = getKeys().userKey
      const e = (text: string) => encryptString(text, key)
      // Seeded through the API directly, as another client or a newer server would store them.
      const seeded = await authedFetch<Cipher>("/api/ciphers", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          encryptedFor: vault.userId,
          type: CipherType.Login,
          name: await e("Unmodelled"),
          notes: null,
          favorite: false,
          reprompt: 0,
          folderId: null,
          organizationId: null,
          login: {
            username: await e("someone"),
            password: await e("hunter2"),
            totp: null,
            uris: [{ uri: await e("https://example.org"), match: 3, uriChecksum: null, futureUriField: 7 }],
            fido2Credentials: [
              {
                credentialId: await e("credential"),
                keyType: await e("public-key"),
                counter: await e("0"),
                creationDate: "2026-01-01T00:00:00.000Z",
              },
            ],
            futureLoginField: { nested: [1, 2, 3] },
            autofillOnPageLoad: true,
          },
          fields: [
            { name: await e("Linked"), value: null, type: FieldType.Linked, linkedId: 101 },
            { name: await e("Kept"), value: await e("x"), type: FieldType.Text, linkedId: null, futureFieldX: "x" },
          ],
          passwordHistory: [
            { password: await e("older"), lastUsedDate: "2026-01-01T00:00:00.000Z", futureHistoryField: 1 },
          ],
        }),
      })
      created.push(seeded.id)

      const fresh = await sync()
      const original = await draftOf(fresh, seeded.id)
      await updateItem(find(fresh, seeded.id), original, { ...original, name: "Unmodelled (edited)" }, fresh)

      const after = await raw(seeded.id)
      expect(after.login?.fido2Credentials).toEqual(seeded.login?.fido2Credentials)
      expect(after.login?.futureLoginField).toEqual({ nested: [1, 2, 3] })
      expect(after.login?.autofillOnPageLoad).toBe(true)
      expect(after.login?.uris).toEqual(seeded.login?.uris)
      expect(after.fields).toEqual(seeded.fields)
      expect(after.passwordHistory).toEqual(seeded.passwordHistory)
      expect(after.login?.password).toBe(seeded.login?.password)
      expect(after.name).not.toBe(seeded.name)
    })

    describe("version history", () => {
      const editPassword = async (id: string, password: string) => {
        const vault = await sync()
        const original = await draftOf(vault, id)
        return updateItem(
          find(vault, id),
          original,
          { ...structuredClone(original), login: { ...original.login, password } },
          vault
        )
      }
      const versionsOf = async (id: string) => {
        const vault = await sync()
        return loadItemHistory(find(vault, id), vault)
      }

      it("keeps the state before each edit in one encrypted attachment that other clients can open", async () => {
        const vault = await sync()
        const draft = emptyDraft(CipherType.Login)
        draft.name = "History login"
        draft.login.password = "v1"
        const cipher = await createItem(draft, vault)
        created.push(cipher.id)

        expect((await editPassword(cipher.id, "v2")).history).toBe("saved")
        expect((await editPassword(cipher.id, "v3")).history).toBe("saved")

        const stored = await raw(cipher.id)
        expect(stored.attachments).toHaveLength(1)
        const history = await versionsOf(cipher.id)
        expect(history.versions.map((version) => version.snapshot.login?.password)).toEqual(["v2", "v1"])
        expect(history.versions[0]?.author).toEqual({ id: vault.userId, email })
        expect(history.passwordHistory.map((entry) => entry.value)).toEqual(["v2", "v1"])

        // Decrypted the way a Bitwarden client does it, with Node's crypto: attachment key and name under the item's
        // key, contents under the attachment key, [type][iv][mac][data].
        const keyBytes = Buffer.from(await decryptBytes(stored.attachments![0]!.key!, getKeys().userKey))
        const attachment = stored.attachments![0]!
        expect(await decryptString(attachment.fileName, getKeys().userKey)).toBe(HISTORY_FILE_NAME)
        const meta = await authedFetch<{ url: string }>(`/api/ciphers/${cipher.id}/attachment/${attachment.id}`)
        const bytes = Buffer.from(
          await (await serverFetch(new URL(meta.url).pathname + new URL(meta.url).search)).arrayBuffer()
        )
        expect(bytes[0]).toBe(2)
        const mac = nodeCrypto
          .createHmac("sha256", keyBytes.subarray(32))
          .update(bytes.subarray(1, 17))
          .update(bytes.subarray(49))
          .digest()
        expect(mac.equals(bytes.subarray(17, 49))).toBe(true)
        const decipher = nodeCrypto.createDecipheriv("aes-256-cbc", keyBytes.subarray(0, 32), bytes.subarray(1, 17))
        const json = JSON.parse(Buffer.concat([decipher.update(bytes.subarray(49)), decipher.final()]).toString("utf8"))
        expect(json).toMatchObject({ format: "pnvault.version-history", version: 1, itemId: cipher.id })
      })

      it("leaves no version behind when the server refuses the edit", async () => {
        const vault = await sync()
        const cipher = await createItem({ ...emptyDraft(CipherType.Login), name: "Refused edit" }, vault)
        created.push(cipher.id)
        await editPassword(cipher.id, "v1")
        const before = (await raw(cipher.id)).attachments?.map((attachment) => attachment.id)

        vi.stubGlobal("fetch", (input: string, init?: RequestInit) =>
          init?.method === "PUT" && input === `/api/ciphers/${cipher.id}`
            ? Promise.resolve(new Response(JSON.stringify({ message: "Refused for the test" }), { status: 400 }))
            : serverFetch(input, init)
        )
        try {
          await expect(editPassword(cipher.id, "v2")).rejects.toBeInstanceOf(ApiError)
        } finally {
          vi.stubGlobal("fetch", serverFetch)
        }
        expect((await raw(cipher.id)).attachments?.map((attachment) => attachment.id)).toEqual(before)
        expect((await versionsOf(cipher.id)).versions.map((version) => version.snapshot.login?.password)).toEqual([""])
      })

      it("survives an edit by another client, the trash and a restore, and restores a version", async () => {
        let vault = await sync()
        const cipher = await createItem(
          { ...emptyDraft(CipherType.SecureNote), name: "Moving note", notes: "v1" },
          vault
        )
        created.push(cipher.id)
        vault = await sync()
        const original = await draftOf(vault, cipher.id)
        await updateItem(find(vault, cipher.id), original, { ...original, notes: "v2" }, vault)

        // Another client saves the item as it received it, as stock Bitwarden clients do (attachments aren't sent).
        const current = await raw(cipher.id)
        const { attachments: _attachments, ...rest } = current
        await authedFetch(`/api/ciphers/${cipher.id}`, {
          method: "PUT",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            ...rest,
            notes: await encryptString("v3 from another app", getKeys().userKey),
            encryptedFor: vault.userId,
            lastKnownRevisionDate: current.revisionDate,
          }),
        })
        expect((await raw(cipher.id)).attachments).toHaveLength(1)

        await trashItem({ id: cipher.id })
        expect((await raw(cipher.id)).attachments).toHaveLength(1)
        await restoreItem({ id: cipher.id })

        const history = await versionsOf(cipher.id)
        expect(history.versions.map((version) => version.snapshot.notes)).toEqual(["v1"])
        vault = await sync()
        await restoreVersion(find(vault, cipher.id), vault, history.versions[0]!.snapshot)
        vault = await sync()
        expect(find(vault, cipher.id).notes).toBe("v1")
        expect((await versionsOf(cipher.id)).versions.map((version) => version.snapshot.notes)).toEqual([
          "v3 from another app",
          "v1",
        ])
      }, 15_000)

      it("refuses to delete an item that isn't in the trash", async () => {
        const vault = await sync()
        const cipher = await createItem({ ...emptyDraft(CipherType.SecureNote), name: "Not trashed" }, vault)
        created.push(cipher.id)
        await expect(deleteItemPermanently(find(await sync(), cipher.id))).rejects.toThrow(/trash/)
        expect((await raw(cipher.id)).id).toBe(cipher.id)
      })
    })
  })
})
