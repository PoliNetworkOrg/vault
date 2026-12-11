import * as nodeCrypto from "node:crypto"

// Signs in to a real Vaultwarden server and decrypts the vault, through the same code the pages use. Opt-in:
//   VAULT_TEST_SERVER=http://127.0.0.1:8099 VAULT_TEST_EMAIL=… VAULT_TEST_PASSWORD=… pnpm test
// Use a test account on a disposable server, never a real one.
import { afterAll, beforeAll, describe, expect, it, vi } from "vite-plus/test"

import { ApiError } from "@/lib/api/client"
import { isSsoRequired, refreshGrant, serverEnvironment, ssoAvailability } from "@/lib/api/identity"
import { type Cipher, CipherType, FieldType, type SyncResponse } from "@/lib/api/types"
import { DEFAULT_KDF, generateAccountKeys } from "@/lib/crypto/account-keys"
import { decryptBytes, decryptString, encryptBytes, encryptString } from "@/lib/crypto/enc-string"
import { base64ToBytes, bytesToBase64 } from "@/lib/crypto/encoding"
import { deriveMasterKey, hashMasterKey } from "@/lib/crypto/kdf"
import { type SymmetricKey, importSymmetricKey } from "@/lib/crypto/symmetric-key"
import { generateTotp, parseTotp } from "@/lib/crypto/totp"
import { acceptPendingInvite, captureInvite, clearInvite, pendingInvite } from "@/lib/invite"
import { expectSameValues } from "@/lib/testing/reencrypted"
import { type Vault, cipherKey, decryptVault, ownerKey } from "@/lib/vault/decrypt"
import { decryptDraft, draftId, emptyDraft } from "@/lib/vault/draft"
import { HISTORY_FILE_NAME } from "@/lib/vault/history"
import { resetItemKeySupport } from "@/lib/vault/item-key"
import {
  ConflictError,
  createItem,
  deleteItemPermanently,
  restoreItem,
  trashItem,
  updateItem,
} from "@/lib/vault/mutations"
import { trustNamespace, trustStore } from "@/lib/vault/org-trust-store"
import { buildCipherRequest } from "@/lib/vault/payload"
import { loadItemHistory, restoreVersion } from "@/lib/vault/restore"
import { checkRevision, fetchRevision } from "@/lib/vault/revision"

import {
  authedFetch,
  completeSignIn,
  completeSsoSignIn,
  getKeys,
  getStatus,
  lock,
  setSsoMasterPassword,
  WrongPasswordError,
  signOut,
  signOutEverywhere,
  startSignIn,
  startSsoSignIn,
  unlock,
  verifyPassword,
} from "./session"
import {
  type SsoCallback,
  SsoFlowError,
  authorizeUrl,
  codeChallenge,
  createSsoFlow,
  parseSsoCallback,
  saveSsoFlow,
} from "./sso"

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

    /** An item as another client or a newer server would store it, seeded through the API directly. */
    const seedUnmodelled = async (
      userId: string,
      key: SymmetricKey,
      wrappedKey: string | null,
      { passkey = true }: { passkey?: boolean } = {}
    ) => {
      const e = (text: string) => encryptString(text, key)
      const seeded = await authedFetch<Cipher>("/api/ciphers", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          encryptedFor: userId,
          type: CipherType.Login,
          key: wrappedKey,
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
            fido2Credentials: passkey
              ? [
                  {
                    credentialId: await e("credential"),
                    keyType: await e("public-key"),
                    counter: await e("0"),
                    creationDate: "2026-01-01T00:00:00.000Z",
                  },
                ]
              : null,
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
      return seeded
    }

    it("keeps the fields it doesn't model through an edit of an item with its own key", async () => {
      const vault = await sync()
      const itemKeyBytes = nodeCrypto.randomBytes(64)
      const itemKey = await importSymmetricKey(new Uint8Array(itemKeyBytes))
      const seeded = await seedUnmodelled(
        vault.userId,
        itemKey,
        await encryptBytes(new Uint8Array(itemKeyBytes), getKeys().userKey)
      )

      const fresh = await sync()
      const original = await draftOf(fresh, seeded.id)
      await updateItem(find(fresh, seeded.id), original, { ...original, name: "Unmodelled (edited)" }, fresh)

      // The item keeps its key, and every value it didn't change keeps its ciphertext.
      const after = await raw(seeded.id)
      expect(after.key).toBe(seeded.key)
      expect(after.login?.fido2Credentials).toEqual(seeded.login?.fido2Credentials)
      expect(after.login?.futureLoginField).toEqual({ nested: [1, 2, 3] })
      expect(after.login?.autofillOnPageLoad).toBe(true)
      expect(after.login?.uris).toEqual(seeded.login?.uris)
      expect(after.fields).toEqual(seeded.fields)
      expect(after.passwordHistory).toEqual(seeded.passwordHistory)
      expect(after.login?.password).toBe(seeded.login?.password)
      expect(after.name).not.toBe(seeded.name)
    })

    it("gives an item without a key its own with the next edit, keeping every value and what it doesn't model", async () => {
      const vault = await sync()
      const userKey = getKeys().userKey
      // No passkey: this client doesn't show passkeys, so an item with one is never re-keyed (A-01, below).
      const seeded = await seedUnmodelled(vault.userId, userKey, null, { passkey: false })
      expect(seeded.key ?? null).toBeNull()

      const fresh = await sync()
      const original = await draftOf(fresh, seeded.id)
      await updateItem(find(fresh, seeded.id), original, { ...original, name: "Unmodelled (edited)" }, fresh)

      const after = await raw(seeded.id)
      expect(after.key).toMatch(/^2\./)
      const raw64 = await decryptBytes(after.key!, userKey)
      expect(raw64).toHaveLength(64)
      const itemKey = await importSymmetricKey(raw64)
      expect(await decryptString(after.name, itemKey)).toBe("Unmodelled (edited)")
      // Every other value opens under the item key to what it held, password history included; plain fields from
      // newer servers are kept as they were.
      const { name: _n, revisionDate: _r, key: _k, ...rest } = seeded
      const count = await expectSameValues(
        rest,
        userKey,
        after,
        itemKey,
        (path) =>
          path.endsWith(".uriChecksum") ||
          path === "$.creationDate" ||
          path === "$.collectionIds" ||
          // The edit added its version history file.
          path === "$.attachments"
      )
      // username, password, the URI and its copy in `login.uri`; 3 field names and values; history
      expect(count).toBe(8)
      // The URI had no checksum and the user didn't type it: the migration doesn't vouch for it (`vouchedUris`).
      expect(after.login!.uris![0]!.uriChecksum ?? null).toBeNull()
      expect(find(await sync(), seeded.id)).toMatchObject({ broken: false, login: { password: "hunter2" } })
    })

    it("edits an item holding a passkey without giving it a key, so nothing it doesn't show is re-encrypted (A-01)", async () => {
      const vault = await sync()
      const seeded = await seedUnmodelled(vault.userId, getKeys().userKey, null)
      const fresh = await sync()
      const original = await draftOf(fresh, seeded.id)
      await updateItem(find(fresh, seeded.id), original, { ...original, name: "Unmodelled (edited)" }, fresh)

      const after = await raw(seeded.id)
      expect(after.key ?? null).toBeNull()
      expect(after.login?.fido2Credentials).toEqual(seeded.login?.fido2Credentials)
      expect(after.login?.password).toBe(seeded.login?.password)
      expect(find(await sync(), seeded.id)).toMatchObject({ name: "Unmodelled (edited)", broken: false })
    })

    it("creates items with a key of their own, under the user key", async () => {
      const vault = await sync()
      const cipher = await createItem({ ...emptyDraft(CipherType.SecureNote), name: "Own key", notes: "n" }, vault)
      created.push(cipher.id)
      const stored = await raw(cipher.id)
      const itemKeyBytes = await decryptBytes(stored.key!, getKeys().userKey)
      expect(itemKeyBytes).toHaveLength(64)
      expect(await decryptString(stored.notes!, await importSymmetricKey(itemKeyBytes))).toBe("n")
      await expect(decryptString(stored.notes!, getKeys().userKey)).rejects.toThrow()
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
        const itemKey = await cipherKey(stored, getKeys().userKey)
        expect(stored.key).toBeTruthy()
        const keyBytes = Buffer.from(await decryptBytes(stored.attachments![0]!.key!, itemKey))
        const attachment = stored.attachments![0]!
        expect(await decryptString(attachment.fileName!, itemKey)).toBe(HISTORY_FILE_NAME)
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
        expect(json).toMatchObject({ format: "pnvault.version-history", version: 2, itemId: cipher.id })
      })

      /** An attachment's file, decrypted with Node the way a Bitwarden client does, its key opened with `itemKey`. */
      const readFile = async (
        cipherId: string,
        attachment: { id: string; key?: string | null },
        itemKey: SymmetricKey
      ) => {
        const keyBytes = Buffer.from(await decryptBytes(attachment.key!, itemKey))
        const meta = await authedFetch<{ url: string }>(`/api/ciphers/${cipherId}/attachment/${attachment.id}`)
        const bytes = Buffer.from(
          await (await serverFetch(new URL(meta.url).pathname + new URL(meta.url).search)).arrayBuffer()
        )
        const mac = nodeCrypto
          .createHmac("sha256", keyBytes.subarray(32))
          .update(bytes.subarray(1, 17))
          .update(bytes.subarray(49))
          .digest()
        expect(mac.equals(bytes.subarray(17, 49))).toBe(true)
        const decipher = nodeCrypto.createDecipheriv("aes-256-cbc", keyBytes.subarray(0, 32), bytes.subarray(1, 17))
        return Buffer.concat([decipher.update(bytes.subarray(49)), decipher.final()])
      }

      /**
       * Writes as on a server older than item keys, on a device that never saw one store them: item keys only go one
       * way (A-08), so this device's record of them is set aside for `run`, then put back.
       */
      const asOldServer = async (run: () => Promise<void>) => {
        const namespace = await trustNamespace(getKeys().pinKey!)
        const book = trustStore.load(namespace)
        if (book) trustStore.save(namespace, { orgs: book.orgs, ...(book.account && { account: book.account }) })
        resetItemKeySupport()
        vi.stubGlobal("fetch", (input: string, init?: RequestInit) =>
          input === "/api/config"
            ? Promise.resolve(new Response(JSON.stringify({ version: "2023.1.0" })))
            : serverFetch(input, init)
        )
        try {
          await run()
        } finally {
          vi.stubGlobal("fetch", serverFetch)
          if (book) trustStore.save(namespace, book)
          resetItemKeySupport()
        }
      }

      /** An item without a key and its first history file, both under the user key. */
      const keylessWithHistory = async (name: string) => {
        const vault = await sync()
        let id = ""
        await asOldServer(async () => {
          const draft = emptyDraft(CipherType.Login)
          draft.name = name
          draft.login.password = "v1"
          const cipher = await createItem(draft, vault)
          created.push(cipher.id)
          id = cipher.id
          expect(cipher.key ?? null).toBeNull()
          expect((await editPassword(id, "v2")).history).toBe("saved")
          expect((await raw(id)).key ?? null).toBeNull()
        })
        return id
      }

      it("moves the history of an item without a key under the key its next edit gives it", async () => {
        const id = await keylessWithHistory("Migrating with history")
        const userKey = getKeys().userKey

        // The edit that migrates: a new item key, the history moved into a new file under it.
        expect((await editPassword(id, "v3")).history).toBe("saved")
        const after = await raw(id)
        expect(after.key).toBeTruthy()
        const itemKey = await cipherKey(after, userKey)
        expect(after.attachments).toHaveLength(1)
        expect(await decryptString(after.attachments![0]!.fileName!, itemKey)).toBe(HISTORY_FILE_NAME)
        const history = await versionsOf(id)
        expect(history.damaged).toBe(false)
        expect(history.versions.map((version) => version.snapshot.login?.password)).toEqual(["v2", "v1"])
        expect(history.passwordHistory.map((entry) => entry.value)).toEqual(["v2", "v1"])
      }, 20_000)

      it("doesn't give a key to an item with another attachment, which it couldn't check (A-01)", async () => {
        const id = await keylessWithHistory("Keyless with a receipt")
        const userKey = getKeys().userKey
        // An ordinary attachment, its key under the user key, as an older client uploads it.
        const fileKey = nodeCrypto.randomBytes(64)
        const iv = nodeCrypto.randomBytes(16)
        const aes = nodeCrypto.createCipheriv("aes-256-cbc", fileKey.subarray(0, 32), iv)
        const body = Buffer.concat([aes.update("A scanned receipt."), aes.final()])
        const mac = nodeCrypto.createHmac("sha256", fileKey.subarray(32)).update(iv).update(body).digest()
        const file = Buffer.concat([Buffer.from([2]), iv, mac, body])
        const upload = await authedFetch<{ attachmentId: string }>(`/api/ciphers/${id}/attachment/v2`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            key: await encryptBytes(new Uint8Array(fileKey), userKey),
            fileName: await encryptString("receipt.txt", userKey),
            fileSize: file.length,
            adminRequest: false,
          }),
        })
        const form = new FormData()
        form.append("data", new Blob([new Uint8Array(file)]), "receipt.txt")
        await authedFetch(`/api/ciphers/${id}/attachment/${upload.attachmentId}`, { method: "POST", body: form })

        // The edit goes ahead without the migration: the receipt and the item stay under the user key.
        expect((await editPassword(id, "v3")).history).toBe("saved")
        const after = await raw(id)
        expect(after.key ?? null).toBeNull()
        const receipt = after.attachments!.find((attachment) => attachment.id === upload.attachmentId)!
        expect(await decryptString(receipt.fileName!, userKey)).toBe("receipt.txt")
        expect((await readFile(id, receipt, userKey)).toString()).toBe("A scanned receipt.")
        const history = await versionsOf(id)
        expect(history.versions.map((version) => version.snapshot.login?.password)).toEqual(["v2", "v1"])
      }, 20_000)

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
            notes: await encryptString("v3 from another app", await cipherKey(current, getKeys().userKey)),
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

  describe("live revocation", () => {
    /**
     * An account of its own, created here: ending its sessions everywhere must not sign out the other tests, which
     * run at the same time as the same accounts.
     */
    async function throwawayAccount(): Promise<string> {
      const address = `revoke-${nodeCrypto.randomUUID()}@example.org`
      const keys = await generateAccountKeys(password, address, DEFAULT_KDF)
      const post = (path: string, body: unknown) =>
        serverFetch(path, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(body),
        })
      // Without SMTP, Vaultwarden answers the verification request with the registration token itself.
      const token = await (
        await post("/identity/accounts/register/send-verification-email", { email: address, name: "Revoke" })
      ).text()
      const finished = await post("/identity/accounts/register/finish", {
        email: address,
        emailVerificationToken: token,
        masterPasswordHash: keys.masterPasswordHash,
        masterPasswordHint: null,
        userSymmetricKey: keys.protectedUserKey,
        userAsymmetricKeys: { publicKey: keys.publicKey, encryptedPrivateKey: keys.protectedPrivateKey },
        kdf: 1,
        kdfIterations: 3,
        kdfMemory: 64,
        kdfParallelism: 4,
      })
      expect(finished.ok).toBe(true)
      return address
    }

    it("sees a change on the server, and signs out when the server ends the session", async () => {
      const address = await throwawayAccount()
      const attempt = await startSignIn(address, password)
      await completeSignIn(attempt)

      const known = await fetchRevision()
      expect(typeof known).toBe("number")
      expect(await checkRevision(known)).toBe("unchanged")

      await new Promise((resolve) => setTimeout(resolve, 5))
      await authedFetch("/api/folders", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ name: await encryptString("New folder", getKeys().userKey) }),
      })
      expect(await checkRevision(known)).toBe("changed")

      // Another device ends every session ("Deauthorize sessions"): this tab's token and refresh token stop working.
      await authedFetch("/api/accounts/security-stamp", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ masterPasswordHash: attempt.passwordHash }),
      })
      expect(await checkRevision(known)).toBe("signed-out")
      expect(getStatus()).toBe("signed-out")
      expect(sessionStorage.getItem("session")).toBeNull()
    })

    it("signs out everywhere with the session's own KDF settings, never asking the server again", async () => {
      const address = await throwawayAccount()
      await completeSignIn(await startSignIn(address, password))
      const { refreshToken } = JSON.parse(sessionStorage.getItem("session") ?? "{}") as { refreshToken: string }

      const paths: string[] = []
      vi.stubGlobal("fetch", (input: string, init?: RequestInit) => {
        paths.push(input)
        return serverFetch(input, init)
      })
      try {
        // A mistyped password is caught here, before anything is sent.
        await expect(signOutEverywhere(`${password}!`)).rejects.toBeInstanceOf(WrongPasswordError)
        expect(paths).toEqual([])
        expect(getStatus()).toBe("unlocked")

        await signOutEverywhere(password)
        expect(paths).toEqual(["/api/accounts/security-stamp"])
        expect(getStatus()).toBe("signed-out")
      } finally {
        vi.stubGlobal("fetch", serverFetch)
      }
      // Every session of the account is over on the server: its refresh token is refused.
      await expect(refreshGrant(refreshToken)).rejects.toBeInstanceOf(ApiError)
    })
  })
})

// Single sign-on against the SSO setup from compose.yaml (profile "sso"), with the mock identity provider's sign-in
// form filled over plain HTTP in place of a browser. Opt-in:
//   VAULT_TEST_SSO_SERVER=http://127.0.0.1:8106 pnpm test src/lib/integration.test.ts
const ssoServer = process.env.VAULT_TEST_SSO_SERVER

describe.skipIf(!ssoServer)("single sign-on against a Vaultwarden server", () => {
  const ssoFetch = (input: string, init?: RequestInit) => realFetch(new URL(input, ssoServer), init)
  // A fresh account each run: its first sign-on creates it without a master password.
  const user = `sso-${Date.now().toString(36)}`
  const ssoEmail = `${user}@example.org`
  const masterPassword = "a long enough master password 42"
  const grants: string[] = []

  beforeAll(() => {
    vi.stubGlobal("fetch", (input: string, init?: RequestInit) => {
      if (input === "/identity/connect/token" && init?.body instanceof URLSearchParams) {
        grants.push(init.body.get("grant_type") ?? "")
      }
      return ssoFetch(input, init)
    })
    const stored = new Map<string, string>()
    vi.stubGlobal("sessionStorage", {
      getItem: (key: string) => stored.get(key) ?? null,
      setItem: (key: string, value: string) => stored.set(key, value),
      removeItem: (key: string) => stored.delete(key),
    })
  })
  afterAll(() => {
    signOut()
    vi.unstubAllGlobals()
  })

  /** What the browser does between `beginSso` and the connector page: authorize, the provider's form, the return. */
  async function signOnAtProvider(name = user, address = ssoEmail): Promise<SsoCallback> {
    const environment = await serverEnvironment()
    const flow = createSsoFlow()
    saveSsoFlow(flow)
    const start = await realFetch(
      authorizeUrl(environment.identity, environment.vault, flow, await codeChallenge(flow.codeVerifier)),
      { redirect: "manual" }
    )
    expect(start.status).toBe(307)
    const binding = start.headers.get("set-cookie")?.split(";")[0]
    expect(binding).toMatch(/^VW_SSO_BINDING=/)

    const login = await realFetch(start.headers.get("location")!, {
      method: "POST",
      redirect: "manual",
      body: new URLSearchParams({ username: name, claims: JSON.stringify({ email: address, email_verified: true }) }),
    })
    const signin = await realFetch(login.headers.get("location")!, {
      redirect: "manual",
      headers: { Cookie: binding! },
    })
    const connector = new URL(signin.headers.get("location")!)
    expect(connector.pathname).toBe("/sso-connector.html")
    const callback = parseSsoCallback(connector.search)
    expect(callback?.state).toBe(flow.state)
    return callback!
  }

  it("creates the account, sets its master password and opens a working vault", async () => {
    const result = await completeSsoSignIn(await startSsoSignIn(await signOnAtProvider()))
    expect(result).toMatchObject({ status: "needs-password", account: { email: ssoEmail } })
    if (result.status !== "needs-password") return
    expect(getStatus()).toBe("signed-out")

    await setSsoMasterPassword(result.account, masterPassword)
    expect(getStatus()).toBe("unlocked")

    const vault = await decryptVault(await authedFetch<SyncResponse>("/api/sync?excludeDomains=true"), getKeys())
    const cipher = await createItem({ ...emptyDraft(CipherType.SecureNote), name: "SSO note", notes: "hello" }, vault)
    const synced = await decryptVault(await authedFetch<SyncResponse>("/api/sync?excludeDomains=true"), getKeys())
    expect(synced.items.find((item) => item.id === cipher.id)).toMatchObject({ name: "SSO note", notes: "hello" })

    lock()
    await unlock(masterPassword)
    expect(getStatus()).toBe("unlocked")
  })

  it("refreshes the access token of a single sign-on session", async () => {
    let refused = false
    vi.stubGlobal("fetch", (input: string, init?: RequestInit) => {
      if (input === "/identity/connect/token" && init?.body instanceof URLSearchParams) {
        grants.push(init.body.get("grant_type") ?? "")
      }
      if (input.startsWith("/api/sync") && !refused) {
        refused = true
        return Promise.resolve(new Response("", { status: 401 }))
      }
      return ssoFetch(input, init)
    })
    await authedFetch<SyncResponse>("/api/sync?excludeDomains=true")
    expect(refused).toBe(true)
    expect(grants.at(-1)).toBe("refresh_token")
    expect(getStatus()).toBe("unlocked")
  })

  describe("organization invitations, sent by email", () => {
    const invitee = `${user}-invitee`
    const inviteeEmail = `${invitee}@example.org`
    const json = (body: unknown) => ({
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    })

    /** An organization owned by the signed-in account, made the way a Bitwarden client makes one. */
    async function createOrganization(name: string): Promise<string> {
      const { publicKey } = await authedFetch<{ publicKey: string }>("/api/accounts/keys")
      const orgKey = crypto.getRandomValues(new Uint8Array(64))
      const ownerKey = await crypto.subtle.importKey(
        "spki",
        base64ToBytes(publicKey),
        { name: "RSA-OAEP", hash: "SHA-1" },
        false,
        ["encrypt"]
      )
      const sealed = new Uint8Array(await crypto.subtle.encrypt({ name: "RSA-OAEP" }, ownerKey, orgKey))
      const pair = await crypto.subtle.generateKey(
        { name: "RSA-OAEP", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-1" },
        true,
        ["encrypt", "decrypt"]
      )
      const orgSymmetric = await importSymmetricKey(orgKey)
      const org = await authedFetch<{ id: string }>(
        "/api/organizations",
        json({
          name,
          billingEmail: ssoEmail,
          collectionName: await encryptString("Default collection", orgSymmetric),
          key: `4.${bytesToBase64(sealed)}`,
          keys: {
            publicKey: bytesToBase64(new Uint8Array(await crypto.subtle.exportKey("spki", pair.publicKey))),
            encryptedPrivateKey: await encryptBytes(
              new Uint8Array(await crypto.subtle.exportKey("pkcs8", pair.privateKey)),
              orgSymmetric
            ),
          },
          planType: 0,
        })
      )
      return org.id
    }

    async function invite(orgId: string): Promise<string> {
      await authedFetch(
        `/api/organizations/${orgId}/users/invite`,
        json({ emails: [inviteeEmail], groups: [], type: 2, collections: [], permissions: {} })
      )
      // The link from the invitation email, as the email catcher holds it.
      const mail = process.env.VAULT_TEST_SSO_MAIL ?? "http://127.0.0.1:8111"
      for (let attempt = 0; attempt < 20; attempt++) {
        const search = await realFetch(`${mail}/api/v1/search?query=${encodeURIComponent(`to:${inviteeEmail}`)}`)
        const { messages } = (await search.json()) as { messages: { ID: string }[] }
        for (const { ID } of messages) {
          const message = (await (await realFetch(`${mail}/api/v1/message/${ID}`)).json()) as { Text: string }
          const link = /https?:\/\/\S+#\/accept-organization\/\?\S+/.exec(message.Text)?.[0]
          if (link?.includes(orgId)) return link
        }
        await new Promise((resolve) => setTimeout(resolve, 250))
      }
      throw new Error("No invitation email arrived")
    }

    function openLink(link: string) {
      const url = new URL(link)
      captureInvite(
        { hash: url.hash, pathname: url.pathname, search: url.search } as Location,
        {
          replaceState: () => {},
        } as unknown as History
      )
      expect(pendingInvite()).not.toBeNull()
    }

    async function memberStatus(orgId: string): Promise<number | undefined> {
      const members = await authedFetch<{ data: { email: string; status: number }[] }>(
        `/api/organizations/${orgId}/users`
      )
      return members.data.find((member) => member.email === inviteeEmail)?.status
    }

    async function signInOwner() {
      signOut()
      expect(await completeSsoSignIn(await startSsoSignIn(await signOnAtProvider()))).toEqual({ status: "locked" })
      await unlock(masterPassword)
    }

    it("joins when a new account sets its master password, and later with the token once signed in", async () => {
      const first = await createOrganization("SSO invite (new account)")
      openLink(await invite(first))
      signOut()

      const result = await completeSsoSignIn(await startSsoSignIn(await signOnAtProvider(invitee, inviteeEmail)))
      if (result.status !== "needs-password") throw new Error(`Expected a new account, got ${result.status}`)
      await setSsoMasterPassword(result.account, masterPassword, pendingInvite()?.organizationId)
      clearInvite()

      // An account that has a master password accepts with the token from the link.
      await signInOwner()
      expect(await memberStatus(first)).toBe(1) // Accepted
      const second = await createOrganization("SSO invite (existing account)")
      openLink(await invite(second))
      signOut()
      expect(await completeSsoSignIn(await startSsoSignIn(await signOnAtProvider(invitee, inviteeEmail)))).toEqual({
        status: "locked",
      })
      await unlock(masterPassword)
      expect(await acceptPendingInvite()).toBe("SSO invite (existing account)")
      expect(pendingInvite()).toBeNull()

      await signInOwner()
      expect(await memberStatus(second)).toBe(1)
    })
  })

  it("signs in again locked, and unlocks with the master password only", async () => {
    signOut()
    const result = await completeSsoSignIn(await startSsoSignIn(await signOnAtProvider()))
    expect(result).toEqual({ status: "locked" })
    expect(getStatus()).toBe("locked")

    const before = grants.length
    await expect(unlock(`${masterPassword}!`)).rejects.toThrow("Wrong master password")
    await unlock(masterPassword)
    expect(grants.length).toBe(before)
    const vault = await decryptVault(await authedFetch<SyncResponse>("/api/sync?excludeDomains=true"), getKeys())
    expect(vault.items.map((item) => item.name)).toContain("SSO note")
  })

  it("asks for the second factor after single sign-on, with the same code", async () => {
    // Turn on an authenticator app for the account, as the account owner would.
    const masterKey = await deriveMasterKey(masterPassword, ssoEmail, DEFAULT_KDF)
    const masterPasswordHash = await hashMasterKey(masterKey, masterPassword, 1)
    const json = (body: unknown) => ({
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    })
    const setup = await authedFetch<{ authenticator: { key: string }; userVerificationToken: string }>(
      "/api/two-factor/get-authenticator",
      json({ masterPasswordHash })
    )
    const totp = parseTotp(setup.authenticator.key)
    await authedFetch(
      "/api/two-factor/authenticator",
      json({
        key: setup.authenticator.key,
        token: await generateTotp(totp, Date.now()),
        userVerificationToken: setup.userVerificationToken,
      })
    )

    signOut()
    const attempt = await startSsoSignIn(await signOnAtProvider())
    expect(await completeSsoSignIn(attempt)).toEqual({ status: "two-factor", providers: [0] })
    // A code is accepted once: the next window's, which the server's drift allowance accepts.
    const code = await generateTotp(totp, Date.now() + 30_000)
    expect(await completeSsoSignIn(attempt, { provider: 0, token: code, remember: false })).toEqual({
      status: "locked",
    })
    await unlock(masterPassword)
    expect(getStatus()).toBe("unlocked")
  })

  it("refuses a callback for another sign-in before exchanging its code", async () => {
    signOut()
    const callback = await signOnAtProvider()
    // Another tab (or an attacker) started this flow: this tab's stored flow has a different state.
    saveSsoFlow(createSsoFlow())
    const before = grants.length
    await expect(startSsoSignIn(callback)).rejects.toThrow(SsoFlowError)
    expect(grants.length).toBe(before)
  })

  it("says the password grant is refused, and offers single sign-on", async () => {
    expect(await ssoAvailability()).toEqual({ enabled: true, only: true })
    const refusal = await completeSignIn(await startSignIn(ssoEmail, masterPassword)).catch((error: unknown) => error)
    expect(isSsoRequired(refusal)).toBe(true)
  })
})
