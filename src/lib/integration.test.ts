// Signs in to a real Vaultwarden server and decrypts the vault, through the same code the pages use. Opt-in:
//   VAULT_TEST_SERVER=http://127.0.0.1:8099 VAULT_TEST_EMAIL=… VAULT_TEST_PASSWORD=… pnpm test
// Use a test account on a disposable server, never a real one.
import { afterAll, beforeAll, describe, expect, it, vi } from "vite-plus/test"

import { ApiError } from "@/lib/api/client"
import { isSsoRequired, serverEnvironment, ssoAvailability } from "@/lib/api/identity"
import { type Cipher, CipherType, FieldType, type SyncResponse } from "@/lib/api/types"
import { DEFAULT_KDF } from "@/lib/crypto/account-keys"
import { encryptBytes } from "@/lib/crypto/enc-string"
import { encryptString } from "@/lib/crypto/enc-string"
import { base64ToBytes, bytesToBase64 } from "@/lib/crypto/encoding"
import { deriveMasterKey, hashMasterKey } from "@/lib/crypto/kdf"
import { importSymmetricKey } from "@/lib/crypto/symmetric-key"
import { generateTotp, parseTotp } from "@/lib/crypto/totp"
import { acceptPendingInvite, captureInvite, clearInvite, pendingInvite } from "@/lib/invite"
import { type Vault, cipherKey, decryptVault, ownerKey } from "@/lib/vault/decrypt"
import { decryptDraft, draftId, emptyDraft } from "@/lib/vault/draft"
import {
  ConflictError,
  createItem,
  deleteItemPermanently,
  restoreItem,
  trashItem,
  updateItem,
} from "@/lib/vault/mutations"
import { buildCipherRequest } from "@/lib/vault/payload"

import {
  authedFetch,
  completeSignIn,
  completeSsoSignIn,
  getKeys,
  getStatus,
  lock,
  setSsoMasterPassword,
  signOut,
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
      for (const id of created) await deleteItemPermanently({ id }).catch(() => undefined)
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
