// Signs in to a real Vaultwarden server and decrypts the vault, through the same code the pages use. Opt-in:
//   VAULT_TEST_SERVER=http://127.0.0.1:8099 VAULT_TEST_EMAIL=… VAULT_TEST_PASSWORD=… pnpm test
// Use a test account on a disposable server, never a real one.
import { afterAll, beforeAll, describe, expect, it, vi } from "vite-plus/test"

import type { SyncResponse } from "@/lib/api/types"
import { decryptVault } from "@/lib/vault/decrypt"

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
})
