// The session against a fake server: what it sends, what it refuses before sending, and what it records on this
// device. No network: `apiFetch` is replaced, and the trust book lives in memory.
import { afterEach, describe, expect, it, vi } from "vite-plus/test"

const calls: { path: string; body: unknown }[] = []
let answer: (path: string) => unknown = () => ({})

vi.mock("@/lib/api/client", async (original) => ({
  ...(await original<typeof import("@/lib/api/client")>()),
  apiFetch: async (path: string, init: RequestInit = {}) => {
    calls.push({ path, body: typeof init.body === "string" ? JSON.parse(init.body) : null })
    return answer(path)
  },
}))

const session = await import("./session")
const { RUNTIME_CONFIG_PATH, resetRuntimeConfig } = await import("./runtime-config")
const { SsoOriginError } = await import("./sso")
const { checkAccountId } = await import("./vault/account-trust")
const { emptyRecord, trustNamespace, trustStore } = await import("./vault/org-trust-store")

/** An access token as Vaultwarden issues it; only its claims are read. */
function accessToken(claims: Record<string, string>): string {
  const part = (value: object) => Buffer.from(JSON.stringify(value)).toString("base64url")
  return `${part({ alg: "RS256" })}.${part(claims)}.signature`
}

const SUB = "5b2a8f3c-1111-4a4a-9b9b-000000000001"
const PASSWORD = "correct horse battery staple"

async function newSsoAccount(sub = SUB) {
  await session.setSsoMasterPassword(
    {
      email: "member@example.org",
      accessToken: accessToken({ sub, email: "member@example.org" }),
      refreshToken: "refresh",
      accessTokenExpiresAt: Date.now() + 3_600_000,
      policy: null,
    },
    PASSWORD
  )
}

describe("the account's user id on this device (A-02)", () => {
  afterEach(() => {
    session.signOut()
    calls.length = 0
  })

  it("is pinned at set-password, before the key pair existed, and kept through lock and unlock", async () => {
    await newSsoAccount()
    expect(calls.map((call) => call.path)).toEqual(["/api/accounts/set-password"])
    const keys = session.getKeys()
    expect(await checkAccountId(keys.pinKey, session.getUserId())).toEqual({ status: "pinned", origin: "set-password" })
    session.lock()
    await session.unlock(PASSWORD)
    expect(await checkAccountId(session.getKeys().pinKey, SUB)).toEqual({ status: "pinned", origin: "set-password" })
    expect(await checkAccountId(session.getKeys().pinKey, "chosen-by-the-server")).toEqual({ status: "changed" })
  }, 30_000)
})

describe("the trust book's namespace", () => {
  afterEach(() => {
    session.signOut()
    calls.length = 0
  })

  it("moves a book kept from before the namespace key when the vault opens", async () => {
    await newSsoAccount()
    // Where a book was kept before: an HMAC of the label under the pin key itself.
    const label = new TextEncoder().encode("pnvault org-trust namespace v1")
    const mac = new Uint8Array(await crypto.subtle.sign("HMAC", session.getKeys().pinKey!, label))
    const former = Buffer.from(mac).toString("base64url")
    // A device updated from that version: its book, account pin included, is only under the former name.
    const current = await trustNamespace(session.getKeys().pinKey!)
    const book = trustStore.load(current)!
    trustStore.save(former, {
      ...book,
      orgs: { "6f1c0a4e-0000-4000-8000-000000000001": { ...emptyRecord(), pin: "cGlu" } },
    })
    trustStore.remove(current)
    session.lock()
    await session.unlock(PASSWORD)
    expect(trustStore.load(current)?.orgs["6f1c0a4e-0000-4000-8000-000000000001"]?.pin).toBe("cGlu")
    expect(trustStore.load(former)).toBeNull()
    // The account's pin came along: the user id is still the one pinned at set-password.
    expect(await checkAccountId(session.getKeys().pinKey, SUB)).toEqual({ status: "pinned", origin: "set-password" })
  }, 30_000)
})

describe("signing out everywhere", () => {
  afterEach(() => {
    session.signOut()
    calls.length = 0
  })

  it("checks the password on this device first: a wrong one sends nothing", async () => {
    await newSsoAccount()
    calls.length = 0
    await expect(session.signOutEverywhere(`${PASSWORD}!`)).rejects.toBeInstanceOf(session.WrongPasswordError)
    expect(calls).toEqual([])
    expect(session.getStatus()).toBe("unlocked")
    await session.signOutEverywhere(PASSWORD)
    expect(calls.map((call) => call.path)).toEqual(["/api/accounts/security-stamp"])
    expect(session.getStatus()).toBe("signed-out")
  }, 30_000)

  it("signs this tab out too when its token was refreshed on the way", async () => {
    await session.setSsoMasterPassword(
      {
        email: "member@example.org",
        accessToken: accessToken({ sub: SUB, email: "member@example.org" }),
        refreshToken: "refresh",
        // Less than a minute left: the request refreshes the token first, which replaces the session.
        accessTokenExpiresAt: Date.now() + 30_000,
        policy: null,
      },
      PASSWORD
    )
    calls.length = 0
    answer = (path) =>
      path === "/identity/connect/token"
        ? { access_token: accessToken({ sub: SUB }), refresh_token: "refreshed", expires_in: 3600 }
        : {}
    try {
      await session.signOutEverywhere(PASSWORD)
    } finally {
      answer = () => ({})
    }
    expect(calls.map((call) => call.path)).toEqual(["/identity/connect/token", "/api/accounts/security-stamp"])
    expect(session.getStatus()).toBe("signed-out")
  }, 30_000)
})

describe("single sign-on's starting address (A-10)", () => {
  const navigated: string[] = []
  const stored = new Map<string, string>()

  function deployment(config: object | null, identity: string) {
    resetRuntimeConfig()
    answer = (path) =>
      path === "/api/config" ? { environment: { vault: "https://vault.example.org", identity } } : ({} as unknown)
    vi.stubGlobal("fetch", async (input: string) =>
      input === RUNTIME_CONFIG_PATH && config
        ? new Response(JSON.stringify(config), { headers: { "Content-Type": "application/json" } })
        : new Response("", { status: 404 })
    )
    vi.stubGlobal("window", { location: { assign: (url: string) => navigated.push(url) } })
    vi.stubGlobal("sessionStorage", {
      getItem: (key: string) => stored.get(key) ?? null,
      setItem: (key: string, value: string) => stored.set(key, value),
      removeItem: (key: string) => stored.delete(key),
    })
  }

  afterEach(() => {
    vi.unstubAllGlobals()
    navigated.length = 0
    stored.clear()
    answer = () => ({})
  })

  it("refuses an identity address other than the deployment's, before going anywhere", async () => {
    deployment({ ssoOrigin: "https://vault.example.org" }, "https://evil.example/identity")
    await expect(session.beginSso()).rejects.toBeInstanceOf(SsoOriginError)
    expect(navigated).toEqual([])
    expect(stored.size).toBe(0)
  })

  it("goes to the deployment's own address", async () => {
    deployment({ ssoOrigin: "https://vault.example.org" }, "https://vault.example.org/identity")
    void session.beginSso()
    await vi.waitFor(() => expect(navigated).toHaveLength(1))
    expect(navigated[0]).toMatch(/^https:\/\/vault\.example\.org\/identity\/connect\/authorize\?/)
  })

  it("goes where the server says when the deployment sets no address", async () => {
    deployment(null, "https://sso.example.org/identity")
    void session.beginSso()
    await vi.waitFor(() => expect(navigated).toHaveLength(1))
    expect(navigated[0]).toMatch(/^https:\/\/sso\.example\.org\//)
  })
})
