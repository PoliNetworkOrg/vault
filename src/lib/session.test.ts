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
const { checkAccountId } = await import("./vault/account-trust")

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
