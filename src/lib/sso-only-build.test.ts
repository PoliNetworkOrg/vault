// A single-sign-on-only build (`VITE_SSO_ONLY=true`, the published image) never sends a master password hash to sign
// in: the session refuses before the server is asked anything, KDF settings included.
import { describe, expect, it, vi } from "vite-plus/test"

const calls: string[] = []

vi.mock("@/lib/build-config", () => ({ SSO_ONLY: true, REQUIRE_ITEM_KEYS: true }))
vi.mock("@/lib/api/client", async (original) => ({
  ...(await original<typeof import("@/lib/api/client")>()),
  apiFetch: async (path: string) => {
    calls.push(path)
    return {}
  },
}))

const { startSignIn } = await import("./session")
const { sendEmailLoginCode } = await import("./api/identity")

describe("a single-sign-on-only build", () => {
  it("refuses a master password sign-in before asking the server for anything", async () => {
    await expect(startSignIn("member@example.org", "a password")).rejects.toThrow(/isn't part of this build/)
    expect(calls).toEqual([])
  })

  it("refuses an email code sent with a password hash, and allows one without", async () => {
    await expect(sendEmailLoginCode({ email: "member@example.org", passwordHash: "hash" })).rejects.toThrow(
      /isn't part of this build/
    )
    expect(calls).toEqual([])
    await sendEmailLoginCode(null)
    expect(calls).toEqual(["/api/two-factor/send-email-login"])
  })
})
