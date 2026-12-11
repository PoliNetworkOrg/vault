import { describe, expect, it } from "vite-plus/test"

import { ApiError } from "@/lib/api/client"
import { WeakKdfError } from "@/lib/crypto/kdf"
import { errorMessage, informativeServerText, messages } from "@/lib/errors"
import { WrongPasswordError } from "@/lib/session"
import { SsoFlowError } from "@/lib/sso"

const api = (status: number, message: string) => new ApiError(status, message, null)

describe("errorMessage", () => {
  it.each([
    ["SSO sign-in is required", messages.ssoRequired],
    ["Signups are disabled. You will need an invitation", messages.ssoNoAccount],
    ["Missing invitation", messages.ssoNoAccount],
    ["Email domain not allowed", messages.ssoDomain],
    ["Existing non SSO user with same email", messages.ssoExistingAccount],
    ["Email is not verified by the SSO provider", messages.ssoEmailUnverified],
    ["Invalid code cannot retrieve sso auth", messages.ssoExpired],
    ["SSO authorization failed: access_denied, User cancelled", messages.ssoRefused],
    ["Reset password key is required, but not provided.", messages.inviteRecovery],
  ])("maps Vaultwarden's %j to our copy", (server, shown) => {
    expect(errorMessage(api(400, server), "sso")).toBe(shown)
  })

  it("explains a single sign-on answer this tab didn't ask for", () => {
    expect(errorMessage(new SsoFlowError("mismatch"), "sso")).toBe(messages.ssoOtherTab)
    expect(errorMessage(new SsoFlowError("missing"), "sso")).toBe(messages.ssoOtherTab)
    expect(errorMessage(new SsoFlowError("expired"), "sso")).toBe(messages.ssoExpired)
  })

  it("maps Vaultwarden's wrong-credentials error to our copy", () => {
    expect(errorMessage(api(400, "Username or password is incorrect. Try again"), "sign-in")).toBe(
      messages.wrongCredentials
    )
  })

  it("never shows the server time or the client IP of a refused two-step code", () => {
    const message = errorMessage(
      api(400, "Invalid TOTP code! Server time: 2026-12-10 20:58:31 UTC IP: 172.17.0.1"),
      "two-factor"
    )
    expect(message).toBe(messages.wrongCode)
    expect(message).not.toMatch(/172\.17|20:58|Server time/)
  })

  it("says to wait when rate limited", () => {
    expect(errorMessage(api(429, "Too many requests"), "sign-in")).toBe(messages.rateLimited)
  })

  it("recognises a request that never reached the server", () => {
    expect(errorMessage(new TypeError("Failed to fetch"), "sync")).toBe(messages.offline)
    expect(errorMessage(new TypeError("NetworkError when attempting to fetch resource."))).toBe(messages.offline)
  })

  it("maps our own errors", () => {
    expect(errorMessage(new WrongPasswordError(), "unlock")).toBe(messages.wrongPassword)
    expect(errorMessage(new WeakKdfError("out of range"), "sign-in")).toBe(messages.weakKdf)
  })

  it("adds an informative server message to the context's fallback", () => {
    expect(errorMessage(api(400, "The field Name must be a string with a maximum length of 1000"), "save")).toBe(
      "Couldn't save the item. The field Name must be a string with a maximum length of 1000."
    )
  })

  it("doesn't pass server internals through", () => {
    expect(errorMessage(api(400, "Error at 10.0.0.12 on 2026-12-10 20:58"), "save")).toBe("Couldn't save the item.")
    expect(errorMessage(api(500, "panic at src/api/core.rs:12"), "sync")).toBe(
      "Couldn't sync. The server had a problem; try again later."
    )
    expect(errorMessage(api(404, "The server answered with status 404"), "action")).toBe("That didn't work. Try again.")
  })

  it("falls back to the context's sentence for anything unknown", () => {
    expect(errorMessage(new Error("Unexpected token < in JSON"), "unlock")).toBe(
      "Couldn't unlock the vault. Try again."
    )
    expect(errorMessage("weird", "generic")).toBe("Something went wrong. Try again.")
  })

  it("keeps server text out of sign-in errors", () => {
    expect(errorMessage(api(400, "Some other sign-in message"), "sign-in")).toBe("Couldn't sign in. Try again.")
  })
})

describe("informativeServerText", () => {
  it("accepts a short sentence", () => {
    expect(informativeServerText("Cipher is not write accessible")).toBe("Cipher is not write accessible")
  })

  it("refuses IP addresses, timestamps and long or multi-line text", () => {
    expect(informativeServerText("from 192.168.1.10")).toBeNull()
    expect(informativeServerText("from fe80::1:2:3")).toBeNull()
    expect(informativeServerText("at 20:58:31")).toBeNull()
    expect(informativeServerText("a\nb")).toBeNull()
    expect(informativeServerText("x".repeat(200))).toBeNull()
    expect(informativeServerText("")).toBeNull()
  })
})
