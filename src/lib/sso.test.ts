import * as node from "node:crypto"

import { afterEach, beforeEach, describe, expect, it, vi } from "vite-plus/test"

import {
  SSO_FLOW_LIFETIME_MS,
  SSO_STATE_SUFFIX,
  SsoFlowError,
  authorizeUrl,
  captureSsoCallback,
  codeChallenge,
  createSsoFlow,
  parseSsoCallback,
  saveSsoFlow,
  takeSsoCallback,
  takeSsoFlow,
} from "./sso"

const stored = new Map<string, string>()

beforeEach(() => {
  stored.clear()
  vi.stubGlobal("sessionStorage", {
    getItem: (key: string) => stored.get(key) ?? null,
    setItem: (key: string, value: string) => stored.set(key, value),
    removeItem: (key: string) => stored.delete(key),
  })
})
afterEach(() => vi.unstubAllGlobals())

describe("single sign-on flow", () => {
  it("makes a state of at least 128 random bits, base64url, ending in the marker the bounce rule matches", () => {
    const flow = createSsoFlow()
    expect(flow.state).toMatch(/^[A-Za-z0-9_-]{22,}_pnvault$/)
    expect(SSO_STATE_SUFFIX).toBe("_pnvault")
    const random = flow.state.slice(0, -SSO_STATE_SUFFIX.length)
    expect(Buffer.from(random, "base64url").length * 8).toBeGreaterThanOrEqual(128)
    expect(createSsoFlow().state).not.toBe(flow.state)
  })

  it("makes a verifier RFC 7636 accepts", () => {
    const { codeVerifier } = createSsoFlow()
    expect(codeVerifier).toMatch(/^[A-Za-z0-9._~-]{43,128}$/)
    expect(createSsoFlow().codeVerifier).not.toBe(codeVerifier)
  })

  it("derives the S256 challenge as Node does", async () => {
    const { codeVerifier } = createSsoFlow()
    expect(await codeChallenge(codeVerifier)).toBe(node.createHash("sha256").update(codeVerifier).digest("base64url"))
  })

  it("hands the flow out once, for its own state", () => {
    const flow = createSsoFlow()
    saveSsoFlow(flow)
    expect(takeSsoFlow(flow.state)).toEqual(flow)
    expect(() => takeSsoFlow(flow.state)).toThrow(SsoFlowError)
    expect(stored.size).toBe(0)
  })

  it("refuses another state, and ends the attempt", () => {
    const flow = createSsoFlow()
    saveSsoFlow(flow)
    const forged = createSsoFlow().state
    expect(() => takeSsoFlow(forged)).toThrow(expect.objectContaining({ reason: "mismatch" }))
    expect(() => takeSsoFlow(flow.state)).toThrow(expect.objectContaining({ reason: "missing" }))
  })

  it("refuses a state without the marker, even when stored", () => {
    const flow = { ...createSsoFlow(), state: "abcdefabcdefabcdefabcdef" }
    saveSsoFlow(flow)
    expect(() => takeSsoFlow(flow.state)).toThrow(expect.objectContaining({ reason: "mismatch" }))
  })

  it("refuses a flow older than ten minutes", () => {
    const flow = createSsoFlow(1_000_000)
    saveSsoFlow(flow)
    expect(() => takeSsoFlow(flow.state, 1_000_000 + SSO_FLOW_LIFETIME_MS + 1)).toThrow(
      expect.objectContaining({ reason: "expired" })
    )
    expect(stored.size).toBe(0)

    saveSsoFlow(flow)
    expect(takeSsoFlow(flow.state, 1_000_000 + SSO_FLOW_LIFETIME_MS)).toEqual(flow)
  })

  it("refuses when nothing was started in this tab", () => {
    expect(() => takeSsoFlow(createSsoFlow().state)).toThrow(expect.objectContaining({ reason: "missing" }))
    stored.set("ssoFlow", "{not json")
    expect(() => takeSsoFlow(createSsoFlow().state)).toThrow(expect.objectContaining({ reason: "missing" }))
  })

  it("builds the authorize URL on the server's canonical origin", async () => {
    const flow = createSsoFlow()
    const url = new URL(
      authorizeUrl("https://vault.example.org/identity", "https://vault.example.org", flow, await codeChallenge("v"))
    )
    expect(url.origin + url.pathname).toBe("https://vault.example.org/identity/connect/authorize")
    expect(Object.fromEntries(url.searchParams)).toEqual({
      client_id: "web",
      redirect_uri: "https://vault.example.org/sso-connector.html",
      response_type: "code",
      scope: "api offline_access",
      state: flow.state,
      code_challenge: await codeChallenge("v"),
      code_challenge_method: "S256",
    })
    expect(url.searchParams.has("code_verifier")).toBe(false)
  })

  it("only navigates to web addresses", () => {
    expect(() => authorizeUrl("javascript:alert(1)//", "https://vault.example.org", createSsoFlow(), "c")).toThrow()
  })
})

describe("single sign-on callback", () => {
  it("reads code and state", () => {
    expect(parseSsoCallback("code=abc&state=x_pnvault&scope=api&iss=y")).toEqual({ code: "abc", state: "x_pnvault" })
    expect(parseSsoCallback("state=x_pnvault")).toBeNull()
    expect(parseSsoCallback("code=abc")).toBeNull()
  })

  it("takes the callback out of the URL before the router starts, and hands it out once", () => {
    const replaceState = vi.fn()
    captureSsoCallback(
      { hash: "#/sso?code=c0de&state=s_pnvault", pathname: "/", search: "" } as Location,
      { replaceState } as unknown as History
    )
    expect(replaceState).toHaveBeenCalledWith(null, "", "/#/sso")
    expect(takeSsoCallback()).toEqual({ code: "c0de", state: "s_pnvault" })
    expect(takeSsoCallback()).toBeNull()
  })

  it("leaves other URLs alone", () => {
    const replaceState = vi.fn()
    captureSsoCallback(
      { hash: "#/vault?item=1", pathname: "/", search: "" } as Location,
      {
        replaceState,
      } as unknown as History
    )
    expect(replaceState).not.toHaveBeenCalled()
    expect(takeSsoCallback()).toBeNull()
  })
})
