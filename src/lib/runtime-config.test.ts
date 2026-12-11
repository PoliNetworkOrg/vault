// The deployment's run-time settings (A-10): what the file may say, and that a restriction is never dropped because
// its file couldn't be read.
import { afterEach, describe, expect, it, vi } from "vite-plus/test"

import { RuntimeConfigError, parseRuntimeConfig, resetRuntimeConfig, runtimeConfig } from "./runtime-config"
import { SsoOriginError, authorizeUrl, createSsoFlow } from "./sso"

describe("the run-time settings", () => {
  afterEach(() => {
    vi.unstubAllGlobals()
    resetRuntimeConfig()
  })

  it("reads an origin, normalized, and nothing else", () => {
    expect(parseRuntimeConfig({})).toEqual({ ssoOrigin: null })
    expect(parseRuntimeConfig({ ssoOrigin: "" })).toEqual({ ssoOrigin: null })
    expect(parseRuntimeConfig({ ssoOrigin: "https://Vault.Example.org/" })).toEqual({
      ssoOrigin: "https://vault.example.org",
    })
    expect(parseRuntimeConfig({ ssoOrigin: "https://vault.example.org:443" })).toEqual({
      ssoOrigin: "https://vault.example.org",
    })
    for (const ssoOrigin of [
      "https://vault.example.org/identity",
      "https://vault.example.org?x",
      "https://user@vault.example.org",
      "javascript:alert(1)",
      "vault.example.org",
      42,
    ]) {
      expect(() => parseRuntimeConfig({ ssoOrigin })).toThrow(RuntimeConfigError)
    }
    expect(() => parseRuntimeConfig(null)).toThrow(RuntimeConfigError)
    expect(() => parseRuntimeConfig([])).toThrow(RuntimeConfigError)
  })

  it("fetches the file once, from the client's own origin; no file is no restriction", async () => {
    const fetched: [string, RequestInit][] = []
    vi.stubGlobal("fetch", async (input: string, init: RequestInit) => {
      fetched.push([input, init])
      return new Response(JSON.stringify({ ssoOrigin: "https://vault.example.org" }))
    })
    expect(await runtimeConfig()).toEqual({ ssoOrigin: "https://vault.example.org" })
    await runtimeConfig()
    expect(fetched).toHaveLength(1)
    expect(fetched[0]![0]).toBe("/client-config.json")
    expect(fetched[0]![1]).toMatchObject({ credentials: "omit", redirect: "error", cache: "no-store" })

    resetRuntimeConfig()
    vi.stubGlobal("fetch", async () => new Response("", { status: 404 }))
    expect(await runtimeConfig()).toEqual({ ssoOrigin: null })
  })

  it.each([
    ["a server error", () => new Response("", { status: 502 })],
    ["a page instead of the file", () => new Response("<!doctype html>", { headers: { "Content-Type": "text/html" } })],
    ["a malformed origin", () => new Response(JSON.stringify({ ssoOrigin: "https://vault.example.org/x" }))],
  ])("throws on %s, and tries again next time", async (_, answer) => {
    vi.stubGlobal("fetch", async () => answer())
    await expect(runtimeConfig()).rejects.toBeInstanceOf(RuntimeConfigError)
    vi.stubGlobal("fetch", async () => new Response("{}"))
    expect(await runtimeConfig()).toEqual({ ssoOrigin: null })
  })
})

describe("the authorize URL under a deployment's origin", () => {
  it("is refused on any other origin", () => {
    const flow = createSsoFlow()
    const allowed = "https://vault.example.org"
    expect(authorizeUrl("https://vault.example.org/identity", allowed, flow, "c", allowed)).toMatch(
      /^https:\/\/vault\.example\.org\/identity\/connect\/authorize\?/
    )
    for (const identity of [
      "https://evil.example/identity",
      "http://vault.example.org/identity",
      "https://vault.example.org:8443/identity",
      "https://vault.example.org.evil.example/identity",
    ]) {
      expect(() => authorizeUrl(identity, allowed, flow, "c", allowed)).toThrow(SsoOriginError)
    }
  })
})
