/**
 * The browser side of single sign-on through Vaultwarden (OAuth 2.0 authorization code flow with PKCE).
 *
 * 1. `beginSso` creates a random `state` and PKCE verifier, keeps them in sessionStorage for this tab, and navigates
 *    the whole page to the server's `/identity/connect/authorize` on its canonical origin (its `DOMAIN`). It must be a
 *    top-level navigation there: Vaultwarden sets a browser-binding cookie on that origin and checks it when the
 *    identity provider sends the browser back.
 * 2. Vaultwarden ends the flow at `{DOMAIN}/sso-connector.html?code=…&state=…`, whatever redirect URI it was given.
 *    `public/sso-connector.html` hands `code` and `state` to `/#/sso`, where `captureSsoCallback` takes them out of
 *    the URL before the router starts.
 * 3. `takeSsoFlow` checks the returned state against the stored one, refuses expired flows and deletes the stored
 *    flow whatever the outcome; only then is the code exchanged, with the verifier, at `/identity/connect/token`.
 *
 * When the client runs on another host than `DOMAIN`, the deployment bounces `{DOMAIN}/sso-connector.html` to this
 * host's `/sso-connector.html` with the same query, but only for states ending in `SSO_STATE_SUFFIX`. Keep it as is.
 */
import { type Bytes, utf8ToBytes } from "@/lib/crypto/encoding"
import { UserFacingError } from "@/lib/user-error"

/** Marks this client's states, so a reverse proxy in front of Vaultwarden can send the callback back to its host. */
export const SSO_STATE_SUFFIX = "_pnvault"

/** Vaultwarden forgets an authorization after 10 minutes too (`SSO_AUTH_EXPIRATION`). */
export const SSO_FLOW_LIFETIME_MS = 10 * 60_000

const STORAGE_KEY = "ssoFlow"

/** The secrets of one sign-in attempt: single-use, short-lived, and unrelated to the vault's keys. */
export interface SsoFlow {
  state: string
  codeVerifier: string
  createdAt: number
}

export type SsoCallback = { code: string; state: string }

export class SsoFlowError extends Error {
  readonly reason: "missing" | "mismatch" | "expired"

  constructor(reason: SsoFlowError["reason"]) {
    super(
      {
        missing: "No single sign-on was started in this tab",
        mismatch: "The single sign-on answer doesn't match the sign-in started in this tab",
        expired: "The single sign-on took too long",
      }[reason]
    )
    this.reason = reason
  }
}

export function bytesToBase64Url(bytes: Bytes): string {
  let binary = ""
  for (const byte of bytes) binary += String.fromCharCode(byte)
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "")
}

function randomBase64Url(byteLength: number): string {
  return bytesToBase64Url(crypto.getRandomValues(new Uint8Array(byteLength)))
}

/** 256 random bits each: well above the 128 the state needs, and a 43-character verifier as RFC 7636 asks. */
export function createSsoFlow(now = Date.now()): SsoFlow {
  return { state: randomBase64Url(32) + SSO_STATE_SUFFIX, codeVerifier: randomBase64Url(32), createdAt: now }
}

/** RFC 7636 S256: base64url(SHA-256(verifier)), the only method Vaultwarden accepts. */
export async function codeChallenge(codeVerifier: string): Promise<string> {
  return bytesToBase64Url(new Uint8Array(await crypto.subtle.digest("SHA-256", utf8ToBytes(codeVerifier))))
}

export function saveSsoFlow(flow: SsoFlow): void {
  sessionStorage.setItem(STORAGE_KEY, JSON.stringify(flow))
}

export function clearSsoFlow(): void {
  try {
    sessionStorage.removeItem(STORAGE_KEY)
  } catch (error) {
    console.error(error)
  }
}

function readSsoFlow(): SsoFlow | null {
  try {
    const raw = sessionStorage.getItem(STORAGE_KEY)
    if (!raw) return null
    const flow = JSON.parse(raw) as Partial<SsoFlow>
    if (typeof flow.state !== "string" || typeof flow.codeVerifier !== "string" || typeof flow.createdAt !== "number") {
      return null
    }
    return { state: flow.state, codeVerifier: flow.codeVerifier, createdAt: flow.createdAt }
  } catch (error) {
    console.error(error)
    return null
  }
}

/** Constant-time comparison, so a forged state learns nothing from timing. */
function sameString(a: string, b: string): boolean {
  if (a.length !== b.length) return false
  let difference = 0
  for (let i = 0; i < a.length; i++) difference |= a.charCodeAt(i) ^ b.charCodeAt(i)
  return difference === 0
}

/**
 * The flow this tab started, if `state` is its state and it hasn't expired. The stored flow is deleted in every case:
 * a callback is answered once, and a mismatched one ends the attempt rather than leaving it open to another try.
 */
export function takeSsoFlow(state: string, now = Date.now()): SsoFlow {
  const flow = readSsoFlow()
  clearSsoFlow()
  if (!flow) throw new SsoFlowError("missing")
  if (!state.endsWith(SSO_STATE_SUFFIX) || !sameString(flow.state, state)) throw new SsoFlowError("mismatch")
  if (now - flow.createdAt > SSO_FLOW_LIFETIME_MS || now < flow.createdAt) throw new SsoFlowError("expired")
  return flow
}

/** Where Vaultwarden sends web clients back to; it ignores the value it is given for them, but requires one. */
export function ssoRedirectUri(vaultUrl: string): string {
  return `${vaultUrl.replace(/\/+$/, "")}/sso-connector.html`
}

/** The server named another address than the one this deployment allows for single sign-on (`runtime-config.ts`). */
export class SsoOriginError extends UserFacingError {
  constructor() {
    super("The server sent single sign-on to an address this client isn't set up for. Nothing was sent; tell an admin.")
    this.name = "SsoOriginError"
  }
}

/**
 * The authorize URL on the server's identity origin. With `allowedOrigin` (the deployment's `ssoOrigin`), any other
 * origin is refused before the tab goes anywhere: a server can't send the sign-in to a page of its choosing.
 */
export function authorizeUrl(
  identityUrl: string,
  vaultUrl: string,
  flow: SsoFlow,
  challenge: string,
  allowedOrigin: string | null = null
): string {
  const url = new URL(`${identityUrl.replace(/\/+$/, "")}/connect/authorize`)
  if (url.protocol !== "https:" && url.protocol !== "http:") throw new Error("The server's address isn't a web address")
  if (allowedOrigin !== null && url.origin !== allowedOrigin) throw new SsoOriginError()
  url.search = new URLSearchParams({
    client_id: "web",
    redirect_uri: ssoRedirectUri(vaultUrl),
    response_type: "code",
    scope: "api offline_access",
    state: flow.state,
    code_challenge: challenge,
    code_challenge_method: "S256",
  }).toString()
  return url.toString()
}

/** `code` and `state` from the query the connector page passes on, or null when either is missing. */
export function parseSsoCallback(query: string): SsoCallback | null {
  const params = new URLSearchParams(query)
  const code = params.get("code")
  const state = params.get("state")
  return code && state ? { code, state } : null
}

let captured: SsoCallback | null = null

/**
 * Takes the callback out of `/#/sso?code=…&state=…` before the router reads the URL, so the code stays out of the
 * router's state and the history entry. Call it once, before creating the router.
 */
export function captureSsoCallback(location: Location, history: History): void {
  const match = /^#\/sso\?(.*)$/.exec(location.hash)
  if (!match) return
  captured = parseSsoCallback(match[1] ?? "")
  history.replaceState(null, "", `${location.pathname}${location.search}#/sso`)
}

/** The captured callback, handed out once. */
export function takeSsoCallback(): SsoCallback | null {
  const callback = captured
  captured = null
  return callback
}
