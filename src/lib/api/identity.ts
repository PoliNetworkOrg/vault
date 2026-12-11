import { SSO_ONLY } from "@/lib/build-config"
import { type KdfConfig, KdfType, WeakKdfError } from "@/lib/crypto/kdf"

import { ApiError, apiFetch } from "./client"
import type { PreloginResponse, ServerConfigResponse, TokenResponse } from "./types"

/** Bitwarden's DeviceType values for web browsers. */
const browserDevice = (() => {
  const ua = navigator.userAgent
  if (/Edg\//.test(ua)) return { type: 12, name: "edge" }
  if (/OPR\//.test(ua)) return { type: 11, name: "opera" }
  if (/Vivaldi/.test(ua)) return { type: 18, name: "vivaldi" }
  if (/Firefox\//.test(ua)) return { type: 10, name: "firefox" }
  if (/Chrome\//.test(ua)) return { type: 9, name: "chrome" }
  if (/Safari\//.test(ua)) return { type: 17, name: "safari" }
  return { type: 14, name: "browser" }
})()

/**
 * A stable identifier for this browser. Vaultwarden registers each new identifier as a new device and may email the
 * account owner about it, so it is kept across sessions rather than generated per sign-in.
 */
export function deviceIdentifier(): string {
  try {
    let id = localStorage.getItem("deviceIdentifier")
    if (!id) {
      id = crypto.randomUUID()
      localStorage.setItem("deviceIdentifier", id)
    }
    return id
  } catch {
    return crypto.randomUUID()
  }
}

export async function prelogin(email: string): Promise<KdfConfig> {
  const response = await apiFetch<PreloginResponse>("/identity/accounts/prelogin", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ email }),
  })
  return kdfFromResponse(response)
}

export function kdfFromResponse(response: PreloginResponse): KdfConfig {
  if (response.kdf === KdfType.Argon2id) {
    return {
      type: KdfType.Argon2id,
      iterations: response.kdfIterations,
      memory: response.kdfMemory ?? 0,
      parallelism: response.kdfParallelism ?? 0,
    }
  }
  if (response.kdf === KdfType.Pbkdf2) return { type: KdfType.Pbkdf2, iterations: response.kdfIterations }
  throw new WeakKdfError("The server asked for an unknown key derivation function")
}

export interface TwoFactorInput {
  provider: number
  token: string
  remember: boolean
}

function tokenRequest(fields: Record<string, string>): Promise<TokenResponse> {
  return apiFetch<TokenResponse>("/identity/connect/token", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded; charset=utf-8" },
    body: new URLSearchParams(fields),
  })
}

/** The fields every sign-in grant sends: the client, the scopes and this browser as a device. */
function signInFields(twoFactor?: TwoFactorInput): Record<string, string> {
  return {
    scope: "api offline_access",
    client_id: "web",
    deviceType: String(browserDevice.type),
    deviceIdentifier: deviceIdentifier(),
    deviceName: browserDevice.name,
    ...(twoFactor && {
      twoFactorProvider: String(twoFactor.provider),
      twoFactorToken: twoFactor.token,
      twoFactorRemember: twoFactor.remember ? "1" : "0",
    }),
  }
}

export function passwordGrant(email: string, passwordHash: string, twoFactor?: TwoFactorInput): Promise<TokenResponse> {
  return tokenRequest({ grant_type: "password", username: email, password: passwordHash, ...signInFields(twoFactor) })
}

/**
 * Exchanges a single sign-on code. Vaultwarden keeps the identity provider's answer for the code until the sign-in
 * completes, so the same code and verifier are sent again with the second factor.
 */
export function authorizationCodeGrant(
  code: string,
  codeVerifier: string,
  redirectUri: string,
  twoFactor?: TwoFactorInput
): Promise<TokenResponse> {
  return tokenRequest({
    grant_type: "authorization_code",
    code,
    code_verifier: codeVerifier,
    redirect_uri: redirectUri,
    ...signInFields(twoFactor),
  })
}

export function refreshGrant(refreshToken: string): Promise<TokenResponse> {
  return tokenRequest({ grant_type: "refresh_token", client_id: "web", refresh_token: refreshToken })
}

/**
 * Asks the server to email a sign-in code, for accounts using email as their second factor. A password sign-in proves
 * itself with the password hash; a single sign-on has no password yet, and the server finds the account from this
 * device's pending sign-in.
 */
export async function sendEmailLoginCode(credentials: { email: string; passwordHash: string } | null): Promise<void> {
  // A build with `VITE_SSO_ONLY` never sends a master password hash to sign in (`src/lib/build-config.ts`).
  if (SSO_ONLY && credentials) throw new Error("Master password sign-in isn't part of this build")
  await apiFetch("/api/two-factor/send-email-login", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      ...(credentials && { email: credentials.email, masterPasswordHash: credentials.passwordHash }),
      deviceIdentifier: deviceIdentifier(),
    }),
  })
}

/** The server's canonical addresses (its `DOMAIN`), which may differ from the origin this page was served from. */
export async function serverEnvironment(): Promise<{ vault: string; identity: string }> {
  const config = await apiFetch<ServerConfigResponse>("/api/config")
  const vault = config.environment?.vault
  const identity = config.environment?.identity || (vault ? `${vault.replace(/\/+$/, "")}/identity` : null)
  if (!vault || !identity) throw new Error("The server didn't say where it is")
  return { vault, identity }
}

export interface SsoAvailability {
  enabled: boolean
  /** Signing in with the master password is refused: single sign-on is the only way in. */
  only: boolean
}

/**
 * Whether the server offers single sign-on, and requires it. Vaultwarden publishes neither in its API config, so:
 * - `/identity/sso/prevalidate` answers only when SSO is enabled;
 * - an empty password grant is refused with "SSO sign-in is required" before any field is read when SSO is the only
 *   way in, and with a missing-field error otherwise. It names no account, so it neither counts as a failed sign-in
 *   nor touches the rate limit.
 * Anything unexpected leaves the password form available.
 */
export async function ssoAvailability(): Promise<SsoAvailability> {
  try {
    await apiFetch("/identity/sso/prevalidate")
  } catch (error) {
    if (error instanceof ApiError) return { enabled: false, only: false }
    throw error
  }
  try {
    await tokenRequest({ grant_type: "password" })
  } catch (error) {
    if (error instanceof ApiError) return { enabled: true, only: isSsoRequired(error) }
    console.error(error)
  }
  return { enabled: true, only: false }
}

export function isSsoRequired(error: unknown): boolean {
  return error instanceof ApiError && /sso sign-in is required/i.test(error.message)
}
