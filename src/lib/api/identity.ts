import { type KdfConfig, KdfType, WeakKdfError } from "@/lib/crypto/kdf"

import { apiFetch } from "./client"
import type { PreloginResponse, TokenResponse } from "./types"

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

export function passwordGrant(email: string, passwordHash: string, twoFactor?: TwoFactorInput): Promise<TokenResponse> {
  return tokenRequest({
    grant_type: "password",
    username: email,
    password: passwordHash,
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
  })
}

export function refreshGrant(refreshToken: string): Promise<TokenResponse> {
  return tokenRequest({ grant_type: "refresh_token", client_id: "web", refresh_token: refreshToken })
}

/** Asks the server to email a sign-in code, for accounts using email as their second factor. */
export async function sendEmailLoginCode(email: string, passwordHash: string): Promise<void> {
  await apiFetch("/api/two-factor/send-email-login", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ email, masterPasswordHash: passwordHash, deviceIdentifier: deviceIdentifier() }),
  })
}
