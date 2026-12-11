import { useSyncExternalStore } from "react"

import { ApiError, apiFetch } from "@/lib/api/client"
import {
  type TwoFactorInput,
  authorizationCodeGrant,
  kdfFromResponse,
  passwordGrant,
  prelogin,
  refreshGrant,
  serverEnvironment,
} from "@/lib/api/identity"
import type { MasterPasswordPolicy, TokenErrorResponse, TokenResponse } from "@/lib/api/types"
import { SSO_ONLY } from "@/lib/build-config"
import { clearClipboardNow } from "@/lib/clipboard"
import { DEFAULT_KDF, assertModernProtectedUserKey, generateAccountKeys, openUserKey } from "@/lib/crypto/account-keys"
import { DecryptionError, PrivateKey, decryptBytes } from "@/lib/crypto/enc-string"
import { type Bytes, base64ToBytes, bytesToUtf8 } from "@/lib/crypto/encoding"
import { type KdfConfig, KdfType, deriveMasterKey, hashMasterKey } from "@/lib/crypto/kdf"
import { type SymmetricKey, importAuthenticatedKey } from "@/lib/crypto/symmetric-key"
import { runtimeConfig } from "@/lib/runtime-config"
import {
  type SsoCallback,
  authorizeUrl,
  codeChallenge,
  createSsoFlow,
  saveSsoFlow,
  ssoRedirectUri,
  takeSsoFlow,
} from "@/lib/sso"
import { pinAccountId } from "@/lib/vault/account-trust"
import { derivePinKey } from "@/lib/vault/org-trust"
import { type AccountPinOrigin, migrateNamespace, trustStore } from "@/lib/vault/org-trust-store"

/**
 * What survives a reload, in sessionStorage (gone when the tab closes): tokens and the account's keys *as the server
 * stores them*, encrypted. Opening them needs the master password again, so a reload always lands on the lock screen.
 */
interface StoredSession {
  email: string
  kdf: KdfConfig
  accessToken: string
  refreshToken: string
  accessTokenExpiresAt: number
  protectedUserKey: string
  protectedPrivateKey: string | null
}

/** The decrypted keys. Memory only; dropped on lock. */
export interface UnlockedKeys {
  userKey: SymmetricKey
  privateKey: PrivateKey | null
  /** Master key hashed twice, to check a re-entered password (master password re-prompt) without the server. */
  localPasswordHash: string
  /** Derived from the user key, for the organization key pins (`src/lib/vault/org-trust.ts`). */
  pinKey?: CryptoKey | null
}

export type SessionStatus = "signed-out" | "locked" | "unlocked"

const STORAGE_KEY = "session"

function readStorage(): StoredSession | null {
  try {
    const raw = sessionStorage.getItem(STORAGE_KEY)
    return raw ? (JSON.parse(raw) as StoredSession) : null
  } catch {
    return null
  }
}

function writeStorage(session: StoredSession | null): void {
  try {
    if (session) sessionStorage.setItem(STORAGE_KEY, JSON.stringify(session))
    else sessionStorage.removeItem(STORAGE_KEY)
  } catch (error) {
    console.error(error)
  }
}

let stored = readStorage()
let refreshing: Promise<string> | null = null
let keys: UnlockedKeys | null = null
const listeners = new Set<() => void>()

function emit(): void {
  for (const listener of listeners) listener()
}

export function getStatus(): SessionStatus {
  if (!stored) return "signed-out"
  return keys ? "unlocked" : "locked"
}

export function subscribe(listener: () => void): () => void {
  listeners.add(listener)
  return () => listeners.delete(listener)
}

export function useSessionStatus(): SessionStatus {
  return useSyncExternalStore(subscribe, getStatus)
}

export function getEmail(): string | null {
  return stored?.email ?? null
}

export function getKeys(): UnlockedKeys {
  if (!keys) throw new Error("The vault is locked")
  return keys
}

async function openKeys(session: StoredSession, masterKey: Bytes, password: string): Promise<UnlockedKeys> {
  // Only a type 2 protected user key holding a 64-byte key: legacy formats are refused (`LegacyAccountError`).
  const userKeyBytes = await openUserKey(session.protectedUserKey, masterKey)
  // Both copy the bytes when they start; the user key then lives on only as non-extractable keys.
  const [userKey, pinKey] = await Promise.all([
    importAuthenticatedKey(userKeyBytes),
    derivePinKey(userKeyBytes),
  ]).finally(() => userKeyBytes.fill(0))
  // Before anything reads or writes the trust book: a book from before the namespace key moves to its namespace.
  await migrateNamespace(trustStore, pinKey).catch((error: unknown) => console.error(error))
  const privateKey = session.protectedPrivateKey
    ? new PrivateKey(await decryptBytes(session.protectedPrivateKey, userKey))
    : null
  return {
    userKey,
    privateKey,
    localPasswordHash: await hashMasterKey(masterKey, password, 2),
    pinKey,
  }
}

export class WrongPasswordError extends Error {
  constructor() {
    super("Wrong master password")
  }
}

/**
 * Pins the token's `sub` as the account's user id on this device, the first time it is seen with the account's keys
 * (`account-trust.ts`). Best effort: without the pin, Settings withholds the fingerprint phrase.
 */
async function pinUserId(opened: UnlockedKeys, accessToken: string, origin: AccountPinOrigin): Promise<void> {
  const sub = tokenClaim(accessToken, "sub")
  if (!opened.pinKey || !sub) return
  try {
    await pinAccountId(opened.pinKey, sub, origin)
  } catch (error) {
    console.error(error)
  }
}

export async function unlock(password: string): Promise<void> {
  if (!stored) throw new Error("Not signed in")
  const session = stored
  const masterKey = await deriveMasterKey(password, session.email, session.kdf)
  try {
    keys = await openKeys(session, masterKey, password)
  } catch (error) {
    if (error instanceof DecryptionError) throw new WrongPasswordError()
    throw error
  }
  await pinUserId(keys, session.accessToken, "first-unlock")
  emit()
}

/** A value copied from the vault doesn't outlive the unlocked session. */
function clearClipboard(): void {
  clearClipboardNow().catch((error: unknown) => console.error(error))
}

export function lock(): void {
  clearClipboard()
  if (!keys) return
  keys = null
  emit()
}

export function signOut(): void {
  clearClipboard()
  refreshing = null
  stored = null
  keys = null
  writeStorage(null)
  emit()
}

export async function verifyPassword(password: string): Promise<boolean> {
  if (!stored || !keys) return false
  const masterKey = await deriveMasterKey(password, stored.email, stored.kdf)
  return (await hashMasterKey(masterKey, password, 2)) === keys.localPasswordHash
}

/**
 * Ends every session of the account on the server ("Deauthorize sessions": a new security stamp, every device
 * removed), then this one. The server checks the master password hash, derived with the KDF settings this session
 * unlocked with, never with settings asked of the server again: those opened the account's keys, so they are the
 * account's own, while a fresh `prelogin` could name cheaper ones (paper BW07). The password is checked locally first,
 * so a mistyped one never reaches the server.
 */
export async function signOutEverywhere(password: string): Promise<void> {
  const session = stored
  if (!session || !keys) throw new Error("The vault is locked")
  const masterKey = await deriveMasterKey(password, session.email, session.kdf)
  if ((await hashMasterKey(masterKey, password, 2)) !== keys.localPasswordHash) throw new WrongPasswordError()
  await authedFetch("/api/accounts/security-stamp", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ masterPasswordHash: await hashMasterKey(masterKey, password, 1) }),
  })
  // Every session of the account just ended on the server, this one included. Signed out whatever happened to the
  // session object meanwhile: a token refresh on the way (an expiring token, or the seconds of the KDF) replaces it.
  signOut()
}

/** The password step of signing in, kept between the password and the second factor. */
export interface SignInAttempt {
  email: string
  password: string
  kdf: KdfConfig
  masterKey: Bytes
  passwordHash: string
}

export async function startSignIn(email: string, password: string): Promise<SignInAttempt> {
  // Not reachable from the UI of such a build; refused here too, before the server is asked for KDF settings.
  if (SSO_ONLY) throw new Error("Master password sign-in isn't part of this build")
  const normalized = email.trim()
  const kdf = await prelogin(normalized)
  const masterKey = await deriveMasterKey(password, normalized, kdf)
  return { email: normalized, password, kdf, masterKey, passwordHash: await hashMasterKey(masterKey, password, 1) }
}

export type SignInResult = { status: "signed-in" } | { status: "two-factor"; providers: number[] }

type TwoFactorRequired = { status: "two-factor"; providers: number[] }

/** A grant refused for want of a second factor becomes a result; any other refusal is thrown. */
async function requestToken(grant: () => Promise<TokenResponse>): Promise<TokenResponse | TwoFactorRequired> {
  try {
    return await grant()
  } catch (error) {
    const body = error instanceof ApiError ? (error.body as TokenErrorResponse | null) : null
    if (body?.twoFactorProviders?.length) {
      return { status: "two-factor", providers: body.twoFactorProviders.map(Number) }
    }
    throw error
  }
}

function isTwoFactor(result: TokenResponse | TwoFactorRequired): result is TwoFactorRequired {
  return "status" in result
}

export async function completeSignIn(attempt: SignInAttempt, twoFactor?: TwoFactorInput): Promise<SignInResult> {
  const token = await requestToken(() => passwordGrant(attempt.email, attempt.passwordHash, twoFactor))
  if (isTwoFactor(token)) return token

  if (!token.refresh_token) throw new Error("The server did not issue a refresh token")
  if (!token.key) throw new Error("The server did not send the account's key")
  const session: StoredSession = {
    email: attempt.email,
    kdf: attempt.kdf,
    accessToken: token.access_token,
    refreshToken: token.refresh_token,
    accessTokenExpiresAt: Date.now() + token.expires_in * 1000,
    protectedUserKey: token.key,
    protectedPrivateKey: token.privateKey ?? null,
  }
  const opened = await openKeys(session, attempt.masterKey, attempt.password)
  await pinUserId(opened, session.accessToken, "first-unlock")
  stored = session
  keys = opened
  writeStorage(session)
  emit()
  return { status: "signed-in" }
}

/**
 * Starts single sign-on: navigates this tab to the server's authorize endpoint, on the server's own origin. The
 * promise never resolves when the navigation starts.
 */
export async function beginSso(): Promise<never> {
  const [environment, config] = await Promise.all([serverEnvironment(), runtimeConfig()])
  const flow = createSsoFlow()
  const challenge = await codeChallenge(flow.codeVerifier)
  const url = authorizeUrl(environment.identity, environment.vault, flow, challenge, config.ssoOrigin)
  saveSsoFlow(flow)
  window.location.assign(url)
  return new Promise<never>(() => {})
}

/** A single sign-on checked against the flow this tab started, ready to exchange its code. */
export interface SsoAttempt {
  code: string
  codeVerifier: string
  redirectUri: string
}

/** Checks the callback's state against the flow this tab started (and drops the flow), before anything is sent. */
export async function startSsoSignIn(callback: SsoCallback): Promise<SsoAttempt> {
  const flow = takeSsoFlow(callback.state)
  const environment = await serverEnvironment()
  return { code: callback.code, codeVerifier: flow.codeVerifier, redirectUri: ssoRedirectUri(environment.vault) }
}

/** An account created by single sign-on that has no master password, and so no keys, yet. Memory only. */
export interface NewSsoAccount {
  email: string
  accessToken: string
  refreshToken: string
  accessTokenExpiresAt: number
  policy: MasterPasswordPolicy | null
}

export type SsoSignInResult =
  | { status: "locked" }
  | TwoFactorRequired
  | { status: "needs-password"; account: NewSsoAccount }

/** A string claim of the access token Vaultwarden issued. Only read, never trusted for authorization. */
function tokenClaim(accessToken: string, claim: "email" | "sub"): string | null {
  const payload = accessToken.split(".")[1]
  if (!payload) return null
  try {
    const base64 = payload
      .replace(/-/g, "+")
      .replace(/_/g, "/")
      .padEnd(Math.ceil(payload.length / 4) * 4, "=")
    const claims = JSON.parse(bytesToUtf8(base64ToBytes(base64))) as Record<string, unknown>
    const value = claims[claim]
    return typeof value === "string" && value ? value : null
  } catch (error) {
    console.error(error)
    return null
  }
}

/** The account's email, from the access token. */
function tokenEmail(accessToken: string): string {
  const email = tokenClaim(accessToken, "email")
  if (!email) throw new Error("The server's token doesn't say which account signed in")
  return email
}

/**
 * The account's user id, from the access token's `sub`, as stock Bitwarden clients take it: the input of the account
 * fingerprint phrase (`account-fingerprint.ts`). Like `profile.id`, the server chose it; it is never a storage key, and
 * the phrase is shown only while it equals the id pinned on this device (`account-trust.ts`).
 */
export function getUserId(): string | null {
  return stored ? tokenClaim(stored.accessToken, "sub") : null
}

/**
 * Exchanges the single sign-on code. Single sign-on proves who the user is, not their master password, so an account
 * that has one is stored locked: the lock screen derives the keys from the master password, without the server. An
 * account without one must choose it first (`setSsoMasterPassword`).
 */
export async function completeSsoSignIn(attempt: SsoAttempt, twoFactor?: TwoFactorInput): Promise<SsoSignInResult> {
  const token = await requestToken(() =>
    authorizationCodeGrant(attempt.code, attempt.codeVerifier, attempt.redirectUri, twoFactor)
  )
  if (isTwoFactor(token)) return token

  if (!token.refresh_token) throw new Error("The server did not issue a refresh token")
  const tokens = {
    email: tokenEmail(token.access_token),
    accessToken: token.access_token,
    refreshToken: token.refresh_token,
    accessTokenExpiresAt: Date.now() + token.expires_in * 1000,
  }

  const hasMasterPassword = token.userDecryptionOptions?.hasMasterPassword ?? Boolean(token.key)
  if (!hasMasterPassword) {
    if (token.key) throw new Error("This account is unlocked without a master password, which isn't supported")
    return { status: "needs-password", account: { ...tokens, policy: token.masterPasswordPolicy ?? null } }
  }
  if (!token.key) throw new Error("The server did not send the account's key")
  // Refused now rather than at the lock screen: a legacy key would never unlock here.
  assertModernProtectedUserKey(token.key)

  const session: StoredSession = {
    ...tokens,
    kdf: kdfFromResponse(token),
    protectedUserKey: token.key,
    protectedPrivateKey: token.privateKey ?? null,
  }
  stored = session
  keys = null
  writeStorage(session)
  emit()
  return { status: "locked" }
}

/**
 * Gives an account created by single sign-on its master password and keys, then opens the vault. Vaultwarden accepts
 * the invitation to `orgIdentifier` here, and every pending invitation when it doesn't send email.
 */
export async function setSsoMasterPassword(
  account: NewSsoAccount,
  password: string,
  /** The organization whose invitation brought the user here (`src/lib/invite.ts`): joined in the same call. */
  orgIdentifier?: string
): Promise<void> {
  const kdf = DEFAULT_KDF
  const generated = await generateAccountKeys(password, account.email, kdf)
  await apiFetch("/api/accounts/set-password", {
    method: "POST",
    headers: { "Content-Type": "application/json", Authorization: `Bearer ${account.accessToken}` },
    body: JSON.stringify({
      kdf: kdf.type,
      kdfIterations: kdf.iterations,
      kdfMemory: kdf.type === KdfType.Argon2id ? kdf.memory : null,
      kdfParallelism: kdf.type === KdfType.Argon2id ? kdf.parallelism : null,
      key: generated.protectedUserKey,
      keys: { encryptedPrivateKey: generated.protectedPrivateKey, publicKey: generated.publicKey },
      masterPasswordHash: generated.masterPasswordHash,
      masterPasswordHint: null,
      orgIdentifier: orgIdentifier ?? null,
    }),
  })

  const session: StoredSession = {
    email: account.email,
    kdf,
    accessToken: account.accessToken,
    refreshToken: account.refreshToken,
    accessTokenExpiresAt: account.accessTokenExpiresAt,
    protectedUserKey: generated.protectedUserKey,
    protectedPrivateKey: generated.protectedPrivateKey,
  }
  const opened = await openKeys(session, generated.masterKey, password)
  // This token was issued before the key pair existed: its `sub` couldn't be chosen to match the key.
  await pinUserId(opened, session.accessToken, "set-password")
  stored = session
  keys = opened
  writeStorage(session)
  emit()
}

async function refreshAccessToken(): Promise<string> {
  const session = stored
  if (!session) throw new Error("Not signed in")
  try {
    const token = await refreshGrant(session.refreshToken)
    // Signed out, or signed in again, while the refresh was in flight: its tokens belong to a session that is over.
    if (stored !== session) throw new Error("Signed out during the token refresh")
    stored = {
      ...session,
      accessToken: token.access_token,
      refreshToken: token.refresh_token ?? session.refreshToken,
      accessTokenExpiresAt: Date.now() + token.expires_in * 1000,
    }
    writeStorage(stored)
    return stored.accessToken
  } catch (error) {
    // A refused refresh token means the session is over (revoked, expired, password changed elsewhere).
    if (stored === session && error instanceof ApiError && (error.status === 400 || error.status === 401)) signOut()
    throw error
  }
}

async function accessToken(forceRefresh = false): Promise<string> {
  if (!stored) throw new Error("Not signed in")
  if (!forceRefresh && stored.accessTokenExpiresAt - Date.now() > 60_000) return stored.accessToken
  refreshing ??= refreshAccessToken().finally(() => {
    refreshing = null
  })
  return refreshing
}

/** An authenticated API call, refreshing the access token when it is about to expire or is refused once. */
export async function authedFetch<T>(path: string, init: RequestInit = {}): Promise<T> {
  const call = async (token: string) => {
    const headers = new Headers(init.headers)
    headers.set("Authorization", `Bearer ${token}`)
    return apiFetch<T>(path, { ...init, headers })
  }
  try {
    return await call(await accessToken())
  } catch (error) {
    if (error instanceof ApiError && error.status === 401) return call(await accessToken(true))
    throw error
  }
}
