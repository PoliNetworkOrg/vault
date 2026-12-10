import { useSyncExternalStore } from "react"

import { ApiError, apiFetch } from "@/lib/api/client"
import { type TwoFactorInput, passwordGrant, prelogin, refreshGrant } from "@/lib/api/identity"
import type { TokenErrorResponse, TokenResponse } from "@/lib/api/types"
import { clearClipboardNow } from "@/lib/clipboard"
import { DecryptionError, EncType, PrivateKey, decryptBytes, parseEncString } from "@/lib/crypto/enc-string"
import type { Bytes } from "@/lib/crypto/encoding"
import { type KdfConfig, deriveMasterKey, hashMasterKey, stretchMasterKey } from "@/lib/crypto/kdf"
import { type SymmetricKey, importSymmetricKey } from "@/lib/crypto/symmetric-key"
import { derivePinKey } from "@/lib/vault/org-trust"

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
  // Accounts from before key stretching encrypted the user key with the bare master key (type 0).
  const protectingKey =
    parseEncString(session.protectedUserKey).type === EncType.AesCbc256
      ? await importSymmetricKey(masterKey)
      : await stretchMasterKey(masterKey)

  const userKeyBytes = await decryptBytes(session.protectedUserKey, protectingKey)
  const userKey = await importSymmetricKey(userKeyBytes)
  const privateKey = session.protectedPrivateKey
    ? new PrivateKey(await decryptBytes(session.protectedPrivateKey, userKey))
    : null
  return {
    userKey,
    privateKey,
    localPasswordHash: await hashMasterKey(masterKey, password, 2),
    pinKey: await derivePinKey(userKeyBytes),
  }
}

export class WrongPasswordError extends Error {
  constructor() {
    super("Wrong master password")
  }
}

export async function unlock(password: string): Promise<void> {
  if (!stored) throw new Error("Not signed in")
  const masterKey = await deriveMasterKey(password, stored.email, stored.kdf)
  try {
    keys = await openKeys(stored, masterKey, password)
  } catch (error) {
    if (error instanceof DecryptionError) throw new WrongPasswordError()
    throw error
  }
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

/** The password step of signing in, kept between the password and the second factor. */
export interface SignInAttempt {
  email: string
  password: string
  kdf: KdfConfig
  masterKey: Bytes
  passwordHash: string
}

export async function startSignIn(email: string, password: string): Promise<SignInAttempt> {
  const normalized = email.trim()
  const kdf = await prelogin(normalized)
  const masterKey = await deriveMasterKey(password, normalized, kdf)
  return { email: normalized, password, kdf, masterKey, passwordHash: await hashMasterKey(masterKey, password, 1) }
}

export type SignInResult = { status: "signed-in" } | { status: "two-factor"; providers: number[] }

export async function completeSignIn(attempt: SignInAttempt, twoFactor?: TwoFactorInput): Promise<SignInResult> {
  let token: TokenResponse
  try {
    token = await passwordGrant(attempt.email, attempt.passwordHash, twoFactor)
  } catch (error) {
    const body = error instanceof ApiError ? (error.body as TokenErrorResponse | null) : null
    if (body?.twoFactorProviders?.length) {
      return { status: "two-factor", providers: body.twoFactorProviders.map(Number) }
    }
    throw error
  }

  if (!token.refresh_token) throw new Error("The server did not issue a refresh token")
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
  stored = session
  keys = opened
  writeStorage(session)
  emit()
  return { status: "signed-in" }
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
