import { bytesToBase64, utf8ToBytes } from "@/lib/crypto/encoding"

import { type AccountPinOrigin, type TrustStore, emptyBook, trustNamespace, trustStore } from "./org-trust-store"

/**
 * The account's user id, pinned on this device so the account fingerprint phrase can't be steered (A-02).
 *
 * The phrase (`account-fingerprint.ts`) is computed from the account's public key and its user id, and both sides of
 * the comparison take the user id from the server: this client from the access token's `sub`, the admin's client from
 * the member list. A server that wants the organization key can keep a key pair of its own and search for two user
 * ids, one for the member under the real key and one for the admin under its own, whose phrases match: about 2^33
 * HMACs for five words, a two-list (birthday) search, hours on one core. It then serves one id as the member's `sub`
 * and the other to the admin.
 *
 * So the `sub` is pinned in the trust book the first time this device sees it with the account's keys:
 *
 * - at `set-password`, when single sign-on created the account: the token was issued before the key pair existed, so
 *   the server couldn't choose the id to match it. A matching phrase then costs the server a search against one fixed
 *   target, about 2^64.
 * - otherwise at the first unlock on this device: the server could already have chosen the id, but must keep it from
 *   then on, before it knows which admin key it will need.
 *
 * The phrase is shown only while the current token's `sub` equals the pin. The pin is `HMAC(pinKey, label ‖ sub)`, so
 * a storage writer without the user key can't forge it.
 */

const SUB_LABEL = "pnvault account user id v1\u0000"

export async function accountIdPin(pinKey: CryptoKey, sub: string): Promise<string> {
  const mac = await crypto.subtle.sign("HMAC", pinKey, utf8ToBytes(SUB_LABEL + sub))
  return bytesToBase64(new Uint8Array(mac))
}

/**
 * Pins `sub` for the account, unless something is pinned already (the first sighting stays). The pin is computed
 * first, so the book is read, changed and written in one step: nothing another tab or a sync recorded meanwhile is
 * overwritten with an older copy.
 */
export async function pinAccountId(
  pinKey: CryptoKey,
  sub: string,
  origin: AccountPinOrigin,
  store: TrustStore = trustStore
): Promise<void> {
  const [namespace, pin] = await Promise.all([trustNamespace(pinKey), accountIdPin(pinKey, sub)])
  const book = store.load(namespace) ?? emptyBook()
  if (book.account) return
  store.save(namespace, { ...book, account: { pin, origin } })
}

export type AccountIdCheck =
  /** The current `sub` is the one pinned on this device, since `origin`. */
  | { status: "pinned"; origin: AccountPinOrigin }
  /** The server names the account differently now: the phrase must not be shown. */
  | { status: "changed" }
  /** Nothing pinned (storage refused or cleared since the unlock) or no `sub`: the phrase can't be vouched for. */
  | { status: "unknown" }

export async function checkAccountId(
  pinKey: CryptoKey | null | undefined,
  sub: string | null,
  store: TrustStore = trustStore
): Promise<AccountIdCheck> {
  if (!pinKey || !sub) return { status: "unknown" }
  const account = store.load(await trustNamespace(pinKey))?.account
  if (!account) return { status: "unknown" }
  return account.pin === (await accountIdPin(pinKey, sub))
    ? { status: "pinned", origin: account.origin }
    : { status: "changed" }
}

/**
 * Item keys are sticky (A-08): once this device has seen the account's server store them, it never writes an item
 * without one again, whatever the server reports later (`itemKeysEnabled`). Recorded in the trust book.
 */
export async function rememberItemKeySupport(pinKey: CryptoKey, store: TrustStore = trustStore): Promise<void> {
  const namespace = await trustNamespace(pinKey)
  const book = store.load(namespace) ?? emptyBook()
  if (book.itemKeys) return
  store.save(namespace, { ...book, itemKeys: true })
}

export async function itemKeySupportSeen(pinKey: CryptoKey, store: TrustStore = trustStore): Promise<boolean> {
  return store.load(await trustNamespace(pinKey))?.itemKeys === true
}
