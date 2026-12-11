import { UserFacingError } from "@/lib/user-error"

import { EncType, decryptBytes, encryptBytes, parseEncString } from "./enc-string"
import { type Bytes, bytesToBase64 } from "./encoding"
import { type KdfConfig, KdfType, deriveMasterKey, hashMasterKey, stretchMasterKey } from "./kdf"
import { importSymmetricKey } from "./symmetric-key"

/** Bitwarden's defaults for a new account: Argon2id, 3 passes over 64 MiB with 4 lanes. */
export const DEFAULT_KDF: KdfConfig = { type: KdfType.Argon2id, iterations: 3, memory: 64, parallelism: 4 }

/** What the server stores for a new account's keys, and the hash it checks the master password against. */
export interface NewAccountKeys {
  /** The new 64-byte user key, encrypted with the stretched master key (type 2). */
  protectedUserKey: string
  /** The RSA-2048 private key (PKCS#8), encrypted with the user key (type 2). */
  protectedPrivateKey: string
  /** The RSA public key (SPKI), base64, which organizations encrypt their keys to. */
  publicKey: string
  masterPasswordHash: string
  /** Kept so the caller can open the keys it just made without deriving the master key again. */
  masterKey: Bytes
}

/**
 * The keys of an account that has no master password yet (created by single sign-on): a random user key protected by
 * the master key, and a key pair whose private half is protected by the user key. Everything happens in the browser;
 * the server receives only the encrypted keys, the public key and the master password hash.
 */
export async function generateAccountKeys(password: string, email: string, kdf: KdfConfig): Promise<NewAccountKeys> {
  const masterKey = await deriveMasterKey(password, email, kdf)
  const userKeyBytes = crypto.getRandomValues(new Uint8Array(64))
  const userKey = await importSymmetricKey(userKeyBytes)

  const pair = await crypto.subtle.generateKey(
    { name: "RSA-OAEP", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-1" },
    true,
    ["encrypt", "decrypt"]
  )
  const [privateDer, publicDer] = await Promise.all([
    crypto.subtle.exportKey("pkcs8", pair.privateKey),
    crypto.subtle.exportKey("spki", pair.publicKey),
  ])

  const [protectedUserKey, protectedPrivateKey, masterPasswordHash] = await Promise.all([
    stretchMasterKey(masterKey).then((stretched) => encryptBytes(userKeyBytes, stretched)),
    encryptBytes(new Uint8Array(privateDer), userKey),
    hashMasterKey(masterKey, password, 1),
  ])
  return {
    protectedUserKey,
    protectedPrivateKey,
    publicKey: bytesToBase64(new Uint8Array(publicDer)),
    masterPasswordHash,
    masterKey,
  }
}

/**
 * The account's keys are in a format from before 2019: a user key encrypted with the bare master key (type 0, no MAC)
 * or a 32-byte user key with no MAC key. Both are refused, so a server can't downgrade the account to unauthenticated
 * encryption; a stock Bitwarden client migrates such an account.
 */
export class LegacyAccountError extends UserFacingError {
  constructor() {
    super(
      "This account's encryption keys are in an old format this client doesn't accept. Sign in once with a stock " +
        "Bitwarden client to migrate the account, then try again."
    )
  }
}

/** Refuses a protected user key that isn't a type 2 (authenticated) EncString, before anything is derived from it. */
export function assertModernProtectedUserKey(protectedUserKey: string): void {
  if (parseEncString(protectedUserKey).type !== EncType.AesCbc256HmacSha256) throw new LegacyAccountError()
}

/**
 * Opens the protected user key with the master key: only a type 2 EncString under the stretched master key, holding a
 * 64-byte key (encryption and MAC halves). A wrong password fails the MAC check (`DecryptionError`).
 */
export async function openUserKey(protectedUserKey: string, masterKey: Bytes): Promise<Bytes> {
  assertModernProtectedUserKey(protectedUserKey)
  const userKey = await decryptBytes(protectedUserKey, await stretchMasterKey(masterKey))
  if (userKey.length !== 64) throw new LegacyAccountError()
  return userKey
}
