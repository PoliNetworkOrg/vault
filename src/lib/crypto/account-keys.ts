import { encryptBytes } from "./enc-string"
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
