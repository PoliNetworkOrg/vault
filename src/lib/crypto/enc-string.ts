import { accountFingerprint } from "./account-fingerprint"
import { type Bytes, base64ToBytes, bytesToBase64, bytesToText, concatBytes, utf8ToBytes } from "./encoding"
import type { SymmetricKey } from "./symmetric-key"

/**
 * Bitwarden's EncString types this client reads. Every encrypted value in a vault is one of these, serialized as
 * `<type>.<base64 parts joined by |>`.
 */
export const EncType = {
  AesCbc256: 0,
  AesCbc256HmacSha256: 2,
  Rsa2048OaepSha256: 3,
  Rsa2048OaepSha1: 4,
} as const

export type EncType = (typeof EncType)[keyof typeof EncType]

export type ParsedEncString =
  | { type: typeof EncType.AesCbc256; iv: Bytes; data: Bytes }
  | { type: typeof EncType.AesCbc256HmacSha256; iv: Bytes; data: Bytes; mac: Bytes }
  | { type: typeof EncType.Rsa2048OaepSha256 | typeof EncType.Rsa2048OaepSha1; data: Bytes }

export class DecryptionError extends Error {}

/**
 * The value opened (its MAC verified), but it isn't UTF-8 text, as every value a client encrypts as text is
 * (`bytesToText`): it holds something else, such as a key a malicious server moved there. Treated like a value that
 * doesn't open.
 */
export class NotTextError extends DecryptionError {}

export function parseEncString(value: string): ParsedEncString {
  const dot = value.indexOf(".")
  if (dot === -1) throw new DecryptionError("Not an EncString")
  const head = value.slice(0, dot)
  const type = /^\d+$/.test(head) ? Number(head) : Number.NaN
  const parts = value.slice(dot + 1).split("|")

  switch (type) {
    case EncType.AesCbc256: {
      const [iv, data] = parts
      if (parts.length !== 2 || !iv || !data) break
      return { type, iv: base64ToBytes(iv), data: base64ToBytes(data) }
    }
    case EncType.AesCbc256HmacSha256: {
      const [iv, data, mac] = parts
      if (parts.length !== 3 || !iv || !data || !mac) break
      return { type, iv: base64ToBytes(iv), data: base64ToBytes(data), mac: base64ToBytes(mac) }
    }
    case EncType.Rsa2048OaepSha256:
    case EncType.Rsa2048OaepSha1: {
      // Older clients appended an unused MAC part to RSA values; only the ciphertext matters.
      const [data] = parts
      if (!data) break
      return { type, data: base64ToBytes(data) }
    }
  }
  throw new DecryptionError(`Unsupported or malformed EncString (type ${type})`)
}

/** Decrypts a symmetric EncString, verifying its MAC before touching the ciphertext. */
export async function decryptBytes(value: string, key: SymmetricKey): Promise<Bytes> {
  const parsed = parseEncString(value)

  if (parsed.type === EncType.AesCbc256HmacSha256) {
    if (!key.mac) throw new DecryptionError("Key has no MAC key for an authenticated EncString")
    const valid = await crypto.subtle.verify("HMAC", key.mac, parsed.mac, concatBytes(parsed.iv, parsed.data))
    if (!valid) throw new DecryptionError("MAC mismatch")
  } else if (parsed.type === EncType.AesCbc256) {
    // Unauthenticated legacy values are only accepted with a legacy key, never to downgrade a modern one.
    if (key.mac) throw new DecryptionError("Refusing an unauthenticated EncString for a key with a MAC")
  } else {
    throw new DecryptionError("Asymmetric EncString given a symmetric key")
  }

  try {
    return new Uint8Array(await crypto.subtle.decrypt({ name: "AES-CBC", iv: parsed.iv }, key.enc, parsed.data))
  } catch {
    throw new DecryptionError("Decryption failed")
  }
}

/** Decrypts a text value: MAC verified, then decoded as strict UTF-8 (`NotTextError` when it isn't text). */
export async function decryptString(value: string, key: SymmetricKey): Promise<string> {
  const text = bytesToText(await decryptBytes(value, key))
  if (text === null) throw new NotTextError("The decrypted value isn't UTF-8 text")
  return text
}

/** Decrypts a value that may be absent, as most optional cipher fields are. */
export async function decryptOptional(value: string | null | undefined, key: SymmetricKey): Promise<string | null> {
  return value ? decryptString(value, key) : null
}

export class EncryptionError extends Error {}

/**
 * Encrypts as a type 2 EncString: AES-256-CBC with a fresh random IV, then HMAC-SHA256 over the IV and ciphertext.
 * Only keys with a MAC key are accepted, so this client never writes an unauthenticated (type 0) value.
 */
export async function encryptBytes(plaintext: Bytes, key: SymmetricKey): Promise<string> {
  if (!key.mac) throw new EncryptionError("Refusing to encrypt without a MAC key")
  const iv = crypto.getRandomValues(new Uint8Array(16))
  const data = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-CBC", iv }, key.enc, plaintext))
  const mac = new Uint8Array(await crypto.subtle.sign("HMAC", key.mac, concatBytes(iv, data)))
  return `${EncType.AesCbc256HmacSha256}.${bytesToBase64(iv)}|${bytesToBase64(data)}|${bytesToBase64(mac)}`
}

export function encryptString(plaintext: string, key: SymmetricKey): Promise<string> {
  return encryptBytes(utf8ToBytes(plaintext), key)
}

/**
 * Length of the type 2 EncString of `byteLength` plaintext bytes: AES-CBC pads to the next 16-byte block (a full block
 * when already aligned), and IV, ciphertext and MAC are base64-encoded. Bitwarden servers limit fields by this length.
 */
export function encryptedLength(byteLength: number): number {
  const base64 = (bytes: number) => 4 * Math.ceil(bytes / 3)
  const ciphertext = (Math.floor(byteLength / 16) + 1) * 16
  return 2 + base64(16) + 1 + base64(ciphertext) + 1 + base64(32)
}

/** A PKCS#8 private key, imported lazily once per OAEP hash it is asked to use. */
export class PrivateKey {
  readonly #der: Bytes
  readonly #imported = new Map<"SHA-1" | "SHA-256", Promise<CryptoKey>>()

  constructor(der: Bytes) {
    this.#der = der
  }

  #key(hash: "SHA-1" | "SHA-256"): Promise<CryptoKey> {
    let key = this.#imported.get(hash)
    if (!key) {
      key = crypto.subtle.importKey("pkcs8", this.#der, { name: "RSA-OAEP", hash }, false, ["decrypt"])
      this.#imported.set(hash, key)
    }
    return key
  }

  /** The account's fingerprint phrase (`account-fingerprint.ts`), from the public half of this key. */
  fingerprint(userId: string): Promise<string[]> {
    return accountFingerprint(userId, this.#der)
  }

  async decrypt(value: string): Promise<Bytes> {
    const parsed = parseEncString(value)
    if (parsed.type !== EncType.Rsa2048OaepSha1 && parsed.type !== EncType.Rsa2048OaepSha256) {
      throw new DecryptionError("Symmetric EncString given a private key")
    }
    const hash = parsed.type === EncType.Rsa2048OaepSha1 ? "SHA-1" : "SHA-256"
    try {
      return new Uint8Array(await crypto.subtle.decrypt({ name: "RSA-OAEP" }, await this.#key(hash), parsed.data))
    } catch {
      throw new DecryptionError("RSA decryption failed")
    }
  }
}
