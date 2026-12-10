import { type Bytes, base64ToBytes, bytesToUtf8, concatBytes } from "./encoding"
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

export async function decryptString(value: string, key: SymmetricKey): Promise<string> {
  return bytesToUtf8(await decryptBytes(value, key))
}

/** Decrypts a value that may be absent, as most optional cipher fields are. */
export async function decryptOptional(value: string | null | undefined, key: SymmetricKey): Promise<string | null> {
  return value ? decryptString(value, key) : null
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
