import type { Bytes } from "./encoding"

/**
 * An AES-256-CBC key with its HMAC-SHA256 key, imported once so decrypting a whole vault doesn't re-import per field.
 * `mac` is null only for the legacy 32-byte keys of type 0 EncStrings.
 */
export interface SymmetricKey {
  enc: CryptoKey
  mac: CryptoKey | null
}

export async function importSymmetricKey(raw: Bytes): Promise<SymmetricKey> {
  if (raw.length === 32) {
    return { enc: await importAesKey(raw), mac: null }
  }
  if (raw.length === 64) {
    // Views, not copies: no other array holds the key's bytes (import copies them into the key).
    const [enc, mac] = await Promise.all([importAesKey(raw.subarray(0, 32)), importHmacKey(raw.subarray(32, 64))])
    return { enc, mac }
  }
  throw new Error(`Unsupported symmetric key length: ${raw.length} bytes`)
}

/** For keys that must have a MAC key: cipher keys and organization keys are always 64 bytes. */
export async function importAuthenticatedKey(raw: Bytes): Promise<SymmetricKey> {
  if (raw.length !== 64) throw new Error(`Expected a 64-byte key, got ${raw.length} bytes`)
  return importSymmetricKey(raw)
}

/**
 * `importAuthenticatedKey` for bytes nothing else needs (a key just decrypted or unwrapped): they are wiped once
 * imported, or refused, so the key lives on only as non-extractable keys.
 */
export async function takeAuthenticatedKey(raw: Bytes): Promise<SymmetricKey> {
  try {
    return await importAuthenticatedKey(raw)
  } finally {
    raw.fill(0)
  }
}

export function importAesKey(raw: Bytes): Promise<CryptoKey> {
  return crypto.subtle.importKey("raw", raw, { name: "AES-CBC" }, false, ["decrypt", "encrypt"])
}

export function importHmacKey(raw: Bytes, hash: "SHA-1" | "SHA-256" | "SHA-512" = "SHA-256"): Promise<CryptoKey> {
  return crypto.subtle.importKey("raw", raw, { name: "HMAC", hash }, false, ["sign", "verify"])
}
