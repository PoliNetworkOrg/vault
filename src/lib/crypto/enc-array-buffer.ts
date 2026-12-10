import { DecryptionError, EncType, EncryptionError } from "./enc-string"
import { type Bytes, concatBytes } from "./encoding"
import type { SymmetricKey } from "./symmetric-key"

/**
 * Bitwarden's binary EncString, used for attachment contents ("EncArrayBuffer"): one byte of encryption type, then for
 * type 2 the 16-byte IV, the 32-byte HMAC-SHA256 over IV and ciphertext, and the AES-256-CBC ciphertext.
 *
 *   [type = 2][iv: 16][mac: 32][ciphertext]
 *
 * Only type 2 is written or read: attachments are always encrypted with a fresh 64-byte attachment key.
 */
const IV_LENGTH = 16
const MAC_LENGTH = 32
const HEADER_LENGTH = 1 + IV_LENGTH + MAC_LENGTH

export async function encryptArrayBuffer(plaintext: Bytes, key: SymmetricKey): Promise<Bytes> {
  if (!key.mac) throw new EncryptionError("Refusing to encrypt without a MAC key")
  const iv = crypto.getRandomValues(new Uint8Array(IV_LENGTH))
  const data = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-CBC", iv }, key.enc, plaintext))
  const mac = new Uint8Array(await crypto.subtle.sign("HMAC", key.mac, concatBytes(iv, data)))
  return concatBytes(new Uint8Array([EncType.AesCbc256HmacSha256]), iv, mac, data)
}

/** Verifies the MAC, then decrypts. Anything but a well-formed type 2 buffer is refused. */
export async function decryptArrayBuffer(buffer: Bytes, key: SymmetricKey): Promise<Bytes> {
  if (buffer[0] !== EncType.AesCbc256HmacSha256) throw new DecryptionError("Unsupported attachment encryption type")
  // At least one AES block of ciphertext, and whole blocks only.
  const dataLength = buffer.length - HEADER_LENGTH
  if (dataLength < 16 || dataLength % 16 !== 0) throw new DecryptionError("Malformed encrypted attachment")
  if (!key.mac) throw new DecryptionError("Key has no MAC key for an authenticated attachment")
  const iv = buffer.slice(1, 1 + IV_LENGTH)
  const mac = buffer.slice(1 + IV_LENGTH, HEADER_LENGTH)
  const data = buffer.slice(HEADER_LENGTH)
  if (!(await crypto.subtle.verify("HMAC", key.mac, mac, concatBytes(iv, data)))) {
    throw new DecryptionError("MAC mismatch")
  }
  try {
    return new Uint8Array(await crypto.subtle.decrypt({ name: "AES-CBC", iv }, key.enc, data))
  } catch {
    throw new DecryptionError("Decryption failed")
  }
}

/** Length of the encrypted buffer for `byteLength` plaintext bytes (PKCS#7 always adds padding). */
export function encryptedArrayBufferLength(byteLength: number): number {
  return HEADER_LENGTH + (Math.floor(byteLength / 16) + 1) * 16
}
