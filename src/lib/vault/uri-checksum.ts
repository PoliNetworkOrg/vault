import type { CipherLoginUri } from "@/lib/api/types"
import { DecryptionError, decryptOptional, decryptString } from "@/lib/crypto/enc-string"
import { bytesToBase64, utf8ToBytes } from "@/lib/crypto/encoding"
import type { SymmetricKey } from "@/lib/crypto/symmetric-key"

/**
 * What a website's `uriChecksum` says about it. EncStrings aren't bound to their field, so a malicious server can move
 * any value of an item (a username, a password) into its website; the checksum, encrypted under the same key as the
 * URI, is what the server can't forge for the moved value without that key:
 *
 * - `verified`: present, and decrypts to the SHA-256 of the URI. Written by a client holding the item's key.
 * - `unchecked`: absent. Items from clients before checksums (and a server that stripped it) look like this; the
 *   website is shown, but never sent to the server (no icon).
 * - `invalid`: present but wrong, or unreadable. The website is dropped, as Bitwarden's clients do.
 */
export type UriIntegrity = "verified" | "unchecked" | "invalid"

export interface DecryptedUri {
  uri: string | null
  integrity: UriIntegrity
}

/** Base64 of the SHA-256 of a URI, the plaintext of Bitwarden's `uriChecksum`. */
export async function sha256Base64(text: string): Promise<string> {
  return bytesToBase64(new Uint8Array(await crypto.subtle.digest("SHA-256", utf8ToBytes(text))))
}

/**
 * Decrypts a website and checks its checksum, both under `key`: the key that decrypts the item. `text` decrypts the
 * website, for a caller that already has it decrypted (`share-guard.ts`).
 */
export async function decryptUri(
  entry: CipherLoginUri,
  key: SymmetricKey,
  text: (value: string | null | undefined) => Promise<string | null> = (value) => decryptOptional(value, key)
): Promise<DecryptedUri> {
  const uri = await text(entry.uri)
  if (!entry.uriChecksum) return { uri, integrity: "unchecked" }
  let checksum: string
  try {
    checksum = await decryptString(entry.uriChecksum, key)
  } catch (error) {
    if (!(error instanceof DecryptionError)) throw error
    console.error(error)
    return { uri, integrity: "invalid" }
  }
  return { uri, integrity: uri !== null && checksum === (await sha256Base64(uri)) ? "verified" : "invalid" }
}
