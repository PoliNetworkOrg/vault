import { type Bytes, utf8ToBytes } from "./encoding"
import { loadWordlist } from "./fingerprint"

/**
 * The account's fingerprint phrase, exactly as every stock Bitwarden client shows it ("Your fingerprint phrase" in
 * account settings): an organization admin who confirms a member compares the phrase their client computes from the
 * member's public key with the one the member reads here.
 *
 * What it resists: a server that substituted the member's public key can't make the phrases match **only if the user
 * id is fixed before the key pair exists**. Both sides take the user id from the server, so a server free to choose
 * it for each side can search two lists (ids under the real key, ids under its own) for a match: about 2^33 HMACs for
 * these ~64.6 bits, hours on one core. This is Bitwarden's format and Bitwarden's weakness too. Settings therefore
 * shows the phrase only while the token's `sub` equals the one pinned on this device (`account-trust.ts`), which
 * leaves the server a single-target search (about 2^64) when the pin was taken at set-password.
 *
 * Algorithm (bitwarden/clients `legacy-compat-key.service.ts` `getFingerprint` and `hashPhrase`; bitwarden/sdk-internal
 * `bitwarden-crypto/src/fingerprint.rs`):
 *
 *   prk    = SHA-256(SPKI DER of the account's RSA public key)
 *   okm    = HKDF-Expand-SHA256(prk, info = UTF-8(user id), 32 bytes)   (Expand only: T(1) = HMAC(prk, info ‖ 0x01))
 *   n      = okm read as a big-endian unsigned integer
 *   repeat 5 times: word = EFF[n mod 7776]; n = n div 7776                (least significant word first)
 *   phrase = words joined with "-"
 *
 * Five words because Bitwarden asks for at least 64 bits: ceil(64 / log2(7776)) = 5. `EFF` is the same EFF large
 * wordlist as the organization phrase (`fingerprint.ts`), byte-identical to Bitwarden's `EFFLongWordList`. Unlike the
 * organization phrase, this one has a small modulo bias; it is Bitwarden's format, kept as is so phrases match.
 *
 * The public key is derived from this device's decrypted private key, never taken from the server, so the phrase
 * describes the key pair this device actually holds.
 */
export const ACCOUNT_FINGERPRINT_WORDS = 5
const WORDLIST_SIZE = 7776n

/** The SPKI of the public half of a PKCS#8 RSA private key. WebCrypto can't export it directly: PKCS#8 → JWK → SPKI. */
export async function publicKeyFromPrivate(pkcs8: Bytes): Promise<Bytes> {
  const privateKey = await crypto.subtle.importKey("pkcs8", pkcs8, { name: "RSA-OAEP", hash: "SHA-1" }, true, [
    "decrypt",
  ])
  const jwk = await crypto.subtle.exportKey("jwk", privateKey)
  if (jwk.kty !== "RSA" || !jwk.n || !jwk.e) throw new Error("Not an RSA private key")
  const publicKey = await crypto.subtle.importKey(
    "jwk",
    { kty: "RSA", n: jwk.n, e: jwk.e },
    { name: "RSA-OAEP", hash: "SHA-1" },
    true,
    ["encrypt"]
  )
  return new Uint8Array(await crypto.subtle.exportKey("spki", publicKey))
}

/** `HKDF-Expand-SHA256(SHA-256(spki), utf8(userId), 32)`. */
export async function accountFingerprintBytes(userId: string, spki: Bytes): Promise<Bytes> {
  const prk = new Uint8Array(await crypto.subtle.digest("SHA-256", spki))
  const hmacKey = await crypto.subtle.importKey("raw", prk, { name: "HMAC", hash: "SHA-256" }, false, ["sign"])
  const info = utf8ToBytes(userId)
  const block = new Uint8Array(info.length + 1)
  block.set(info)
  block[info.length] = 1
  return new Uint8Array(await crypto.subtle.sign("HMAC", hmacKey, block))
}

/** Bitwarden's `hashPhrase`: the big-endian integer, `mod 7776` repeatedly, least significant word first. */
export function bitwardenPhraseWords(okm: Bytes, wordlist: readonly string[]): string[] {
  if (BigInt(wordlist.length) !== WORDLIST_SIZE) throw new Error("Unexpected wordlist")
  let value = 0n
  for (const byte of okm) value = (value << 8n) | BigInt(byte)
  const words: string[] = []
  for (let index = 0; index < ACCOUNT_FINGERPRINT_WORDS; index++) {
    words.push(wordlist[Number(value % WORDLIST_SIZE)] as string)
    value /= WORDLIST_SIZE
  }
  return words
}

/** The account's fingerprint phrase as words, from its user id and the PKCS#8 private key this device opened. */
export async function accountFingerprint(userId: string, pkcs8: Bytes): Promise<string[]> {
  const [okm, wordlist] = await Promise.all([
    publicKeyFromPrivate(pkcs8).then((spki) => accountFingerprintBytes(userId, spki)),
    loadWordlist(),
  ])
  return bitwardenPhraseWords(okm, wordlist)
}
