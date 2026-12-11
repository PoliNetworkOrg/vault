import { type Bytes, utf8ToBytes } from "./encoding"

/**
 * The fingerprint phrase of an organization key: a few words that members compare, in person or over a channel they
 * trust, to check that they all hold the same key. A server that handed someone a key of its own (it knows every
 * member's public key) can't make that key's phrase match the real one, because it doesn't know the real key.
 *
 * Algorithm, version 1 (everything another implementation needs to reproduce a phrase):
 *
 *   salt   = SHA-256(UTF-8("pnvault org fingerprint v1"))
 *   info   = UTF-8(lowercase(organization id))
 *   okm    = HKDF-SHA256(ikm = the 64-byte organization key, salt, info, length = 128 bytes)
 *   words  = []
 *   for i in 0 … 63:
 *     v = okm[2i] · 256 + okm[2i + 1]                 (big-endian 16-bit integer)
 *     if v < 62208: words.push(EFF[v mod 7776])       (62208 = 8 · 7776: every word gets exactly 8 values)
 *     if words has 6 entries: stop
 *   phrase = words joined with "-"
 *
 * `EFF` is the EFF large wordlist (7776 words, in the published order: `eff-large-wordlist.txt` holds the second
 * column of https://www.eff.org/files/2016/07/18/eff_large_wordlist.txt, one word per line), the list Bitwarden uses
 * for its account fingerprint phrases. Values from 62208 up are skipped instead of reduced, so every
 * word is exactly equally likely (no modulo bias): each word carries log2(7776) ≈ 12.9 bits and the phrase ≈ 77.5.
 * Running out of 16-bit values before 6 words are found has a probability below 2^-200; it throws.
 *
 * The phrase depends only on the key and the organization id: every member holding the real key sees the same one.
 * HKDF is one-way, so the phrase reveals nothing about the key; the salt keeps it apart from every other use of the
 * key, and the id keeps one organization's phrase from standing in for another's.
 */
export const FINGERPRINT_LABEL = "pnvault org fingerprint v1"
export const FINGERPRINT_WORDS = 6
const OKM_LENGTH = 128
const WORDLIST_SIZE = 7776
/** The largest multiple of the wordlist's size that fits in 16 bits. */
const ACCEPT_BELOW = Math.floor(65536 / WORDLIST_SIZE) * WORDLIST_SIZE

/**
 * The index into the wordlist for one 16-bit value, or null when the value is skipped. Exactly 8 values map to each
 * index (`ACCEPT_BELOW / WORDLIST_SIZE`), which is what makes the choice uniform.
 */
export function wordIndex(value: number): number | null {
  return value < ACCEPT_BELOW ? value % WORDLIST_SIZE : null
}

/** The HKDF output the words are drawn from. */
export async function fingerprintBytes(orgKey: Bytes, organizationId: string): Promise<Bytes> {
  if (orgKey.length !== 64) throw new Error(`Expected a 64-byte organization key, got ${orgKey.length} bytes`)
  const salt = new Uint8Array(await crypto.subtle.digest("SHA-256", utf8ToBytes(FINGERPRINT_LABEL)))
  const ikm = await crypto.subtle.importKey("raw", orgKey, "HKDF", false, ["deriveBits"])
  const bits = await crypto.subtle.deriveBits(
    { name: "HKDF", hash: "SHA-256", salt, info: utf8ToBytes(organizationId.toLowerCase()) },
    ikm,
    OKM_LENGTH * 8
  )
  return new Uint8Array(bits)
}

/** The words drawn from `okm` by rejection sampling, as described above. */
export function phraseWords(okm: Bytes, wordlist: readonly string[]): string[] {
  if (wordlist.length !== WORDLIST_SIZE) throw new Error("Unexpected wordlist")
  const words: string[] = []
  for (let offset = 0; offset + 1 < okm.length && words.length < FINGERPRINT_WORDS; offset += 2) {
    const index = wordIndex(((okm[offset] ?? 0) << 8) | (okm[offset + 1] ?? 0))
    if (index !== null) words.push(wordlist[index] as string)
  }
  if (words.length < FINGERPRINT_WORDS) throw new Error("Not enough key material for a fingerprint phrase")
  return words
}

/** Parses the wordlist: one lowercase word per line, 7776 different words. */
export function parseWordlist(text: string): string[] {
  const words = text
    .split("\n")
    .filter((line) => line !== "")
    .map((line) => {
      if (!/^[a-z-]+$/.test(line)) throw new Error("Unexpected wordlist line")
      return line
    })
  if (words.length !== WORDLIST_SIZE || new Set(words).size !== WORDLIST_SIZE) throw new Error("Unexpected wordlist")
  return words
}

let wordlist: Promise<string[]> | null = null

/** The wordlist (about 60 KB) loads on first use, in a chunk of its own, never with the vault. */
export function loadWordlist(): Promise<string[]> {
  wordlist ??= import("./eff-large-wordlist.txt?raw").then((module) => parseWordlist(module.default))
  wordlist.catch(() => {
    wordlist = null
  })
  return wordlist
}

/** The organization key's fingerprint phrase, as words. */
export async function orgFingerprint(orgKey: Bytes, organizationId: string): Promise<string[]> {
  const [okm, words] = await Promise.all([fingerprintBytes(orgKey, organizationId), loadWordlist()])
  return phraseWords(okm, words)
}
