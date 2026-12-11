/** Bytes backed by a plain ArrayBuffer, the shape Web Crypto accepts. */
export type Bytes = Uint8Array<ArrayBuffer>

const encoder = new TextEncoder()
const decoder = new TextDecoder()
const strictDecoder = new TextDecoder("utf-8", { fatal: true })

export function utf8ToBytes(text: string): Bytes {
  return encoder.encode(text)
}

/** Lenient: bytes that aren't UTF-8 become U+FFFD. For data that isn't a vault value (a token's claims, a file). */
export function bytesToUtf8(bytes: Bytes): string {
  return decoder.decode(bytes)
}

/**
 * Strict: the text, or null when the bytes aren't UTF-8. Every Bitwarden client encrypts text as UTF-8 (JavaScript's
 * `TextEncoder`, Rust's `String` and .NET's encoder all write valid UTF-8 whatever the input), so a value that isn't
 * was put there by something else: key material, for one, which is valid UTF-8 with negligible probability.
 */
export function bytesToText(bytes: Bytes): string | null {
  try {
    return strictDecoder.decode(bytes)
  } catch (error) {
    // A TypeError that says only that the bytes aren't UTF-8: it carries none of them, so it may be logged.
    console.error(error)
    return null
  }
}

export function base64ToBytes(base64: string): Bytes {
  const binary = atob(base64)
  const bytes = new Uint8Array(binary.length)
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i)
  return bytes
}

export function bytesToBase64(bytes: Bytes): string {
  let binary = ""
  for (const byte of bytes) binary += String.fromCharCode(byte)
  return btoa(binary)
}

const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

/** RFC 4648 base32, ignoring case, spaces, dashes and padding, as authenticator secrets are often written. */
export function base32ToBytes(input: string): Bytes {
  const clean = input.toUpperCase().replace(/[\s=-]/g, "")
  const bytes = new Uint8Array(Math.floor((clean.length * 5) / 8))
  let buffer = 0
  let bits = 0
  let index = 0
  for (const char of clean) {
    const value = BASE32_ALPHABET.indexOf(char)
    if (value === -1) throw new Error("Invalid base32")
    buffer = (buffer << 5) | value
    bits += 5
    if (bits >= 8) {
      bits -= 8
      bytes[index++] = (buffer >> bits) & 0xff
    }
  }
  return bytes
}

export function concatBytes(...parts: Bytes[]): Bytes {
  const out = new Uint8Array(parts.reduce((total, part) => total + part.length, 0))
  let offset = 0
  for (const part of parts) {
    out.set(part, offset)
    offset += part.length
  }
  return out
}
