import { type Bytes, base32ToBytes } from "./encoding"

type Algorithm = "SHA-1" | "SHA-256" | "SHA-512"

export interface TotpConfig {
  secret: Bytes
  digits: number
  period: number
  algorithm: Algorithm
  /** Steam Guard codes use their own five-character alphabet instead of decimal digits. */
  steam: boolean
}

const STEAM_ALPHABET = "23456789BCDFGHJKMNPQRTVWXY"

/** Parses what a login's TOTP field holds: a bare base32 secret, an `otpauth://totp/` URI or a `steam://` secret. */
export function parseTotp(value: string): TotpConfig {
  const input = value.trim()

  if (/^steam:\/\//i.test(input)) {
    return {
      secret: base32ToBytes(input.slice("steam://".length)),
      digits: 5,
      period: 30,
      algorithm: "SHA-1",
      steam: true,
    }
  }

  if (/^otpauth:\/\//i.test(input)) {
    let params: URLSearchParams
    try {
      params = new URL(input).searchParams
    } catch {
      // Some engines quote the whole URI, secret included, in their parse error.
      throw new Error("Invalid otpauth URI")
    }
    const secret = params.get("secret")
    if (!secret) throw new Error("The otpauth URI has no secret")
    const algorithm = ({ SHA1: "SHA-1", SHA256: "SHA-256", SHA512: "SHA-512" } as const)[
      (params.get("algorithm") ?? "SHA1").toUpperCase() as "SHA1" | "SHA256" | "SHA512"
    ]
    const digits = Number(params.get("digits") ?? 6)
    const period = Number(params.get("period") ?? 30)
    return {
      secret: base32ToBytes(secret),
      digits: digits >= 1 && digits <= 10 ? digits : 6,
      period: period > 0 ? period : 30,
      algorithm: algorithm ?? "SHA-1",
      steam: false,
    }
  }

  return { secret: base32ToBytes(input), digits: 6, period: 30, algorithm: "SHA-1", steam: false }
}

/** RFC 6238 code for the period containing `timeMs`. */
export async function generateTotp(config: TotpConfig, timeMs: number): Promise<string> {
  const counter = Math.floor(timeMs / 1000 / config.period)
  const message = new Uint8Array(8)
  new DataView(message.buffer).setBigUint64(0, BigInt(counter))

  const key = await crypto.subtle.importKey("raw", config.secret, { name: "HMAC", hash: config.algorithm }, false, [
    "sign",
  ])
  const hmac = new Uint8Array(await crypto.subtle.sign("HMAC", key, message))

  const offset = hmac[hmac.length - 1]! & 0x0f
  let code = ((hmac[offset]! & 0x7f) << 24) | (hmac[offset + 1]! << 16) | (hmac[offset + 2]! << 8) | hmac[offset + 3]!

  if (config.steam) {
    let out = ""
    for (let i = 0; i < config.digits; i++) {
      out += STEAM_ALPHABET[code % STEAM_ALPHABET.length]
      code = Math.floor(code / STEAM_ALPHABET.length)
    }
    return out
  }
  return (code % 10 ** config.digits).toString().padStart(config.digits, "0")
}

export function secondsRemaining(config: TotpConfig, timeMs: number): number {
  return config.period - (Math.floor(timeMs / 1000) % config.period)
}
