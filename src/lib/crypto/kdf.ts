import { type Bytes, bytesToBase64, concatBytes, utf8ToBytes } from "./encoding"
import { type SymmetricKey, importHmacKey, importSymmetricKey } from "./symmetric-key"

export const KdfType = { Pbkdf2: 0, Argon2id: 1 } as const

export type KdfConfig =
  | { type: typeof KdfType.Pbkdf2; iterations: number }
  | { type: typeof KdfType.Argon2id; iterations: number; memory: number; parallelism: number }

/**
 * The range of settings accepted from the server. The KDF parameters come from the server before sign-in, so a
 * malicious server could ask for a cheap hash of the master password (the floor) or hang the tab (the ceiling).
 * The PBKDF2 floor is 600,000 iterations: OWASP's recommendation, and Bitwarden's minimum for setting a KDF (its
 * clients still accept 5,000 at sign-in). Accounts below it raise it in a stock Bitwarden client first. The Argon2id
 * floor and the ceilings are Bitwarden's.
 */
const PBKDF2_ITERATIONS = { min: 600_000, max: 2_000_000 }
const ARGON2_ITERATIONS = { min: 2, max: 10 }
const ARGON2_MEMORY_MIB = { min: 16, max: 1024 }
const ARGON2_PARALLELISM = { min: 1, max: 16 }

export class WeakKdfError extends Error {}

function within(value: number, range: { min: number; max: number }): boolean {
  return Number.isInteger(value) && value >= range.min && value <= range.max
}

export function assertKdfStrength(kdf: KdfConfig): void {
  if (kdf.type === KdfType.Pbkdf2 && within(kdf.iterations, PBKDF2_ITERATIONS)) return
  if (
    kdf.type === KdfType.Argon2id &&
    within(kdf.iterations, ARGON2_ITERATIONS) &&
    within(kdf.memory, ARGON2_MEMORY_MIB) &&
    within(kdf.parallelism, ARGON2_PARALLELISM)
  ) {
    return
  }
  throw new WeakKdfError("The server asked for key derivation settings outside the accepted range")
}

export function normalizeEmail(email: string): string {
  return email.trim().toLowerCase()
}

async function pbkdf2(password: Bytes, salt: Bytes, iterations: number): Promise<Bytes> {
  const key = await crypto.subtle.importKey("raw", password, "PBKDF2", false, ["deriveBits"])
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt, iterations }, key, 256)
  return new Uint8Array(bits)
}

/** The 32-byte master key. It never leaves the browser. */
export async function deriveMasterKey(password: string, email: string, kdf: KdfConfig): Promise<Bytes> {
  assertKdfStrength(kdf)
  const salt = utf8ToBytes(normalizeEmail(email))

  if (kdf.type === KdfType.Pbkdf2) {
    return pbkdf2(utf8ToBytes(password), salt, kdf.iterations)
  }

  // Loaded only for Argon2id accounts, so PBKDF2 accounts never download the WebAssembly.
  const { argon2id } = await import("hash-wasm")
  return argon2id({
    password,
    salt: new Uint8Array(await crypto.subtle.digest("SHA-256", salt)),
    iterations: kdf.iterations,
    memorySize: kdf.memory * 1024,
    parallelism: kdf.parallelism,
    hashLength: 32,
    outputType: "binary",
  }) as Promise<Bytes>
}

/**
 * The hash sent to the server as the password (1 iteration), or kept locally to check a re-entered password
 * (2 iterations), so the server-side hash can't be reused to verify locally.
 */
export async function hashMasterKey(masterKey: Bytes, password: string, iterations: 1 | 2): Promise<string> {
  return bytesToBase64(await pbkdf2(masterKey, utf8ToBytes(password), iterations))
}

/** HKDF-Expand (RFC 5869) with SHA-256, for outputs of at most one block, the master key already being uniform. */
async function hkdfExpand(prk: Bytes, info: string): Promise<Bytes> {
  const key = await importHmacKey(prk)
  return new Uint8Array(await crypto.subtle.sign("HMAC", key, concatBytes(utf8ToBytes(info), new Uint8Array([1]))))
}

/** The 64-byte key that encrypts the account's user key, stretched from the master key. */
export async function stretchMasterKey(masterKey: Bytes): Promise<SymmetricKey> {
  const [enc, mac] = await Promise.all([hkdfExpand(masterKey, "enc"), hkdfExpand(masterKey, "mac")])
  const stretched = concatBytes(enc, mac)
  try {
    return await importSymmetricKey(stretched)
  } finally {
    for (const bytes of [enc, mac, stretched]) bytes.fill(0)
  }
}
