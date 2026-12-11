// The browser implementation is checked against Node's own crypto, an independent implementation of the same
// primitives, and against the RFC 6238 test vectors.
import * as node from "node:crypto"

import { describe, expect, it } from "vite-plus/test"

import {
  DecryptionError,
  EncryptionError,
  NotTextError,
  PrivateKey,
  decryptBytes,
  decryptString,
  encryptBytes,
  encryptString,
  encryptedLength,
} from "./enc-string"
import { type Bytes, base32ToBytes, bytesToBase64, utf8ToBytes } from "./encoding"
import { KdfType, WeakKdfError, deriveMasterKey, hashMasterKey, stretchMasterKey } from "./kdf"
import { importSymmetricKey } from "./symmetric-key"
import { generateTotp, parseTotp } from "./totp"

const b64 = (bytes: Uint8Array) => Buffer.from(bytes).toString("base64")

function encryptType2(plaintext: string, encKey: Buffer, macKey: Buffer): string {
  const iv = node.randomBytes(16)
  const cipher = node.createCipheriv("aes-256-cbc", encKey, iv)
  const data = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()])
  const mac = node.createHmac("sha256", macKey).update(iv).update(data).digest()
  return `2.${b64(iv)}|${b64(data)}|${b64(mac)}`
}

describe("EncString", () => {
  const raw = node.randomBytes(64)

  it("decrypts an authenticated AES-CBC value", async () => {
    const key = await importSymmetricKey(new Uint8Array(raw))
    const value = encryptType2("correct horse battery staple ✓", raw.subarray(0, 32), raw.subarray(32))
    expect(await decryptString(value, key)).toBe("correct horse battery staple ✓")
  })

  it("refuses a value that opens but isn't UTF-8 text, such as key material", async () => {
    const key = await importSymmetricKey(new Uint8Array(raw))
    const iv = node.randomBytes(16)
    const cipher = node.createCipheriv("aes-256-cbc", raw.subarray(0, 32), iv)
    const data = Buffer.concat([cipher.update(Buffer.from([0x30, 0x82, 0xff, 0xfe, 0x80])), cipher.final()])
    const mac = node.createHmac("sha256", raw.subarray(32)).update(iv).update(data).digest()
    const value = `2.${b64(iv)}|${b64(data)}|${b64(mac)}`
    await expect(decryptString(value, key)).rejects.toBeInstanceOf(NotTextError)
    // The bytes themselves still open, for the values that are bytes (keys).
    expect([...(await decryptBytes(value, key))]).toEqual([0x30, 0x82, 0xff, 0xfe, 0x80])
  })

  it("rejects a value whose MAC doesn't match", async () => {
    const key = await importSymmetricKey(new Uint8Array(raw))
    const [head, data] = encryptType2("secret", raw.subarray(0, 32), raw.subarray(32)).split("|")
    const forged = `${head}|${data}|${b64(node.randomBytes(32))}`
    await expect(decryptString(forged, key)).rejects.toBeInstanceOf(DecryptionError)
  })

  it("refuses an unauthenticated value for a key with a MAC key", async () => {
    const key = await importSymmetricKey(new Uint8Array(raw))
    const iv = node.randomBytes(16)
    const cipher = node.createCipheriv("aes-256-cbc", raw.subarray(0, 32), iv)
    const data = Buffer.concat([cipher.update("secret"), cipher.final()])
    await expect(decryptString(`0.${b64(iv)}|${b64(data)}`, key)).rejects.toBeInstanceOf(DecryptionError)
  })

  it.each([
    ["4", "sha1"],
    ["3", "sha256"],
  ])("decrypts RSA-OAEP type %s (%s)", async (type, oaepHash) => {
    const { publicKey, privateKey } = node.generateKeyPairSync("rsa", { modulusLength: 2048 })
    const der = new Uint8Array(privateKey.export({ type: "pkcs8", format: "der" }))
    const orgKey = node.randomBytes(64)
    const data = node.publicEncrypt(
      { key: publicKey, oaepHash, padding: node.constants.RSA_PKCS1_OAEP_PADDING },
      orgKey
    )
    const decrypted = await new PrivateKey(der).decrypt(`${type}.${b64(data)}`)
    expect(Buffer.from(decrypted).equals(orgKey)).toBe(true)
  })
})

/** Verifies and decrypts a type 2 EncString with Node's crypto, independently of the client's code. */
function nodeDecrypt(value: string, raw: Buffer): Buffer {
  const match = /^2\.([^|]+)\|([^|]+)\|([^|]+)$/.exec(value)
  if (!match) throw new Error("Not a type 2 EncString")
  const [iv, data, mac] = match.slice(1).map((part) => Buffer.from(part!, "base64")) as [Buffer, Buffer, Buffer]
  const expected = node.createHmac("sha256", raw.subarray(32)).update(iv).update(data).digest()
  if (iv.length !== 16 || !node.timingSafeEqual(mac, expected)) throw new Error("MAC mismatch")
  const decipher = node.createDecipheriv("aes-256-cbc", raw.subarray(0, 32), iv)
  return Buffer.concat([decipher.update(data), decipher.final()])
}

describe("encryption", () => {
  const raw = node.randomBytes(64)

  it.each(["", "a", "correct horse battery staple ✓", "x".repeat(16), "🔑".repeat(300)])(
    "encrypts %j so that Node can verify and decrypt it",
    async (plaintext) => {
      const key = await importSymmetricKey(new Uint8Array(raw))
      const value = await encryptString(plaintext, key)
      expect(nodeDecrypt(value, raw).toString("utf8")).toBe(plaintext)
      expect(value.length).toBe(encryptedLength(Buffer.byteLength(plaintext)))
    }
  )

  it("encrypts bytes, such as a key, losslessly", async () => {
    const key = await importSymmetricKey(new Uint8Array(raw))
    const secret = node.randomBytes(64)
    expect(nodeDecrypt(await encryptBytes(new Uint8Array(secret), key), raw).equals(secret)).toBe(true)
  })

  it("uses a fresh IV for every value", async () => {
    const key = await importSymmetricKey(new Uint8Array(raw))
    const values = await Promise.all(Array.from({ length: 50 }, () => encryptString("same", key)))
    const ivs = new Set(values.map((value) => value.slice(2).split("|")[0]))
    expect(ivs.size).toBe(values.length)
  })

  it("round-trips through the client's own decryption", async () => {
    const key = await importSymmetricKey(new Uint8Array(raw))
    expect(await decryptString(await encryptString("hunter2", key), key)).toBe("hunter2")
  })

  it("refuses a legacy key without a MAC key", async () => {
    const legacy = await importSymmetricKey(new Uint8Array(node.randomBytes(32)))
    await expect(encryptString("secret", legacy)).rejects.toBeInstanceOf(EncryptionError)
  })
})

describe("key derivation", () => {
  const password = "correct horse battery staple"
  const email = "  Someone@Example.org "

  it("derives the PBKDF2 master key and its hashes", async () => {
    const masterKey = await deriveMasterKey(password, email, { type: KdfType.Pbkdf2, iterations: 600000 })
    const expected = node.pbkdf2Sync(password, "someone@example.org", 600000, 32, "sha256")
    expect(Buffer.from(masterKey).equals(expected)).toBe(true)

    expect(await hashMasterKey(masterKey, password, 1)).toBe(
      node.pbkdf2Sync(expected, password, 1, 32, "sha256").toString("base64")
    )
  })

  it.skipIf(!("argon2Sync" in node))("derives the Argon2id master key", async () => {
    const masterKey = await deriveMasterKey(password, email, {
      type: KdfType.Argon2id,
      iterations: 3,
      memory: 16,
      parallelism: 1,
    })
    const expected = node.argon2Sync("argon2id", {
      message: password,
      nonce: node.createHash("sha256").update("someone@example.org").digest(),
      passes: 3,
      memory: 16 * 1024,
      parallelism: 1,
      tagLength: 32,
    })
    expect(Buffer.from(masterKey).equals(expected)).toBe(true)
  })

  it("refuses settings below the minimum", async () => {
    await expect(deriveMasterKey(password, email, { type: KdfType.Pbkdf2, iterations: 1 })).rejects.toBeInstanceOf(
      WeakKdfError
    )
  })

  it("stretches the master key with HKDF-Expand into a key that opens the user key", async () => {
    const masterKey = new Uint8Array(node.randomBytes(32))
    const expand = (info: string) =>
      node
        .createHmac("sha256", masterKey)
        .update(info)
        .update(Buffer.from([1]))
        .digest()
    const userKey = node.randomBytes(64)
    const protectedKey = encryptType2(userKey.toString("latin1"), expand("enc"), expand("mac"))

    const stretched = await stretchMasterKey(masterKey)
    const decrypted = Buffer.from(await decryptString(protectedKey, stretched), "latin1")
    expect(decrypted.equals(userKey)).toBe(true)
  })
})

function base32(bytes: Bytes): string {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
  let bits = ""
  for (const byte of bytes) bits += byte.toString(2).padStart(8, "0")
  return (bits.match(/.{1,5}/g) ?? []).map((chunk) => alphabet[parseInt(chunk.padEnd(5, "0"), 2)]).join("")
}

describe("TOTP", () => {
  // RFC 6238, appendix B.
  const seeds = {
    SHA1: "12345678901234567890",
    SHA256: "12345678901234567890123456789012",
    SHA512: "1234567890123456789012345678901234567890123456789012345678901234",
  }
  const vectors: [number, keyof typeof seeds, string][] = [
    [59, "SHA1", "94287082"],
    [59, "SHA256", "46119246"],
    [59, "SHA512", "90693936"],
    [1111111109, "SHA1", "07081804"],
    [1234567890, "SHA256", "91819424"],
    [20000000000, "SHA512", "47863826"],
  ]

  it.each(vectors)("at %is with %s gives %s", async (seconds, algorithm, code) => {
    const secret = base32(utf8ToBytes(seeds[algorithm]))
    const config = parseTotp(`otpauth://totp/Test?secret=${secret}&algorithm=${algorithm}&digits=8&period=30`)
    expect(await generateTotp(config, seconds * 1000)).toBe(code)
  })

  it("reads a bare secret with spaces as six digits every 30 seconds", async () => {
    const secret = base32(utf8ToBytes(seeds.SHA1))
      .replace(/(.{4})/g, "$1 ")
      .toLowerCase()
    expect(await generateTotp(parseTotp(secret), 59_000)).toBe("287082")
  })

  it("round-trips base32", () => {
    const bytes = new Uint8Array(node.randomBytes(20))
    expect(bytesToBase64(base32ToBytes(base32(bytes)))).toBe(bytesToBase64(bytes))
  })
})

describe("raw key bytes", () => {
  it("are wiped once imported by takeAuthenticatedKey, or refused", async () => {
    const { takeAuthenticatedKey } = await import("./symmetric-key")
    const raw = new Uint8Array(node.randomBytes(64))
    const copy = new Uint8Array(raw)
    const key = await takeAuthenticatedKey(raw)
    expect(raw.every((byte) => byte === 0)).toBe(true)
    // The imported key is still the original one.
    const { decryptBytes, encryptBytes } = await import("./enc-string")
    const { importSymmetricKey } = await import("./symmetric-key")
    expect(await decryptBytes(await encryptBytes(copy, key), await importSymmetricKey(copy))).toEqual(copy)
    const short = new Uint8Array(node.randomBytes(32))
    await expect(takeAuthenticatedKey(short)).rejects.toThrow(/64-byte/)
    expect(short.every((byte) => byte === 0)).toBe(true)
  })
})
