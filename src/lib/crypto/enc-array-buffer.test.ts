// Attachment encryption checked against Node's crypto, an implementation independent of the client's, in the byte
// layout Bitwarden clients use: [type 2][iv: 16][mac: 32][ciphertext].
import * as node from "node:crypto"

import { describe, expect, it } from "vite-plus/test"

import { decryptArrayBuffer, encryptArrayBuffer, encryptedArrayBufferLength } from "./enc-array-buffer"
import { DecryptionError, EncryptionError } from "./enc-string"
import { utf8ToBytes } from "./encoding"
import { importSymmetricKey } from "./symmetric-key"

function nodeEncrypt(plaintext: Buffer, key: Buffer): Uint8Array<ArrayBuffer> {
  const iv = node.randomBytes(16)
  const cipher = node.createCipheriv("aes-256-cbc", key.subarray(0, 32), iv)
  const data = Buffer.concat([cipher.update(plaintext), cipher.final()])
  const mac = node.createHmac("sha256", key.subarray(32)).update(iv).update(data).digest()
  return new Uint8Array(Buffer.concat([Buffer.from([2]), iv, mac, data]))
}

function nodeDecrypt(buffer: Uint8Array, key: Buffer): Buffer {
  const bytes = Buffer.from(buffer)
  expect(bytes[0]).toBe(2)
  const iv = bytes.subarray(1, 17)
  const mac = bytes.subarray(17, 49)
  const data = bytes.subarray(49)
  const expected = node.createHmac("sha256", key.subarray(32)).update(iv).update(data).digest()
  if (!node.timingSafeEqual(mac, expected)) throw new Error("MAC mismatch")
  const decipher = node.createDecipheriv("aes-256-cbc", key.subarray(0, 32), iv)
  return Buffer.concat([decipher.update(data), decipher.final()])
}

describe("EncArrayBuffer", () => {
  const raw = node.randomBytes(64)
  const text = JSON.stringify({ hello: "attachment ✓", n: [1, 2, 3] })

  it("writes what Node reads, with a fresh IV each time", async () => {
    const key = await importSymmetricKey(new Uint8Array(raw))
    const first = await encryptArrayBuffer(utf8ToBytes(text), key)
    const second = await encryptArrayBuffer(utf8ToBytes(text), key)
    expect(nodeDecrypt(first, raw).toString("utf8")).toBe(text)
    expect(Buffer.from(first.slice(1, 17)).equals(Buffer.from(second.slice(1, 17)))).toBe(false)
    expect(first.length).toBe(encryptedArrayBufferLength(utf8ToBytes(text).length))
  })

  it("reads what Node writes", async () => {
    const key = await importSymmetricKey(new Uint8Array(raw))
    const decrypted = await decryptArrayBuffer(nodeEncrypt(Buffer.from(text), raw), key)
    expect(new TextDecoder().decode(decrypted)).toBe(text)
  })

  it("predicts the encrypted length on block boundaries", () => {
    expect(encryptedArrayBufferLength(0)).toBe(49 + 16)
    expect(encryptedArrayBufferLength(15)).toBe(49 + 16)
    expect(encryptedArrayBufferLength(16)).toBe(49 + 32)
  })

  it("refuses a tampered buffer before decrypting it", async () => {
    const key = await importSymmetricKey(new Uint8Array(raw))
    const buffer = nodeEncrypt(Buffer.from(text), raw)
    const flipped = buffer.slice()
    flipped[60] = flipped[60]! ^ 1
    await expect(decryptArrayBuffer(flipped, key)).rejects.toThrow(DecryptionError)
    const otherKey = await importSymmetricKey(new Uint8Array(node.randomBytes(64)))
    await expect(decryptArrayBuffer(buffer, otherKey)).rejects.toThrow("MAC mismatch")
  })

  it("refuses other types and malformed lengths", async () => {
    const key = await importSymmetricKey(new Uint8Array(raw))
    const buffer = nodeEncrypt(Buffer.from(text), raw)
    const typeZero = buffer.slice()
    typeZero[0] = 0
    await expect(decryptArrayBuffer(typeZero, key)).rejects.toThrow(DecryptionError)
    await expect(decryptArrayBuffer(buffer.slice(0, buffer.length - 3), key)).rejects.toThrow(DecryptionError)
    await expect(decryptArrayBuffer(buffer.slice(0, 49), key)).rejects.toThrow(DecryptionError)
  })

  it("never writes without a MAC key", async () => {
    const legacy = await importSymmetricKey(new Uint8Array(node.randomBytes(32)))
    await expect(encryptArrayBuffer(utf8ToBytes(text), legacy)).rejects.toThrow(EncryptionError)
  })
})
