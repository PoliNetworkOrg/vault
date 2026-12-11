// New account keys are checked with Node's crypto, an independent implementation: Node derives the master key,
// opens the protected user key and private key, and encrypts to the public key.
import * as node from "node:crypto"

import { describe, expect, it } from "vite-plus/test"

import { DEFAULT_KDF, LegacyAccountError, generateAccountKeys, openUserKey } from "./account-keys"
import { DecryptionError, PrivateKey } from "./enc-string"
import { type KdfConfig, KdfType } from "./kdf"

function nodeMasterKey(password: string, email: string, kdf: KdfConfig): Buffer {
  const salt = Buffer.from(email.trim().toLowerCase())
  if (kdf.type === KdfType.Pbkdf2) return node.pbkdf2Sync(password, salt, kdf.iterations, 32, "sha256")
  return node.argon2Sync("argon2id", {
    message: password,
    nonce: node.createHash("sha256").update(salt).digest(),
    passes: kdf.iterations,
    memory: kdf.memory * 1024,
    parallelism: kdf.parallelism,
    tagLength: 32,
  })
}

function nodeStretch(masterKey: Buffer): Buffer {
  const expand = (info: string) =>
    node
      .createHmac("sha256", masterKey)
      .update(info)
      .update(Buffer.from([1]))
      .digest()
  return Buffer.concat([expand("enc"), expand("mac")])
}

/** Opens a type 2 EncString, checking its MAC first. */
function nodeDecrypt(value: string, key: Buffer): Buffer {
  const [type, rest] = value.split(".") as [string, string]
  expect(type).toBe("2")
  const [iv, data, mac] = rest.split("|").map((part) => Buffer.from(part, "base64")) as [Buffer, Buffer, Buffer]
  const expected = node.createHmac("sha256", key.subarray(32)).update(iv).update(data).digest()
  expect(node.timingSafeEqual(mac, expected)).toBe(true)
  const decipher = node.createDecipheriv("aes-256-cbc", key.subarray(0, 32), iv)
  return Buffer.concat([decipher.update(data), decipher.final()])
}

describe.each<[string, KdfConfig]>([
  ["PBKDF2", { type: KdfType.Pbkdf2, iterations: 100_000 }],
  ["Argon2id (the default)", DEFAULT_KDF],
])("new account keys with %s", (_, kdf) => {
  const password = "correct horse battery staple"
  const email = "New.User@Example.org "

  it("protects a fresh 64-byte user key with the stretched master key, and sends the right hash", async () => {
    const keys = await generateAccountKeys(password, email, kdf)
    const masterKey = nodeMasterKey(password, email, kdf)
    expect(Buffer.from(keys.masterKey)).toEqual(masterKey)
    expect(keys.masterPasswordHash).toBe(node.pbkdf2Sync(masterKey, password, 1, 32, "sha256").toString("base64"))

    const userKey = nodeDecrypt(keys.protectedUserKey, nodeStretch(masterKey))
    expect(userKey.length).toBe(64)
    const other = await generateAccountKeys(password, email, kdf)
    expect(nodeDecrypt(other.protectedUserKey, nodeStretch(masterKey)).equals(userKey)).toBe(false)
  })

  it("makes an RSA-2048 key pair whose private key is protected by the user key", async () => {
    const keys = await generateAccountKeys(password, email, kdf)
    const userKey = nodeDecrypt(keys.protectedUserKey, nodeStretch(nodeMasterKey(password, email, kdf)))
    const der = nodeDecrypt(keys.protectedPrivateKey, userKey)

    const privateKey = node.createPrivateKey({ key: der, format: "der", type: "pkcs8" })
    expect(privateKey.asymmetricKeyType).toBe("rsa")
    expect(privateKey.asymmetricKeyDetails).toMatchObject({ modulusLength: 2048, publicExponent: 65537n })
    const publicFromPrivate = node.createPublicKey(privateKey).export({ type: "spki", format: "der" })
    expect(keys.publicKey).toBe(publicFromPrivate.toString("base64"))

    // What an organization does when it shares its key: encrypt to the public key, as Node does.
    const publicKey = node.createPublicKey({ key: Buffer.from(keys.publicKey, "base64"), format: "der", type: "spki" })
    const secret = node.randomBytes(64)
    const sealed = node.publicEncrypt({ key: publicKey, oaepHash: "sha1" }, secret)
    expect(Buffer.from(await new PrivateKey(new Uint8Array(der)).decrypt(`4.${sealed.toString("base64")}`))).toEqual(
      secret
    )
  })
})

describe("opening the user key (F11)", () => {
  const masterKey = node.randomBytes(32)
  const stretched = nodeStretch(masterKey)
  const b64 = (bytes: Buffer) => bytes.toString("base64")

  function type2(plaintext: Buffer, key: Buffer): string {
    const iv = node.randomBytes(16)
    const cipher = node.createCipheriv("aes-256-cbc", key.subarray(0, 32), iv)
    const data = Buffer.concat([cipher.update(plaintext), cipher.final()])
    const mac = node.createHmac("sha256", key.subarray(32)).update(iv).update(data).digest()
    return `2.${b64(iv)}|${b64(data)}|${b64(mac)}`
  }

  it("opens a 64-byte user key protected by the stretched master key", async () => {
    const userKey = node.randomBytes(64)
    expect(Buffer.from(await openUserKey(type2(userKey, stretched), new Uint8Array(masterKey)))).toEqual(userKey)
  })

  it("fails the MAC check with another master key", async () => {
    const other = new Uint8Array(node.randomBytes(32))
    await expect(openUserKey(type2(node.randomBytes(64), stretched), other)).rejects.toBeInstanceOf(DecryptionError)
  })

  it("refuses a user key encrypted with the bare master key (type 0), before decrypting anything", async () => {
    const iv = node.randomBytes(16)
    const cipher = node.createCipheriv("aes-256-cbc", masterKey, iv)
    const data = Buffer.concat([cipher.update(node.randomBytes(64)), cipher.final()])
    await expect(openUserKey(`0.${b64(iv)}|${b64(data)}`, new Uint8Array(masterKey))).rejects.toBeInstanceOf(
      LegacyAccountError
    )
  })

  it("refuses a 32-byte user key, which has no MAC key", async () => {
    await expect(openUserKey(type2(node.randomBytes(32), stretched), new Uint8Array(masterKey))).rejects.toBeInstanceOf(
      LegacyAccountError
    )
  })
})
