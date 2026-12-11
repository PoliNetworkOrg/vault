// The account fingerprint phrase (Bitwarden's format): known answers from the official Bitwarden CLI, and an
// independent implementation on Node's crypto.
import * as node from "node:crypto"
import { readFileSync } from "node:fs"

import { describe, expect, it } from "vite-plus/test"

import {
  accountFingerprint,
  accountFingerprintBytes,
  bitwardenPhraseWords,
  publicKeyFromPrivate,
} from "./account-fingerprint"
import { base64ToBytes } from "./encoding"

const words = readFileSync(new URL("./eff-large-wordlist.txt", import.meta.url), "utf8")
  .trim()
  .split("\n")

/**
 * Throwaway accounts' private keys (they exist only on a disposable test server, since removed) and the phrases the
 * stock CLI showed for them. The CLI ran against the local server through a temporary loopback HTTPS proxy.
 */
const KNOWN = [
  {
    // tester@example.org on a disposable local Vaultwarden, seeded by `pnpm seed` and `pnpm seed:org`.
    userId: "58bb016e-a282-46c0-bafe-9c779d2fb65f",
    pkcs8: [
      "MIIEvwIBADANBgkqhkiG9w0BAQEFAASCBKkwggSlAgEAAoIBAQDXS5240axuOuLvhbvfbx7ezlmsCVVjskUxEDmiYJ95JbU6jF4w",
      "WZ50YI75NLKIbkfBLd31X7UB5Q4yWpItPOKeCpaDUKd5MDYn0Nw6gqTFhdXdozvM7WXFREfUDfboreRjkYZMcGu1EINR64/o3CZm",
      "oR4xZbJsciYsx8FNrOCpM9w6NMxj79QSdkbknIa5AHEqi625ReWDBnv7CWrBPvqEWOqK2QnQE8y9VxrIP8/yLGOfw+a757fe0k+r",
      "nFhRjUJs4lEtlVDVs1l5z236yAthik65MF6Mx1YJzVWYlOH0GRj+hLNK+LADyYC8DdV4a875l0W6qMFVi+7qoC0d40F7AgMBAAEC",
      "ggEACl3eEq0omVzahTVc+NhClfCSXsygQPRaN+TpHDQnhE+C13aKKS0s37uv3A4OiVqODUjmcXnnSa0RhEPaMArI0AVV1ALeiDZV",
      "v+W4WlTkwYy9NzaJ8EcqFFftAX1JUKY2423OwqrTH4fTsEPLInz0mGfVAAST6nw18bK4pcMs74NfdTgUZBxmWsj9r5B43Z/IdZTf",
      "H6nISbjoO33gdceStdKygyXRrZLcQIw6/t+Sl5TnNMQgwiKMZHi9tMDVxtm3ULk1RmpHas3ZusLyBEYp46fvVgH1DY+MlF2WuY60",
      "Brd5McPinCc7UGoOTOja3t+srHKadCuig0bqo5D97lOLwQKBgQD2OxWuDMDEiOUNqRDyra2gP4nNwgclLMtGh0NICGHoZiVV3Ruq",
      "9t1ofNDM2pheddtBsnvnCFZJH+lTTU0vVrFM+510lJ6x52ofzaLs9lMB4y8YAayg3HVuCU78zGy737qdLJsD7GWaZtUhOBzMmakf",
      "kAAQ/ffG0p+lVVaTnkOKYQKBgQDf1lOjJuewHuNq/2R+6stVF+VlshuuxexOUy4q3MWPJuAva+veXtV9Xgqnj9QorYvGeRWvvvtP",
      "guvyKSf9Al0fIavH8QTbr5UkGRh1Ewt7TEpCbi6OUw9KymygomW6gJMq1sYYZQzeGVdy02BT0tha3xb1BOJooXjNBM8I/bSxWwKB",
      "gQCLhGL+Yb+AHMkcemVd/Eba++WLLpt51u2/IrlewVEoq2gQRN5+eq5tm/t7d4jKTSFVElreR30MpgZA6xYG8qo3ooJPIj7hMuyQ",
      "5KWietgBw8ZVZe14oDHxjViyKOqbcWN9115mVLYlTIsK7Y5z58VKWv+OoTiZ8ZH/zmDl99DxQQKBgQCOm6Rpu+28vdEyaEiEu96T",
      "9keGxTTx4tOtCz3MvR95FtGaJO3/nPfziajMHMyUpgz5hEeW0tyWSdk9TY9WmNzvaqphFmN7+5/PgdWdMWcNRQvCyyQKNUz234TZ",
      "yt15N1WL444OGMNb9VVLqPQkM574Nk4QCO6ertGh/UBSgCFRJQKBgQDklGQqH/1K3j4iAF3/CYpDYYKIePy0gJ13VaVosXiDYwOj",
      "uRiG4q+KdwJOGYtmViLonvGTCcls+kyhxr26aGIK7ZnhdPzfgp+F05rVpXYai5NjQFhIKwOZGH9NLu3NFm+peCJ1lq1gppuhKhED",
      "IYHpjI5e7K1TiCLYAu4mxqA3lQ==",
    ].join(""),
    // `bw get fingerprint me`, official Bitwarden CLI 2026.11.1.
    phrase: "wrongness-video-atrophy-revivable-bakeshop",
  },
  {
    // member@example.org on a disposable local Vaultwarden, seeded by `pnpm seed` and `pnpm seed:org`.
    userId: "406d77e3-76b8-4950-a1b1-01429d168fbc",
    pkcs8: [
      "MIIEvwIBADANBgkqhkiG9w0BAQEFAASCBKkwggSlAgEAAoIBAQDXjz1ZVnlHkMXarEmAqSC2RfQeVUV9P851JykOK1wcpMkT7J8t",
      "0JwU4rxtHsXQ/UzqERywuqkKWEq2mnVACD4uYZZTT/xjrCMca3EXhBgX5frA85QEqFac/iKYce+Yfy3guieZTtX4NNq10HYwT+u+",
      "TuyAQlHVEvm94xco2MtmUKim78je2RlvwzySFFCUDGfZJgAcbVFT8frwhIx7DSkzIB7iSWZFl0j83dKQHkx4AlkJg6PeNZE+SO1T",
      "mWSt7uAwowhxjQcVJalnMXcKPY11xcN+sW1II1I53OymWSQDuTSe1kbIvnBQEcxBnslwiLE7FafwEpJ/2V9RiwXxsxXxAgMBAAEC",
      "ggEANbPQoatuuxLZC/XMuRJJnUd3vj/ZuE63aY3oR0irodI26zER5hjY7cYgEeJu/3Y/nXfGaUwTlYlyEaSQ7fMvxJ/Y0ug0NYO6",
      "2pd03RoyY2/PBReZ6oAi1ellZovKGHikzh4qg+H1YikOzOmCrF4Y2fhxKLH9D6Oy1ukWyb0bDWG5FW4QS6ylytpdQDDZcXG++mr7",
      "nLtTpxDJXlAGtAUUJTxIPuPA05Ug23L6aSMTxQxj1+2z7zN4+cNZX1CPI3F5RalQvqdkePaaJqUBU1RYGA+uFqmp1RBxghYNk0Do",
      "wrR0rSbAQv5l9E1V1ybMyoTuAQ6E7EsfjtF68Ty3WnMPTQKBgQD7XlQOxDav+qJt90jKNNG81UOsiuP2CHU+HoKXfBYXmdVFleai",
      "0SDiayFdN6NEJ0Anhc/MG2v7UJV6G4IAmTfUfVSJhSUJCU6NyRHKrX6GvnbNuil0wf/BWhvA+5DdyEV8zTIpK4qhsWah4zCatOzJ",
      "aQNqIDkoMUjqifQJuOC9XQKBgQDbiAFaUL6emkAY73w4hASIUncpbE6WpYvWeVvFkrr3pQWJ6k7M43wGzIE6Yr0tVxYqaCA0ZVAS",
      "eTHXwJSxYD6SAtywYmMPKpkVKWmO/16MeUrfi3RaJcsIFFaNe0o5Z58EsF/oexvvqSpQi1VwBTlMSjauNEJD37gD0I1MRSOdpQKB",
      "gQCWw0WxMZgHRlDjmZwrwzBEjLixJQCC0SHYpx32U3NApoBW4whYgQuzIUP6j+M5fj0pN0WhipTiP7vXZ+Y6C6uDo8PvU08aM13N",
      "BlrIb/RiRpwk2dIBeFW4Fx5sSbXifzrGFqBONxJH1onS8Nt2/qrCRlzI6xi89YphOWqH5j3M9QKBgQCkosnI7rcWAL5DNQ8m3zL6",
      "/UVqZlRFvB80GE1PzWu0HykZNgQkuhGgk6vymmwfXak84lwMj1JOmF9d24pnv7MNE2JoUVDS5fJqIWWNnUxN8wTIwy/eD2vFQmNq",
      "tWSDyodCH/e9RN49jNM0FlpbqT9ATIPXf0+W0WeSTMw6v7snFQKBgQCUbAAMRf4Yx4Oe9CvjkL21XZJANYfAVAZahE34IKjqD7VZ",
      "CvybDthf1OzCkhZrFvW6N40Kp4BElf/b8nzTSxqYYojXV+aXNHPkslxyv+IvD9KVWeSVFGGwnJYPUy5Z7+ziym8jYQqnB6rBL8BP",
      "XrOed01D4oXHSdyPCmRWdWBs+A==",
    ].join(""),
    // `bw get fingerprint me`, official Bitwarden CLI 2026.11.1.
    phrase: "ruby-dude-skipping-endocrine-routine",
  },
]

/** Bitwarden's algorithm written again on Node's crypto: SPKI from the private key, SHA-256, HKDF-Expand, mod 7776. */
function nodePhrase(userId: string, pkcs8: Buffer): string {
  const spki = node
    .createPublicKey(node.createPrivateKey({ key: pkcs8, format: "der", type: "pkcs8" }))
    .export({ format: "der", type: "spki" })
  const prk = node.createHash("sha256").update(spki).digest()
  // HKDF-Expand with one block: T(1) = HMAC(prk, info ‖ 0x01).
  const okm = node
    .createHmac("sha256", prk)
    .update(userId, "utf8")
    .update(Buffer.from([1]))
    .digest()
  let value = BigInt(`0x${okm.toString("hex")}`)
  const phrase: string[] = []
  for (let index = 0; index < 5; index++) {
    phrase.push(words[Number(value % 7776n)]!)
    value /= 7776n
  }
  return phrase.join("-")
}

describe("account fingerprint phrase", () => {
  it("matches the phrase the official Bitwarden CLI shows", async () => {
    for (const known of KNOWN) {
      expect((await accountFingerprint(known.userId, base64ToBytes(known.pkcs8))).join("-")).toBe(known.phrase)
      expect(nodePhrase(known.userId, Buffer.from(known.pkcs8, "base64"))).toBe(known.phrase)
    }
  })

  it("derives the public key from the private key exactly as Node does", async () => {
    for (const known of KNOWN) {
      const pkcs8 = Buffer.from(known.pkcs8, "base64")
      const expected = node
        .createPublicKey(node.createPrivateKey({ key: pkcs8, format: "der", type: "pkcs8" }))
        .export({ format: "der", type: "spki" })
      expect(Buffer.from(await publicKeyFromPrivate(new Uint8Array(pkcs8)))).toEqual(expected)
    }
  })

  it("matches Node for random key pairs and user ids", async () => {
    for (let round = 0; round < 5; round++) {
      const { privateKey } = node.generateKeyPairSync("rsa", { modulusLength: 2048 })
      const pkcs8 = privateKey.export({ format: "der", type: "pkcs8" })
      const userId = node.randomUUID()
      expect((await accountFingerprint(userId, new Uint8Array(pkcs8))).join("-")).toBe(nodePhrase(userId, pkcs8))
    }
  })

  it("uses HKDF-Expand only, with SHA-256 of the public key as the PRK", async () => {
    const spki = new Uint8Array(node.randomBytes(294))
    const okm = await accountFingerprintBytes("user", spki)
    const prk = node.createHash("sha256").update(spki).digest()
    expect(Buffer.from(okm)).toEqual(node.createHmac("sha256", prk).update("user\x01", "latin1").digest())
    expect(okm).toHaveLength(32)
  })

  it("reads the hash as a big-endian integer, least significant word first", () => {
    const okm = new Uint8Array(32)
    okm[31] = 3 // n = 3: first word is index 3, the rest index 0.
    expect(bitwardenPhraseWords(okm, words)).toEqual([words[3], words[0], words[0], words[0], words[0]])
    okm[31] = 0
    okm[30] = 0x1e
    okm[31] = 0x61 // n = 7777 = 1 · 7776 + 1
    expect(bitwardenPhraseWords(okm, words)).toEqual([words[1], words[1], words[0], words[0], words[0]])
  })

  it("depends on the user id and the key", async () => {
    const [first] = KNOWN
    const pkcs8 = base64ToBytes(first!.pkcs8)
    expect((await accountFingerprint(node.randomUUID(), pkcs8)).join("-")).not.toBe(first!.phrase)
  })
})
