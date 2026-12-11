// The organization key fingerprint phrase, checked against an independent implementation on Node's crypto and the
// EFF list as published.
import * as node from "node:crypto"
import { readFileSync } from "node:fs"

import { describe, expect, it } from "vite-plus/test"

import {
  FINGERPRINT_LABEL,
  FINGERPRINT_WORDS,
  fingerprintBytes,
  loadWordlist,
  orgFingerprint,
  parseWordlist,
  phraseWords,
  wordIndex,
} from "./fingerprint"

const listText = readFileSync(new URL("./eff-large-wordlist.txt", import.meta.url), "utf8")

/** The algorithm as documented in `fingerprint.ts`, written again on Node's crypto. */
function nodeFingerprint(orgKey: Buffer, organizationId: string): string[] {
  const words = listText.trim().split("\n")
  const salt = node.createHash("sha256").update(FINGERPRINT_LABEL, "utf8").digest()
  const okm = Buffer.from(node.hkdfSync("sha256", orgKey, salt, Buffer.from(organizationId.toLowerCase()), 128))
  const phrase: string[] = []
  for (let i = 0; i < 64 && phrase.length < 6; i++) {
    const value = okm.readUInt16BE(2 * i)
    if (value < 62208) phrase.push(words[value % 7776]!)
  }
  return phrase
}

const fixedKey = Buffer.from(Array.from({ length: 64 }, (_, index) => index))
const fixedId = "1b2c3d4e-0000-4000-8000-00000000c0de"

describe("organization key fingerprint", () => {
  it("uses the EFF large wordlist exactly as published", async () => {
    // `cut -f2` of https://www.eff.org/files/2016/07/18/eff_large_wordlist.txt (SHA-256 addd3553…b903e), which is
    // also, word for word, the list in Bitwarden's clients and SDK.
    expect(node.createHash("sha256").update(listText).digest("hex")).toBe(
      "6d557f0693958fb5e650b68b5bee585eb82cf4da32965505c789e924743bc522"
    )
    const words = await loadWordlist()
    expect(words).toHaveLength(7776)
    expect(words[0]).toBe("abacus")
    expect(words[7775]).toBe("zoom")
    expect(() => parseWordlist("abacus\n")).toThrow()
    expect(() => parseWordlist(`11111\t${listText}`)).toThrow()
  })

  it("matches a known answer and an independent implementation", async () => {
    const phrase = await orgFingerprint(new Uint8Array(fixedKey), fixedId)
    expect(phrase).toHaveLength(FINGERPRINT_WORDS)
    expect(phrase).toEqual(nodeFingerprint(fixedKey, fixedId))
    expect(phrase.join("-")).toBe("hatchback-sprig-pancreas-anemic-snap-portly")
    // The id is compared without regard to case: servers may write UUIDs either way.
    expect(await orgFingerprint(new Uint8Array(fixedKey), fixedId.toUpperCase())).toEqual(phrase)

    for (let round = 0; round < 50; round++) {
      const key = node.randomBytes(64)
      const id = node.randomUUID()
      expect(await orgFingerprint(new Uint8Array(key), id)).toEqual(nodeFingerprint(key, id))
    }
  })

  it("differs for another key or another organization", async () => {
    const phrase = (await orgFingerprint(new Uint8Array(fixedKey), fixedId)).join("-")
    const flipped = Buffer.from(fixedKey)
    flipped[63]! ^= 1
    expect((await orgFingerprint(new Uint8Array(flipped), fixedId)).join("-")).not.toBe(phrase)
    expect((await orgFingerprint(new Uint8Array(node.randomBytes(64)), fixedId)).join("-")).not.toBe(phrase)
    expect((await orgFingerprint(new Uint8Array(fixedKey), node.randomUUID())).join("-")).not.toBe(phrase)
  })

  it("maps 16-bit values to words without modulo bias", () => {
    const hits = Array.from({ length: 7776 }, () => 0)
    let skipped = 0
    for (let value = 0; value < 65536; value++) {
      const index = wordIndex(value)
      if (index === null) skipped++
      else hits[index]! += 1
    }
    // Every word is reached by exactly 8 of the 65536 values; the 3328 values from 62208 up are skipped.
    expect(new Set(hits)).toEqual(new Set([8]))
    expect(skipped).toBe(65536 - 62208)
  })

  it("skips values from 62208 up and refuses when the material runs out", async () => {
    const words = await loadWordlist()
    // 62208 (0xF300) is skipped; 0x0000 is the first word, 7776 (0x1E60) is the first word again.
    const okm = new Uint8Array([
      0xf3, 0x00, 0x00, 0x00, 0x1e, 0x60, 0xff, 0xff, 0x00, 0x01, 0x00, 0x02, 0x00, 0x03, 0x00, 0x04,
    ])
    expect(phraseWords(okm, words)).toEqual(["abacus", "abacus", "abdomen", "abdominal", "abide", "abiding"])
    expect(() => phraseWords(new Uint8Array(128).fill(0xff), words)).toThrow(/Not enough/)
  })

  it("only takes 64-byte keys", async () => {
    await expect(fingerprintBytes(new Uint8Array(32), fixedId)).rejects.toThrow(/64-byte/)
  })
})
