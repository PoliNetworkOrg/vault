// The first-write question is shared only by writes that meet the same key (A-07): a write that meets another key for
// the same organization gets its own question, with that key's phrase.
import * as node from "node:crypto"

import { afterEach, describe, expect, it } from "vite-plus/test"

import { confirmFirstWrite, setWriteConfirmer } from "./org-guard"
import { type WriteConfirmationRequest, derivePinKey, orgKeyForWrite } from "./org-trust"
import { type WriteConfirmation, createTrustStore } from "./org-trust-store"

const ORG = "6f1c0a4e-0000-4000-8000-000000000001"

function memoryStorage(): Storage {
  const data = new Map<string, string>()
  return {
    get length() {
      return data.size
    },
    key: (index: number) => [...data.keys()][index] ?? null,
    getItem: (key: string) => data.get(key) ?? null,
    setItem: (key: string, value: string) => void data.set(key, value),
    removeItem: (key: string) => void data.delete(key),
    clear: () => data.clear(),
  }
}

/** A confirmer that records every question and answers when the test says so. */
function slowConfirmer() {
  const asked: WriteConfirmationRequest[] = []
  const pending: ((answer: WriteConfirmation | null) => void)[] = []
  const unregister = setWriteConfirmer(
    (request) =>
      new Promise((resolve) => {
        asked.push(request)
        pending.push(resolve)
      })
  )
  const answerAll = (answer: WriteConfirmation | null) => {
    for (const resolve of pending.splice(0)) resolve(answer)
  }
  return { asked, answerAll, unregister }
}

describe("the first-write question", () => {
  let cleanup: () => void = () => undefined
  afterEach(() => cleanup())

  it("is shared by writes meeting the same key, and asked again for another key", async () => {
    const { asked, answerAll, unregister } = slowConfirmer()
    cleanup = unregister
    const request = (pin: string) => ({ organizationId: ORG, name: "PoliNetwork", pin, words: [pin], unverified: null })
    const first = confirmFirstWrite(request("pin-a"))
    const same = confirmFirstWrite(request("pin-a"))
    const other = confirmFirstWrite(request("pin-b"))
    await Promise.resolve()
    expect(asked.map((entry) => entry.pin)).toEqual(["pin-a", "pin-b"])
    answerAll("not-compared")
    expect(await Promise.all([first, same, other])).toEqual(["not-compared", "not-compared", "not-compared"])
  })

  it("never lets a swapped, unverified key ride on the answer given for another key's phrase", async () => {
    const { asked, answerAll, unregister } = slowConfirmer()
    cleanup = unregister
    const pinKey = await derivePinKey(new Uint8Array(node.randomBytes(64)))
    const storage = memoryStorage()
    const store = createTrustStore(() => storage)
    const keys = [node.randomBytes(64), node.randomBytes(64)]
    // An organization with no data to check its key against: every write with it asks until it is compared.
    const organization = {
      id: ORG,
      name: "PoliNetwork",
      encryptedKey: "4.unused",
      evidence: { verified: 0, failed: 0 },
    }
    const write = (raw: Buffer) =>
      orgKeyForWrite(organization, {
        pinKey,
        unwrap: async () => new Uint8Array(raw),
        store,
        confirm: confirmFirstWrite,
      })
    // Two writes at once, the server answering each with a different key.
    const writes = Promise.all([write(keys[0]!), write(keys[1]!)])
    await new Promise((resolve) => setTimeout(resolve, 50))
    answerAll("not-compared")
    await writes
    // Each key's phrase was shown before a write went out with it.
    expect(asked).toHaveLength(2)
    expect(new Set(asked.map((entry) => entry.pin)).size).toBe(2)
    expect(asked[0]!.words).not.toEqual(asked[1]!.words)
  })
})
