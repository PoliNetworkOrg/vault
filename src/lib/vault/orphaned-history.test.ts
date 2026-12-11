// History files a refused edit left behind (`discardHistory`, `removeOrphanedHistory`): retried at the item's next
// edit, only where the server still lists them, and never lost to a cleanup running at the same time.
import { afterEach, beforeEach, describe, expect, it, vi } from "vite-plus/test"

import type { CipherAttachment } from "@/lib/api/types"

/** DELETEs sent, and how the next ones answer: a function per call, so a test can hold one open. */
const deletes: string[] = []
let answer: (path: string) => Promise<unknown> = () => Promise.resolve(null)

vi.mock("@/lib/session", () => ({
  authedFetch: (path: string, init?: RequestInit) => {
    if (init?.method !== "DELETE") throw new Error(`Unexpected call ${init?.method ?? "GET"} ${path}`)
    deletes.push(path.replace(/^.*\/attachment\//, ""))
    return answer(path)
  },
}))

const { discardHistory, removeOrphanedHistory } = await import("./history-store")

const listed = (...ids: string[]): CipherAttachment[] => ids.map((id) => ({ id, fileName: "x", key: "y", size: "1" }))
const failing = () => Promise.reject(new TypeError("Failed to fetch"))

let cipherId: string
let errors: typeof console.error
beforeEach(() => {
  // Each test its own item: the orphans are kept per item id, in memory, for the page's life.
  cipherId = crypto.randomUUID()
  deletes.length = 0
  answer = () => Promise.resolve(null)
  errors = console.error
  console.error = () => undefined
})
afterEach(() => {
  console.error = errors
})

/** A history file whose deletion after a refused edit failed: the page keeps its id for a retry. */
async function orphan(fileId: string) {
  answer = failing
  await discardHistory({ cipherId, fileId, replaced: [] })
  answer = () => Promise.resolve(null)
}

describe("removeOrphanedHistory", () => {
  it("retries a file the server still lists, and forgets one it no longer lists without asking to delete it", async () => {
    await orphan("kept")
    await orphan("gone")
    deletes.length = 0
    // The server no longer lists "gone": nothing is sent for it, since the server chooses attachment ids and a
    // DELETE for an id it doesn't list could name another attachment of the item.
    expect(await removeOrphanedHistory(cipherId, listed("kept", "other"))).toEqual(listed("other"))
    expect(deletes).toEqual(["kept"])
    // Both settled: listed again later, neither is retried.
    deletes.length = 0
    expect(await removeOrphanedHistory(cipherId, listed("kept", "gone"))).toEqual(listed("kept", "gone"))
    expect(deletes).toEqual([])
  })

  it("keeps for the next edit a file another save left behind while it was retrying (CodeRabbit round 2)", async () => {
    await orphan("first")
    deletes.length = 0
    // The retry of "first" waits on the server; meanwhile a second save of the item is refused and its history
    // file can't be deleted either.
    let release!: () => void
    answer = () => new Promise((resolve) => (release = () => resolve(null)))
    const cleanup = removeOrphanedHistory(cipherId, listed("first"))
    await vi.waitFor(() => expect(deletes).toEqual(["first"]))
    answer = failing
    await discardHistory({ cipherId, fileId: "second", replaced: [] })
    answer = () => Promise.resolve(null)
    release()
    // The cleanup's list predates "second": it must not take it for a file the server no longer lists.
    expect(await cleanup).toEqual([])
    deletes.length = 0
    expect(await removeOrphanedHistory(cipherId, listed("second"))).toEqual([])
    expect(deletes).toEqual(["second"])
  })
})
