import { QueryClient } from "@tanstack/react-query"
import { describe, expect, it } from "vite-plus/test"

import { pruneDetachedQueries } from "./revision"

describe("pruneDetachedQueries", () => {
  it("drops the cached history and activity of items the vault no longer has", () => {
    const queryClient = new QueryClient()
    for (const kind of ["item-history", "item-activity"]) {
      queryClient.setQueryData([kind, "kept", "2026-12-01"], { decrypted: true })
      queryClient.setQueryData([kind, "gone", "2026-12-01"], { decrypted: true })
    }
    queryClient.setQueryData(["vault"], { items: [] })

    pruneDetachedQueries(queryClient, { items: [{ id: "kept" }] as never })

    const left = queryClient
      .getQueryCache()
      .getAll()
      .map((query) => query.queryKey)
    expect(left).toEqual(
      expect.arrayContaining([
        ["item-history", "kept", "2026-12-01"],
        ["item-activity", "kept", "2026-12-01"],
        ["vault"],
      ])
    )
    expect(left).toHaveLength(3)
  })
})
