import { describe, expect, it } from "vite-plus/test"

import { PAGE_STEP, activeIndex, listKeyTarget } from "@/lib/vault/list-navigation"

describe("listKeyTarget", () => {
  it("moves one row with the arrows and stops at the ends", () => {
    expect(listKeyTarget("ArrowDown", 0, 5)).toBe(1)
    expect(listKeyTarget("ArrowDown", 4, 5)).toBe(4)
    expect(listKeyTarget("ArrowUp", 3, 5)).toBe(2)
    expect(listKeyTarget("ArrowUp", 0, 5)).toBe(0)
  })

  it("starts from the first row going down and the last going up when nothing is active", () => {
    expect(listKeyTarget("ArrowDown", -1, 5)).toBe(0)
    expect(listKeyTarget("ArrowUp", -1, 5)).toBe(4)
  })

  it("jumps to the ends with Home and End", () => {
    expect(listKeyTarget("Home", 3, 5)).toBe(0)
    expect(listKeyTarget("End", 0, 5)).toBe(4)
  })

  it("moves a page at a time", () => {
    expect(listKeyTarget("PageDown", 0, 50)).toBe(PAGE_STEP)
    expect(listKeyTarget("PageDown", 45, 50)).toBe(49)
    expect(listKeyTarget("PageUp", 25, 50)).toBe(25 - PAGE_STEP)
    expect(listKeyTarget("PageUp", 3, 50)).toBe(0)
    expect(listKeyTarget("PageDown", -1, 50)).toBe(PAGE_STEP - 1)
  })

  it("ignores other keys and empty lists", () => {
    expect(listKeyTarget("Enter", 0, 5)).toBeNull()
    expect(listKeyTarget("a", 0, 5)).toBeNull()
    expect(listKeyTarget("ArrowDown", -1, 0)).toBeNull()
  })
})

describe("activeIndex", () => {
  const ids = ["a", "b", "c"]

  it("prefers the selected item when it is listed", () => {
    expect(activeIndex(ids, "b", "c")).toBe(1)
  })

  it("falls back to the cursor, then to nothing", () => {
    expect(activeIndex(ids, "x", "c")).toBe(2)
    expect(activeIndex(ids, undefined, null)).toBe(-1)
    expect(activeIndex(ids, undefined, "gone")).toBe(-1)
  })
})
