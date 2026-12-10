import { describe, expect, it } from "vite-plus/test"

import { placeFloating } from "@/components/ui/floating"

const viewport = { width: 400, height: 800 }
const rect = (left: number, top: number, width: number, height: number) => ({
  left,
  top,
  width,
  height,
  right: left + width,
  bottom: top + height,
})

describe("placeFloating", () => {
  it("opens below the anchor, aligned to its start", () => {
    expect(placeFloating(rect(20, 100, 40, 40), { width: 200, height: 100 }, viewport, "bottom", "start")).toEqual({
      top: 146,
      left: 20,
      side: "bottom",
    })
  })

  it("aligns to the anchor's end and stays inside the viewport", () => {
    const place = placeFloating(rect(360, 100, 32, 32), { width: 200, height: 100 }, viewport, "bottom", "end")
    expect(place.left).toBe(192)
    const clamped = placeFloating(rect(380, 100, 10, 10), { width: 200, height: 100 }, viewport, "bottom", "start")
    expect(clamped.left).toBe(192)
  })

  it("flips above when there is no room below", () => {
    const place = placeFloating(rect(20, 740, 40, 40), { width: 200, height: 100 }, viewport, "bottom", "start")
    expect(place).toEqual({ top: 634, left: 20, side: "top" })
  })

  it("opens beside the anchor for the rail", () => {
    const place = placeFloating(rect(8, 100, 48, 48), { width: 80, height: 24 }, viewport, "right", "center")
    expect(place).toEqual({ top: 112, left: 62, side: "right" })
  })
})
