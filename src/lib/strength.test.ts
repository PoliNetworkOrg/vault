import { describe, expect, it } from "vite-plus/test"

import { estimateStrength, levelFromScore, strengthSegments } from "@/lib/strength"

describe("levelFromScore", () => {
  it("maps zxcvbn's five scores onto four levels", () => {
    expect([0, 1, 2, 3, 4].map(levelFromScore)).toEqual(["weak", "weak", "fair", "good", "strong"])
  })

  it("fills one to four segments", () => {
    expect(Object.values(strengthSegments)).toEqual([1, 2, 3, 4])
  })
})

describe("estimateStrength", () => {
  it("rates common and short passwords weak", async () => {
    expect(await estimateStrength("password")).toBe("weak")
    expect(await estimateStrength("123456")).toBe("weak")
  })

  it("rates a long random password strong", async () => {
    expect(await estimateStrength("u7#Lq9!vT2@xWm4$Kp")).toBe("strong")
  })

  it("counts the item's own words against the password", async () => {
    const alone = await estimateStrength("polinetwork2026")
    const withInputs = await estimateStrength("polinetwork2026", ["PoliNetwork", "polinetwork.org"])
    expect(strengthSegments[withInputs]).toBeLessThanOrEqual(strengthSegments[alone])
    expect(withInputs).toBe("weak")
  })
})
