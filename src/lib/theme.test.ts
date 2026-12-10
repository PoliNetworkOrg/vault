import { describe, expect, it } from "vite-plus/test"

import { parseThemePreference, resolveTheme } from "@/lib/theme"

describe("theme preference", () => {
  it("reads light and dark, and anything else as following the system", () => {
    expect(parseThemePreference("light")).toBe("light")
    expect(parseThemePreference("dark")).toBe("dark")
    expect(parseThemePreference("system")).toBe("system")
    expect(parseThemePreference(null)).toBe("system")
    expect(parseThemePreference("purple")).toBe("system")
  })

  it("follows the system only when asked to", () => {
    expect(resolveTheme("system", true)).toBe("dark")
    expect(resolveTheme("system", false)).toBe("light")
    expect(resolveTheme("light", true)).toBe("light")
    expect(resolveTheme("dark", false)).toBe("dark")
  })
})
