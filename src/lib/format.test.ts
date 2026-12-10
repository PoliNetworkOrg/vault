import { describe, expect, it } from "vite-plus/test"

import {
  characterRuns,
  formatAgo,
  formatCount,
  formatDateTime,
  formatTime,
  groupCardNumber,
  initialsOf,
} from "@/lib/format"

describe("formatDateTime", () => {
  it("writes en-GB dates with a 24-hour time", () => {
    expect(formatDateTime("2026-12-10T21:53:00Z", "UTC")).toBe("10 Dec 2026, 21:53")
    expect(formatDateTime("2026-01-05T08:04:00Z", "UTC")).toBe("5 Jan 2026, 08:04")
  })

  it("returns nothing for an invalid date", () => {
    expect(formatDateTime("not a date")).toBe("")
  })

  it("formats a time alone", () => {
    expect(formatTime(Date.UTC(2026, 11, 10, 21, 53), "UTC")).toBe("21:53")
  })
})

describe("formatAgo", () => {
  it("rounds to the largest unit", () => {
    const now = Date.UTC(2026, 11, 10, 12)
    expect(formatAgo(now - 5_000, now)).toBe("just now")
    expect(formatAgo(now - 2 * 60_000, now)).toBe("2 min ago")
    expect(formatAgo(now - 3 * 3_600_000, now)).toBe("3 h ago")
    expect(formatAgo(now - 2 * 86_400_000, now)).toBe("2 d ago")
  })
})

describe("formatCount", () => {
  it("counts items, narrowed or not", () => {
    expect(formatCount(1, 1)).toBe("1 item")
    expect(formatCount(47, 47)).toBe("47 items")
    expect(formatCount(19, 47)).toBe("19 of 47 items")
    expect(formatCount(0, 1)).toBe("0 of 1 item")
  })
})

describe("groupCardNumber", () => {
  it("groups digits in fours, and Amex numbers 4-6-5", () => {
    expect(groupCardNumber("4111111111111111")).toBe("4111 1111 1111 1111")
    expect(groupCardNumber("378282246310005")).toBe("3782 822463 10005")
    expect(groupCardNumber("4111 1111 1111 1111")).toBe("4111 1111 1111 1111")
  })

  it("leaves anything that isn't only digits alone", () => {
    expect(groupCardNumber("not-a-number")).toBe("not-a-number")
  })
})

describe("characterRuns", () => {
  it("splits a secret into letters, digits and symbols", () => {
    expect(characterRuns("S3cure-but!")).toEqual([
      { text: "S", kind: "letter" },
      { text: "3", kind: "digit" },
      { text: "cure", kind: "letter" },
      { text: "-", kind: "symbol" },
      { text: "but", kind: "letter" },
      { text: "!", kind: "symbol" },
    ])
    expect(characterRuns("a b")).toEqual([
      { text: "a", kind: "letter" },
      { text: " ", kind: "space" },
      { text: "b", kind: "letter" },
    ])
  })
})

describe("initialsOf", () => {
  it("takes two initials from the local part", () => {
    expect(initialsOf("mario.rossi@example.org")).toBe("MR")
    expect(initialsOf("tester@example.org")).toBe("T")
    expect(initialsOf(null)).toBe("?")
  })
})
