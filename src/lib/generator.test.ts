import { describe, expect, it } from "vite-plus/test"

import {
  AMBIGUOUS,
  PASSWORD_LENGTH,
  type PasswordOptions,
  characterSets,
  clampLength,
  defaultPasswordOptions,
  generatePassword,
  randomBelow,
} from "./generator"

/** A random source that returns the given values in order. */
function scripted(values: number[]) {
  let index = 0
  return (buffer: Uint32Array<ArrayBuffer>) => {
    if (index >= values.length) throw new Error("Out of scripted values")
    buffer[0] = values[index++]!
  }
}

describe("randomBelow", () => {
  it("rejects values from the uneven top of the range instead of wrapping them", () => {
    // 2^32 % 3 === 1, so 2^32 - 1 is the one value that would make 0 more likely; it is drawn again.
    expect(randomBelow(3, scripted([2 ** 32 - 1, 5]))).toBe(2)
    // 2^32 % 10 === 6: the top six values are rejected.
    expect(randomBelow(10, scripted([2 ** 32 - 6, 2 ** 32 - 1, 2 ** 32 - 7]))).toBe((2 ** 32 - 7) % 10)
  })

  it("takes the first value when it is in range", () => {
    expect(randomBelow(10, scripted([123]))).toBe(3)
    expect(randomBelow(1, scripted([2 ** 32 - 1]))).toBe(0)
  })

  it("refuses an empty or fractional range", () => {
    expect(() => randomBelow(0)).toThrow(RangeError)
    expect(() => randomBelow(2.5)).toThrow(RangeError)
  })

  it("is uniform (chi-squared over 60 000 draws)", () => {
    const buckets = 6
    const draws = 60_000
    const counts = Array.from({ length: buckets }, () => 0)
    for (let i = 0; i < draws; i++) counts[randomBelow(buckets)]!++
    const expected = draws / buckets
    const chiSquared = counts.reduce((sum, count) => sum + (count - expected) ** 2 / expected, 0)
    // 5 degrees of freedom: p ≈ 1.5e-7 above 40, so a correct generator practically never fails this.
    expect(chiSquared).toBeLessThan(40)
  })
})

describe("generatePassword", () => {
  const only = (patch: Partial<PasswordOptions>): PasswordOptions => ({
    ...defaultPasswordOptions,
    uppercase: false,
    lowercase: false,
    digits: false,
    symbols: false,
    ...patch,
  })

  it("defaults to 20 characters from all four sets", () => {
    const password = generatePassword(defaultPasswordOptions)
    expect(password).toHaveLength(20)
    for (const set of Object.values(characterSets)) {
      expect(password.split("").some((char) => set.includes(char))).toBe(true)
    }
  })

  it("has at least one character of every enabled set, every time", () => {
    for (let i = 0; i < 2000; i++) {
      const password = generatePassword({ ...defaultPasswordOptions, length: 12 })
      for (const set of Object.values(characterSets)) {
        expect(password.split("").some((char) => set.includes(char))).toBe(true)
      }
    }
  })

  it("uses only the enabled sets", () => {
    expect(generatePassword(only({ digits: true, length: 64 }))).toMatch(/^\d{64}$/)
    expect(generatePassword(only({ lowercase: true, symbols: true, length: 64 }))).toMatch(/^[a-z!@#$%^&*\-_=+?]{64}$/)
  })

  it("leaves out ambiguous characters when asked", () => {
    const options = { ...defaultPasswordOptions, length: 128, avoidAmbiguous: true }
    for (let i = 0; i < 200; i++) {
      expect(
        generatePassword(options)
          .split("")
          .some((char) => AMBIGUOUS.includes(char))
      ).toBe(false)
    }
  })

  it("keeps the length between 12 and 128", () => {
    expect(generatePassword({ ...defaultPasswordOptions, length: 4 })).toHaveLength(PASSWORD_LENGTH.min)
    expect(generatePassword({ ...defaultPasswordOptions, length: 1000 })).toHaveLength(PASSWORD_LENGTH.max)
    expect(clampLength(Number.NaN)).toBe(PASSWORD_LENGTH.default)
  })

  it("refuses options with no characters at all", () => {
    expect(() => generatePassword(only({}))).toThrow()
  })

  it("spreads characters evenly over positions and the alphabet", () => {
    // Digits only: each of the 10 digits should appear about equally at every position.
    const length = 12
    const samples = 20_000
    const counts = Array.from({ length }, () => Array.from({ length: 10 }, () => 0))
    for (let i = 0; i < samples; i++) {
      const password = generatePassword(only({ digits: true, length }))
      for (let position = 0; position < length; position++) counts[position]![Number(password[position])]!++
    }
    const expected = samples / 10
    for (const row of counts) {
      const chiSquared = row.reduce((sum, count) => sum + (count - expected) ** 2 / expected, 0)
      // 9 degrees of freedom: p ≈ 1e-7 above 50.
      expect(chiSquared).toBeLessThan(50)
    }
  })
})
