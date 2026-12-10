/** Fills the array with cryptographically secure random values. Swappable in tests. */
export type RandomSource = (values: Uint32Array<ArrayBuffer>) => void

const secureRandom: RandomSource = (values) => {
  crypto.getRandomValues(values)
}

const RANGE = 2 ** 32

/**
 * A uniformly random integer in [0, max), from 32-bit random values. Values from the top of the range that would
 * wrap around unevenly are thrown away and drawn again (rejection sampling), so there is no modulo bias.
 */
export function randomBelow(max: number, random: RandomSource = secureRandom): number {
  if (!Number.isInteger(max) || max < 1 || max > RANGE) throw new RangeError("max must be an integer in [1, 2^32]")
  const limit = RANGE - (RANGE % max)
  const buffer = new Uint32Array(1)
  for (;;) {
    random(buffer)
    const value = buffer[0]!
    if (value < limit) return value % max
  }
}

export const characterSets = {
  uppercase: "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
  lowercase: "abcdefghijklmnopqrstuvwxyz",
  digits: "0123456789",
  symbols: "!@#$%^&*-_=+?",
} as const

export type CharacterSet = keyof typeof characterSets

/** Characters easily mistaken for one another in some fonts: I and l, O and 0, 1. */
export const AMBIGUOUS = "IlO01"

export const PASSWORD_LENGTH = { min: 12, max: 128, default: 20 } as const

export interface PasswordOptions {
  length: number
  uppercase: boolean
  lowercase: boolean
  digits: boolean
  symbols: boolean
  avoidAmbiguous: boolean
}

export const defaultPasswordOptions: PasswordOptions = {
  length: PASSWORD_LENGTH.default,
  uppercase: true,
  lowercase: true,
  digits: true,
  symbols: true,
  avoidAmbiguous: false,
}

export function clampLength(length: number): number {
  if (!Number.isFinite(length)) return PASSWORD_LENGTH.default
  return Math.min(PASSWORD_LENGTH.max, Math.max(PASSWORD_LENGTH.min, Math.round(length)))
}

/** The character sets the options enable, with ambiguous characters removed if asked. */
export function enabledSets(options: PasswordOptions): string[] {
  return (Object.keys(characterSets) as CharacterSet[])
    .filter((set) => options[set])
    .map((set) =>
      options.avoidAmbiguous
        ? characterSets[set]
            .split("")
            .filter((char) => !AMBIGUOUS.includes(char))
            .join("")
        : characterSets[set]
    )
}

/**
 * A random password with at least one character from every enabled set: one is drawn from each set, the rest from
 * all of them together, then the order is shuffled (Fisher–Yates) so the guaranteed characters aren't at the start.
 */
export function generatePassword(options: PasswordOptions, random: RandomSource = secureRandom): string {
  const sets = enabledSets(options)
  if (sets.length === 0) throw new Error("Pick at least one kind of character")
  const length = clampLength(options.length)
  const all = sets.join("")

  const chars = sets.map((set) => set[randomBelow(set.length, random)]!)
  while (chars.length < length) chars.push(all[randomBelow(all.length, random)]!)

  for (let i = chars.length - 1; i > 0; i--) {
    const j = randomBelow(i + 1, random)
    ;[chars[i], chars[j]] = [chars[j]!, chars[i]!]
  }
  return chars.join("")
}
