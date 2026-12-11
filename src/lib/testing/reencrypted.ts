// Test helper (not part of the app): compares an item before and after it was encrypted again under another key.
import { expect } from "vite-plus/test"

import { decryptBytes } from "@/lib/crypto/enc-string"
import type { SymmetricKey } from "@/lib/crypto/symmetric-key"

const isEncString = (value: unknown): value is string =>
  typeof value === "string" && /^2\.[A-Za-z0-9+/=]+\|[A-Za-z0-9+/=]+\|[A-Za-z0-9+/=]+$/.test(value)

/**
 * Walks `before` and `after` side by side: every EncString in `before` must be a new EncString in `after` that opens
 * under `afterKey` to the same bytes `before` opens to under `beforeKey`; everything else must be equal. Paths for
 * which `skip` answers true aren't compared. Returns how many values were re-encrypted.
 */
export async function expectSameValues(
  before: unknown,
  beforeKey: SymmetricKey,
  after: unknown,
  afterKey: SymmetricKey,
  skip: (path: string) => boolean = () => false,
  path = "$"
): Promise<number> {
  if (skip(path)) return 0
  if (isEncString(before)) {
    expect(isEncString(after), path).toBe(true)
    expect(after, path).not.toBe(before)
    expect(Buffer.from(await decryptBytes(after as string, afterKey)), path).toEqual(
      Buffer.from(await decryptBytes(before, beforeKey))
    )
    return 1
  }
  if (Array.isArray(before)) {
    expect(Array.isArray(after), path).toBe(true)
    expect(after as unknown[], path).toHaveLength(before.length)
    let count = 0
    for (const [index, entry] of before.entries()) {
      count += await expectSameValues(
        entry,
        beforeKey,
        (after as unknown[])[index],
        afterKey,
        skip,
        `${path}[${index}]`
      )
    }
    return count
  }
  if (before !== null && typeof before === "object") {
    let count = 0
    for (const [key, value] of Object.entries(before)) {
      count += await expectSameValues(
        value,
        beforeKey,
        (after as Record<string, unknown>)[key],
        afterKey,
        skip,
        `${path}.${key}`
      )
    }
    return count
  }
  expect(after, path).toEqual(before)
  return 0
}
