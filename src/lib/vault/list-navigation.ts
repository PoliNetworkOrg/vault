/** How far PageUp and PageDown move through the item list. */
export const PAGE_STEP = 10

/**
 * The keyboard model of the item list: which row a key moves to, from the row at `index` (-1 when no row is active)
 * in a list of `count` rows. Returns null for keys the list doesn't handle. Movement stops at the ends; it doesn't
 * wrap, so holding ↓ never jumps back to the top.
 */
export function listKeyTarget(key: string, index: number, count: number): number | null {
  if (count === 0) return null
  const last = count - 1
  switch (key) {
    case "ArrowDown":
      return index < 0 ? 0 : Math.min(index + 1, last)
    case "ArrowUp":
      return index < 0 ? last : Math.max(index - 1, 0)
    case "Home":
      return 0
    case "End":
      return last
    case "PageDown":
      return index < 0 ? Math.min(PAGE_STEP - 1, last) : Math.min(index + PAGE_STEP, last)
    case "PageUp":
      return index < 0 ? 0 : Math.max(index - PAGE_STEP, 0)
    default:
      return null
  }
}

/**
 * The row the list's cursor sits on: the selected item if it is in the list, else the row the cursor was on (kept
 * by id across searches), else none.
 */
export function activeIndex(ids: readonly string[], selectedId: string | undefined, cursorId: string | null): number {
  if (selectedId) {
    const selected = ids.indexOf(selectedId)
    if (selected >= 0) return selected
  }
  return cursorId ? ids.indexOf(cursorId) : -1
}
