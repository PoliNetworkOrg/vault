import { type RefObject, useLayoutEffect } from "react"

export type Side = "bottom" | "top" | "right"
export type Align = "start" | "center" | "end"

const GAP = 6
const MARGIN = 8

/**
 * Where to put a floating layer next to its anchor, in viewport coordinates (`position: fixed`): on `side` when it
 * fits, else on the opposite side, and always kept inside the viewport. Pure, so it is unit-tested.
 */
export function placeFloating(
  anchor: { top: number; left: number; right: number; bottom: number; width: number; height: number },
  floating: { width: number; height: number },
  viewport: { width: number; height: number },
  side: Side,
  align: Align
): { top: number; left: number; side: Side } {
  const clamp = (value: number, max: number) => Math.max(MARGIN, Math.min(value, max - MARGIN))

  if (side === "right") {
    const left = anchor.right + GAP
    const fits = left + floating.width <= viewport.width - MARGIN
    const top = anchor.top + anchor.height / 2 - floating.height / 2
    return {
      left: fits ? left : clamp(anchor.left - GAP - floating.width, viewport.width - floating.width),
      top: clamp(top, viewport.height - floating.height),
      side: "right",
    }
  }

  const below = anchor.bottom + GAP
  const above = anchor.top - GAP - floating.height
  const fitsBelow = below + floating.height <= viewport.height - MARGIN
  const fitsAbove = above >= MARGIN
  const useTop = side === "top" ? fitsAbove || !fitsBelow : !fitsBelow && fitsAbove
  const left =
    align === "start"
      ? anchor.left
      : align === "end"
        ? anchor.right - floating.width
        : anchor.left + anchor.width / 2 - floating.width / 2
  return {
    top: useTop ? Math.max(MARGIN, above) : below,
    left: clamp(left, viewport.width - floating.width),
    side: useTop ? "top" : "bottom",
  }
}

/**
 * Keeps a fixed-position layer next to its anchor while it is open, following scrolling and resizing. Positions are
 * written to the element's style (CSSOM, allowed by the Content Security Policy), not through React state.
 */
export function useAnchoredPosition(
  anchor: RefObject<HTMLElement | null>,
  floating: RefObject<HTMLElement | null>,
  open: boolean,
  side: Side = "bottom",
  align: Align = "start"
): void {
  useLayoutEffect(() => {
    if (!open) return
    const update = () => {
      const target = anchor.current
      const layer = floating.current
      if (!target || !layer) return
      const rect = layer.getBoundingClientRect()
      const place = placeFloating(
        target.getBoundingClientRect(),
        { width: rect.width, height: rect.height },
        { width: window.innerWidth, height: window.innerHeight },
        side,
        align
      )
      layer.style.top = `${place.top}px`
      layer.style.left = `${place.left}px`
      layer.dataset.side = place.side
    }
    update()
    window.addEventListener("resize", update)
    window.addEventListener("scroll", update, true)
    return () => {
      window.removeEventListener("resize", update)
      window.removeEventListener("scroll", update, true)
    }
  }, [anchor, floating, open, side, align])
}
