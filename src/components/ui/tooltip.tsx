import { useEffect, useRef, useState } from "react"
import { createPortal } from "react-dom"

import { type Side, useAnchoredPosition } from "./floating"

/** Hover delay before a tooltip shows; a neighbour shows at once for a moment after one closes. */
const DELAY = 100
const SIBLING_WINDOW = 300

interface Tip {
  text: string
  anchor: HTMLElement
  side: Side
}

/**
 * One tooltip for the whole app, shown for any element with `data-tooltip="…"` on mouse hover or keyboard focus,
 * never on touch. The text repeats the control's accessible name, so the tooltip itself is hidden from assistive
 * technology. `data-tooltip-side="right"` places it beside the anchor (the rail).
 */
export function TooltipHost() {
  const [tip, setTip] = useState<Tip | null>(null)
  const anchorRef = useRef<HTMLElement | null>(null)
  const layerRef = useRef<HTMLDivElement>(null)
  anchorRef.current = tip?.anchor ?? null
  useAnchoredPosition(anchorRef, layerRef, tip !== null, tip?.side ?? "bottom", "center")

  useEffect(() => {
    let timer: ReturnType<typeof setTimeout> | undefined
    let hiddenAt = 0
    let current: HTMLElement | null = null

    const show = (element: HTMLElement) => {
      const text = element.dataset.tooltip
      if (!text) return
      clearTimeout(timer)
      current = element
      const open = () => {
        if (current === element && element.isConnected) {
          setTip({ text, anchor: element, side: element.dataset.tooltipSide === "right" ? "right" : "bottom" })
        }
      }
      if (Date.now() - hiddenAt < SIBLING_WINDOW) open()
      else timer = setTimeout(open, DELAY)
    }
    const hide = () => {
      clearTimeout(timer)
      if (current) hiddenAt = Date.now()
      current = null
      setTip(null)
    }
    const tooltipOf = (target: EventTarget | null) =>
      target instanceof Element ? target.closest<HTMLElement>("[data-tooltip]") : null

    const onPointerOver = (event: PointerEvent) => {
      if (event.pointerType !== "mouse") return
      const element = tooltipOf(event.target)
      if (element && element !== current) show(element)
      else if (!element && current) hide()
    }
    const onFocusIn = (event: FocusEvent) => {
      const element = tooltipOf(event.target)
      if (element && element === event.target && element.matches(":focus-visible")) show(element)
    }
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape" && current) hide()
    }

    document.addEventListener("pointerover", onPointerOver)
    document.addEventListener("pointerdown", hide)
    document.addEventListener("focusin", onFocusIn)
    document.addEventListener("focusout", hide)
    document.addEventListener("keydown", onKeyDown)
    window.addEventListener("scroll", hide, true)
    return () => {
      clearTimeout(timer)
      document.removeEventListener("pointerover", onPointerOver)
      document.removeEventListener("pointerdown", hide)
      document.removeEventListener("focusin", onFocusIn)
      document.removeEventListener("focusout", hide)
      document.removeEventListener("keydown", onKeyDown)
      window.removeEventListener("scroll", hide, true)
    }
  }, [])

  if (!tip) return null
  return createPortal(
    <div
      ref={layerRef}
      aria-hidden
      className="pn-float-in pointer-events-none fixed top-0 left-0 z-50 max-w-64 rounded-pn-2 border bg-surface-raised px-2 py-1 text-[12px] font-medium text-fg shadow-float"
    >
      {tip.text}
    </div>,
    document.body
  )
}
