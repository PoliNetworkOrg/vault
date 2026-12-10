import { useSyncExternalStore } from "react"

/** Whether a media query matches now, following changes (the window resized past a breakpoint). */
export function useMediaQuery(query: string): boolean {
  return useSyncExternalStore(
    (listener) => {
      const media = window.matchMedia(query)
      media.addEventListener("change", listener)
      return () => media.removeEventListener("change", listener)
    },
    () => window.matchMedia(query).matches
  )
}

/** From 760px the list and the item sit side by side (the `shell:` breakpoint). */
export const SIDE_BY_SIDE = "(min-width: 47.5rem)"
