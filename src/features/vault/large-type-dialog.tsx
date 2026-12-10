import { useEffect } from "react"

import { Button } from "@/components/ui/button"
import { Dialog, DialogActions } from "@/components/ui/dialog"
import { cn } from "@/lib/cn"
import { characterRuns } from "@/lib/format"

/**
 * A secret one character per cell, large, with each character's position under it: for typing a password into
 * another device. Closes when the tab is hidden; locking unmounts it with the rest of the vault.
 */
export function LargeTypeDialog({
  open,
  onClose,
  title,
  value,
}: {
  open: boolean
  onClose: () => void
  title: string
  value: string
}) {
  useEffect(() => {
    if (!open) return
    const onVisibility = () => {
      if (document.hidden) onClose()
    }
    document.addEventListener("visibilitychange", onVisibility)
    return () => document.removeEventListener("visibilitychange", onVisibility)
  }, [open, onClose])

  // One cell per user-perceived character, so an emoji or an accented letter isn't split across cells.
  const segmenter = new Intl.Segmenter(undefined, { granularity: "grapheme" })
  const characters = characterRuns(value).flatMap((run) =>
    Array.from(segmenter.segment(run.text), ({ segment }) => ({ character: segment, kind: run.kind }))
  )

  return (
    <Dialog open={open} onClose={onClose} title={title} size="lg">
      <ol aria-label={`${characters.length} characters`} className="flex flex-wrap gap-1.5">
        {characters.map(({ character, kind }, index) => (
          <li
            key={index}
            className="flex h-[76px] w-12 flex-col items-center justify-center gap-1 rounded-pn-3 border bg-surface"
          >
            <span
              className={cn(
                "font-mono text-[40px] leading-none font-medium",
                kind === "digit" && "text-secret-digit",
                kind === "symbol" && "text-secret-symbol"
              )}
            >
              {kind === "space" ? "␣" : character}
            </span>
            <span aria-hidden className="text-[12px] text-fg-muted tabular-nums">
              {index + 1}
            </span>
          </li>
        ))}
      </ol>
      <DialogActions>
        <Button autoFocus onClick={onClose}>
          Close
        </Button>
      </DialogActions>
    </Dialog>
  )
}
