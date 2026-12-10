import { Check, Copy } from "lucide-react"
import { useEffect, useState } from "react"

import { type ClearDelay, copyToClipboard, formatClearDelay } from "@/lib/clipboard"
import { cn } from "@/lib/cn"

import { IconButton } from "./button"

function copiedMessage(delay: ClearDelay): string {
  return delay === null ? "Copied" : `Copied. Clipboard clears in ${formatClearDelay(delay)}.`
}

export function CopyButton({ value, label }: { value: string; label: string }) {
  // The message after a copy; null when there is nothing to say.
  const [message, setMessage] = useState<string | null>(null)

  useEffect(() => {
    if (!message) return
    const timeout = setTimeout(() => setMessage(null), 2500)
    return () => clearTimeout(timeout)
  }, [message])

  return (
    <span className="relative inline-flex">
      <IconButton
        label={message ?? label}
        onClick={() => {
          copyToClipboard(value).then(
            (delay) => setMessage(copiedMessage(delay)),
            (error: unknown) => console.error(error)
          )
        }}
      >
        {message ? <Check className="text-accent" /> : <Copy />}
      </IconButton>
      {/* Always rendered, so screen readers announce the message when it appears. */}
      <span
        role="status"
        className={cn(
          message
            ? "pointer-events-none absolute top-full right-0 z-10 mt-1 rounded-md bg-raised px-2 py-1 text-[12px] whitespace-nowrap text-fg-muted shadow-float"
            : "sr-only"
        )}
      >
        {message}
      </span>
    </span>
  )
}
