import { Check, Copy } from "lucide-react"
import { useEffect, useState } from "react"

import { IconButton } from "./button"

export function CopyButton({ value, label }: { value: string; label: string }) {
  const [copied, setCopied] = useState(false)

  useEffect(() => {
    if (!copied) return
    const timeout = setTimeout(() => setCopied(false), 1500)
    return () => clearTimeout(timeout)
  }, [copied])

  return (
    <IconButton
      label={copied ? "Copied" : label}
      onClick={() => {
        navigator.clipboard.writeText(value).then(
          () => setCopied(true),
          (error: unknown) => console.error(error)
        )
      }}
    >
      {copied ? <Check className="text-accent" /> : <Copy />}
    </IconButton>
  )
}
