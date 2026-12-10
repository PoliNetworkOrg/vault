import { useEffect, useState } from "react"

import { cn } from "@/lib/cn"
import { type StrengthLevel, estimateStrength, strengthLabels, strengthSegments } from "@/lib/strength"

const tones: Record<StrengthLevel, { fill: string; text: string }> = {
  weak: { fill: "bg-danger-solid", text: "text-danger" },
  fair: { fill: "bg-warning-solid", text: "text-warning" },
  good: { fill: "bg-success-solid", text: "text-success" },
  strong: { fill: "bg-success-solid", text: "text-success" },
}

/**
 * Four segments and a word under the password field. Estimated in the browser (zxcvbn-ts, loaded when the editor
 * opens), 300ms after typing stops; never colour alone, and hidden while the field is empty.
 */
export function StrengthMeter({ password, userInputs, id }: { password: string; userInputs: string[]; id?: string }) {
  const [level, setLevel] = useState<StrengthLevel | null>(null)
  const [estimating, setEstimating] = useState(false)
  const inputsKey = userInputs.join("\n")

  useEffect(() => {
    if (!password) {
      setLevel(null)
      return
    }
    let current = true
    setEstimating(true)
    const timeout = setTimeout(() => {
      estimateStrength(password, inputsKey.split("\n")).then(
        (next) => {
          if (!current) return
          setLevel(next)
          setEstimating(false)
        },
        (error: unknown) => {
          console.error(error)
          if (current) setEstimating(false)
        }
      )
    }, 300)
    return () => {
      current = false
      clearTimeout(timeout)
    }
  }, [password, inputsKey])

  if (!password) return null
  const filled = level ? strengthSegments[level] : 0
  const tone = level ? tones[level] : null

  return (
    <div id={id} className="flex items-center gap-3">
      <div aria-hidden className="flex flex-1 gap-1">
        {[1, 2, 3, 4].map((segment) => (
          <span
            key={segment}
            className={cn(
              "h-1 flex-1 rounded-full transition-colors duration-150",
              segment <= filled && tone ? tone.fill : "bg-muted"
            )}
          />
        ))}
      </div>
      <p aria-live="polite" className={cn("w-16 text-right text-[12px] font-medium", tone?.text ?? "text-fg-muted")}>
        <span className="sr-only">Password strength: </span>
        {level && !estimating ? strengthLabels[level] : estimating ? "Checking…" : ""}
      </p>
    </div>
  )
}
