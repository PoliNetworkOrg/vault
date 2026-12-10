import { CircleAlert } from "lucide-react"

import { fieldHint } from "./field"

/** The line under a field: its error (with an icon, announced) or its hint. */
export function FieldMessage({ id, error, hint }: { id: string; error?: string | null; hint?: string | null }) {
  if (error) {
    return (
      <p id={`${id}-error`} role="alert" className="flex items-start gap-1.5 text-[13px] text-danger">
        <CircleAlert aria-hidden className="mt-0.5 size-3.5 shrink-0" />
        {error}
      </p>
    )
  }
  if (!hint) return null
  return (
    <p id={`${id}-hint`} className={fieldHint}>
      {hint}
    </p>
  )
}

export function describedBy(id: string, error?: string | null, hint?: string | null): string | undefined {
  return error ? `${id}-error` : hint ? `${id}-hint` : undefined
}
