import { type ComponentProps, useId } from "react"

import { cn } from "@/lib/cn"

import { fieldControl, fieldLabel } from "./field"
import { FieldMessage, describedBy } from "./field-message"

interface TextAreaFieldProps extends ComponentProps<"textarea"> {
  label: string
  hideLabel?: boolean
  hint?: string | null
  error?: string | null
}

/** A labelled textarea that grows with its content (where the browser supports it) up to 12 lines, then scrolls. */
export function TextAreaField({ label, hideLabel, hint, error, className, id, ...props }: TextAreaFieldProps) {
  const generated = useId()
  const inputId = id ?? generated
  return (
    <div className={cn("flex min-w-0 flex-col gap-1.5", className)}>
      <label htmlFor={inputId} className={cn(fieldLabel, hideLabel && "sr-only")}>
        {label}
      </label>
      <textarea
        id={inputId}
        aria-invalid={error ? true : undefined}
        aria-describedby={describedBy(inputId, error, hint)}
        className={cn(fieldControl, "max-h-[calc(12lh+1rem)] min-h-24 py-2 [field-sizing:content]")}
        {...props}
      />
      <FieldMessage id={inputId} error={error} hint={hint} />
    </div>
  )
}
