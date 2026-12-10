import { ChevronDown } from "lucide-react"
import { type ComponentProps, useId } from "react"

import { cn } from "@/lib/cn"

import { fieldControl, fieldLabel } from "./field"
import { FieldMessage, describedBy } from "./field-message"

interface SelectFieldProps extends ComponentProps<"select"> {
  label: string
  hideLabel?: boolean
  hint?: string | null
  error?: string | null
}

/** A labelled native `<select>`, styled like `TextField`. */
export function SelectField({ label, hideLabel, hint, error, className, id, children, ...props }: SelectFieldProps) {
  const generated = useId()
  const selectId = id ?? generated
  return (
    <div className={cn("flex min-w-0 flex-col gap-1.5", className)}>
      <label htmlFor={selectId} className={cn(fieldLabel, hideLabel && "sr-only")}>
        {label}
      </label>
      <div className="relative">
        <select
          id={selectId}
          aria-invalid={error ? true : undefined}
          aria-describedby={describedBy(selectId, error, hint)}
          className={cn(fieldControl, "h-10 appearance-none pr-9 pointer-coarse:h-11")}
          {...props}
        >
          {children}
        </select>
        <ChevronDown
          aria-hidden
          className="pointer-events-none absolute top-1/2 right-3 size-4 -translate-y-1/2 text-fg-muted"
        />
      </div>
      <FieldMessage id={selectId} error={error} hint={hint} />
    </div>
  )
}
