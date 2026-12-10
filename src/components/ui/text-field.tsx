import { type ComponentProps, useId } from "react"

import { cn } from "@/lib/cn"

interface TextFieldProps extends ComponentProps<"input"> {
  label: string
  hint?: string
  error?: string | null
}

export function TextField({ label, hint, error, className, id, ...props }: TextFieldProps) {
  const generated = useId()
  const inputId = id ?? generated
  const describedBy = error ? `${inputId}-error` : hint ? `${inputId}-hint` : undefined
  return (
    <div className={cn("flex flex-col gap-1.5", className)}>
      <label htmlFor={inputId} className="text-[13px] font-medium text-fg">
        {label}
      </label>
      <input
        id={inputId}
        aria-invalid={error ? true : undefined}
        aria-describedby={describedBy}
        // 16px on touch screens, so iOS doesn't zoom into the field.
        className="h-10 rounded-lg border border-line-strong bg-surface px-3 text-base text-fg placeholder:text-fg-subtle aria-invalid:border-danger-solid shell:text-sm"
        {...props}
      />
      {error ? (
        <p id={`${inputId}-error`} className="text-[13px] text-danger">
          {error}
        </p>
      ) : hint ? (
        <p id={`${inputId}-hint`} className="text-[13px] text-fg-muted">
          {hint}
        </p>
      ) : null}
    </div>
  )
}
