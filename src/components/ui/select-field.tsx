import { type ComponentProps, useId } from "react"

import { cn } from "@/lib/cn"

interface SelectFieldProps extends ComponentProps<"select"> {
  label: string
  hint?: string
}

/** A labelled native `<select>`, styled like `TextField`. */
export function SelectField({ label, hint, className, id, children, ...props }: SelectFieldProps) {
  const generated = useId()
  const selectId = id ?? generated
  return (
    <div className={cn("flex flex-col gap-1.5", className)}>
      <label htmlFor={selectId} className="text-[13px] font-medium text-fg">
        {label}
      </label>
      <select
        id={selectId}
        aria-describedby={hint ? `${selectId}-hint` : undefined}
        // 16px on touch screens, so iOS doesn't zoom into the field.
        className="h-10 rounded-lg border border-line-strong bg-surface px-3 text-base text-fg shell:text-sm"
        {...props}
      >
        {children}
      </select>
      {hint && (
        <p id={`${selectId}-hint`} className="text-[13px] text-fg-muted">
          {hint}
        </p>
      )}
    </div>
  )
}
