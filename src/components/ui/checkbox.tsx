import { type ComponentProps, type ReactNode, useId } from "react"

import { cn } from "@/lib/cn"

interface CheckboxProps extends Omit<ComponentProps<"input">, "type"> {
  label: ReactNode
  hint?: string
}

export function Checkbox({ label, hint, className, id, ...props }: CheckboxProps) {
  const generated = useId()
  const inputId = id ?? generated
  return (
    <div className={cn("flex items-start gap-2.5", className)}>
      <input
        id={inputId}
        type="checkbox"
        aria-describedby={hint ? `${inputId}-hint` : undefined}
        className="mt-0.5 size-4 shrink-0 accent-[var(--pn-accent-solid)]"
        {...props}
      />
      <div className="flex flex-col gap-0.5">
        <label htmlFor={inputId} className="text-[13px] font-medium text-fg">
          {label}
        </label>
        {hint && (
          <p id={`${inputId}-hint`} className="text-[13px] text-fg-muted">
            {hint}
          </p>
        )}
      </div>
    </div>
  )
}
