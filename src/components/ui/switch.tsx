import { useId } from "react"

import { cn } from "@/lib/cn"

/** An on/off setting that applies at once: a `role="switch"` button with its label and an optional hint. */
export function Switch({
  label,
  hint,
  checked,
  onChange,
  disabled,
  className,
}: {
  label: string
  hint?: string
  checked: boolean
  onChange: (checked: boolean) => void
  disabled?: boolean
  className?: string
}) {
  const id = useId()
  return (
    <div className={cn("flex items-start justify-between gap-4", className)}>
      <div className="flex min-w-0 flex-col gap-0.5">
        <label htmlFor={id} className="text-sm font-medium">
          {label}
        </label>
        {hint && (
          <p id={`${id}-hint`} className="text-[13px] text-fg-muted">
            {hint}
          </p>
        )}
      </div>
      <button
        id={id}
        type="button"
        role="switch"
        aria-checked={checked}
        aria-describedby={hint ? `${id}-hint` : undefined}
        disabled={disabled}
        onClick={() => onChange(!checked)}
        className={cn(
          "relative mt-0.5 inline-flex h-6 w-10 shrink-0 items-center rounded-full border transition-colors duration-[120ms] ease-out disabled:opacity-50 before:absolute before:-inset-2.5 before:content-['']",
          checked ? "border-accent-solid bg-accent-solid" : "border-line-strong bg-muted"
        )}
      >
        <span
          aria-hidden
          className={cn(
            "absolute top-1/2 size-[18px] -translate-y-1/2 rounded-full bg-white shadow-[0_1px_2px_oklch(0_0_0/0.2)] transition-[left] duration-[120ms] ease-out",
            checked ? "left-[19px]" : "left-[2px]"
          )}
        />
      </button>
    </div>
  )
}
