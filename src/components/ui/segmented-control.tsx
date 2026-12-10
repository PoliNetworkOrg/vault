import { useRef } from "react"

import { cn } from "@/lib/cn"

/**
 * One choice among a few short options, shown side by side: a radio group with roving focus (arrow keys move the
 * choice, Tab leaves the group).
 */
export function SegmentedControl<T extends string>({
  label,
  options,
  value,
  onChange,
  className,
}: {
  label: string
  options: readonly { value: T; label: string }[]
  value: T
  onChange: (value: T) => void
  className?: string
}) {
  const groupRef = useRef<HTMLDivElement>(null)
  const index = options.findIndex((option) => option.value === value)

  const move = (next: number) => {
    const option = options[(next + options.length) % options.length]
    if (!option) return
    onChange(option.value)
    requestAnimationFrame(() =>
      groupRef.current?.querySelector<HTMLElement>(`[data-value="${CSS.escape(option.value)}"]`)?.focus()
    )
  }

  return (
    <div
      ref={groupRef}
      role="radiogroup"
      aria-label={label}
      className={cn("inline-flex h-10 shrink-0 rounded-pn-3 border border-line-strong bg-sunken p-0.5", className)}
      onKeyDown={(event) => {
        if (event.key === "ArrowRight" || event.key === "ArrowDown") move(index + 1)
        else if (event.key === "ArrowLeft" || event.key === "ArrowUp") move(index - 1)
        else return
        event.preventDefault()
      }}
    >
      {options.map((option) => {
        const checked = option.value === value
        return (
          <button
            key={option.value}
            type="button"
            role="radio"
            aria-checked={checked}
            data-value={option.value}
            tabIndex={checked ? 0 : -1}
            onClick={() => onChange(option.value)}
            className={cn(
              "min-w-16 rounded-[6px] px-3 text-[13px] font-medium transition-colors duration-[120ms] ease-out pointer-coarse:min-h-10",
              checked ? "border border-line bg-surface text-fg" : "text-fg-muted hover:bg-hover hover:text-fg"
            )}
          >
            {option.label}
          </button>
        )
      })}
    </div>
  )
}
