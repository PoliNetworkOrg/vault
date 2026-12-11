import { Eye, EyeOff } from "lucide-react"
import { type ComponentProps, type KeyboardEvent, type ReactNode, type Ref, useId, useState } from "react"

import { cn } from "@/lib/cn"

import { fieldControl, fieldLabel } from "./field"
import { FieldMessage, describedBy } from "./field-message"

export interface TextFieldProps extends ComponentProps<"input"> {
  label: string
  /** Hides the visible label (the accessible name stays), for a field whose context names it. */
  hideLabel?: boolean
  hint?: string | null
  error?: string | null
  /** For `type="password"`: an eye button inside the field shows and hides the value. */
  revealable?: boolean
  /** Says "Caps Lock is on" while it is, for master password fields. */
  capsLockHint?: boolean
  /** Icon buttons inside the field, at its right end (the password generator). */
  trailing?: ReactNode
  inputRef?: Ref<HTMLInputElement>
  inputClassName?: string
}

/**
 * A labelled text input. Errors set `aria-invalid`, draw the danger border and replace the hint under the field.
 */
export function TextField({
  label,
  hideLabel = false,
  hint,
  error,
  revealable = false,
  capsLockHint = false,
  trailing,
  inputRef,
  className,
  inputClassName,
  id,
  type = "text",
  onKeyDown,
  onKeyUp,
  onBlur,
  "aria-describedby": extraDescribedBy,
  ...props
}: TextFieldProps) {
  const generated = useId()
  const inputId = id ?? generated
  const [revealed, setRevealed] = useState(false)
  const [capsLock, setCapsLock] = useState(false)
  const canReveal = revealable && type === "password"
  const trailingCount = (canReveal ? 1 : 0) + (trailing ? 1 : 0)
  const checkCapsLock = (event: KeyboardEvent<HTMLInputElement>) => {
    if (capsLockHint && "getModifierState" in event) setCapsLock(event.getModifierState("CapsLock"))
  }

  return (
    <div className={cn("flex min-w-0 flex-col gap-1.5", className)}>
      <label htmlFor={inputId} className={cn(fieldLabel, hideLabel && "sr-only")}>
        {label}
      </label>
      <div className="relative">
        <input
          ref={inputRef}
          id={inputId}
          type={canReveal && revealed ? "text" : type}
          aria-invalid={error ? true : undefined}
          aria-describedby={
            [describedBy(inputId, error, hint), extraDescribedBy].filter(Boolean).join(" ") || undefined
          }
          onKeyDown={(event) => {
            checkCapsLock(event)
            onKeyDown?.(event)
          }}
          onKeyUp={(event) => {
            checkCapsLock(event)
            onKeyUp?.(event)
          }}
          onBlur={(event) => {
            setCapsLock(false)
            onBlur?.(event)
          }}
          className={cn(
            fieldControl,
            "h-10 pointer-coarse:h-11",
            trailingCount === 1 && "pr-11",
            trailingCount === 2 && "pr-20 pointer-coarse:pr-[5.5rem]",
            inputClassName
          )}
          {...props}
        />
        {trailingCount > 0 && (
          <div className="absolute inset-y-0 right-1 flex items-center gap-0.5 pointer-coarse:right-0 pointer-coarse:gap-0">
            {canReveal && (
              <button
                type="button"
                aria-label={revealed ? `Hide ${label.toLowerCase()}` : `Show ${label.toLowerCase()}`}
                aria-pressed={revealed}
                data-tooltip={revealed ? "Hide" : "Show"}
                aria-controls={inputId}
                onClick={() => setRevealed(!revealed)}
                className="inline-flex size-8 items-center justify-center rounded-pn-2 text-fg-muted transition-colors duration-[120ms] hover:bg-hover hover:text-fg pointer-coarse:size-11 [&_svg]:size-4"
              >
                {revealed ? <EyeOff aria-hidden /> : <Eye aria-hidden />}
              </button>
            )}
            {trailing}
          </div>
        )}
      </div>
      {capsLock && !error && (
        <p className="text-[13px] text-warning" aria-live="polite">
          Caps Lock is on.
        </p>
      )}
      <FieldMessage id={inputId} error={error} hint={hint} />
    </div>
  )
}
