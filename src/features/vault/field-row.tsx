import { Check, Copy, Eye, ExternalLink, Lock } from "lucide-react"
import { type ReactNode, useEffect, useId, useState } from "react"

import { IconButton } from "@/components/ui/button"
import { cn } from "@/lib/cn"
import { copyValue } from "@/lib/copy"
import { characterRuns } from "@/lib/format"

/** A fixed-length mask, so a hidden value never shows its length. */
export const MASK = "••••••••••••"

/** A titled card of field rows. The title only when the item has more than one group. */
export function FieldGroup({ title, children }: { title?: string; children: ReactNode }) {
  const id = useId()
  return (
    <section aria-labelledby={title ? id : undefined} className="flex flex-col gap-2">
      {title && (
        <h3 id={id} className="px-1 text-sm font-semibold">
          {title}
        </h3>
      )}
      <dl className="divide-y overflow-hidden rounded-pn-5 border bg-surface">{children}</dl>
    </section>
  )
}

/** A revealed secret with letters, digits and symbols told apart, so "l1O0" can be read out. */
export function SecretText({ value }: { value: string }) {
  return (
    <>
      {characterRuns(value).map((run, index) => (
        <span
          key={index}
          className={cn(run.kind === "digit" && "text-secret-digit", run.kind === "symbol" && "text-secret-symbol")}
        >
          {run.text}
        </span>
      ))}
    </>
  )
}

/** Swaps the copy icon for a check for a moment after a copy; the toast says the rest. */
export function useCopied(): [boolean, (value: string, label: string) => void] {
  const [copied, setCopied] = useState(false)
  useEffect(() => {
    if (!copied) return
    const timeout = setTimeout(() => setCopied(false), 1500)
    return () => clearTimeout(timeout)
  }, [copied])
  return [
    copied,
    (value, label) => {
      copyValue(value, label).then(setCopied, (error: unknown) => console.error(error))
    },
  ]
}

/** Hides a revealed value when the tab is hidden, so it isn't on screen when the user comes back. */
function useRevealed(): [boolean, (revealed: boolean) => void] {
  const [revealed, setRevealed] = useState(false)
  useEffect(() => {
    if (!revealed) return
    const onVisibility = () => {
      if (document.hidden) setRevealed(false)
    }
    document.addEventListener("visibilitychange", onVisibility)
    return () => document.removeEventListener("visibilitychange", onVisibility)
  }, [revealed])
  return [revealed, setRevealed]
}

const rowClass =
  "group/field flex min-h-14 items-center gap-1 py-2 pr-2 pl-4 transition-colors duration-[120ms] hover:bg-hover focus-within:bg-hover"
/** The copy icon fades in on hover and focus where there is a mouse; on touch screens it is always there. */
const hoverAction =
  "can-hover:opacity-0 can-hover:group-hover/field:opacity-100 can-hover:group-focus-within/field:opacity-100"
/** On touch screens the value's hit area grows to 44px tall (a transparent ::before), without moving the text. */
const valueButton =
  "relative -mx-1 -my-0.5 max-w-full cursor-pointer rounded-pn-1 px-1 py-0.5 text-left text-sm [overflow-wrap:anywhere] pointer-coarse:before:absolute pointer-coarse:before:inset-x-0 pointer-coarse:before:-inset-y-2.5"

export type FieldKind = "text" | "mono" | "secret" | "multiline" | "uri"

/**
 * One labelled value. Clicking the value copies it (it is a button named "Copy {label}"); the copy icon repeats that
 * for the pointer. Secrets start masked and have an always-visible Show toggle. Multi-line values (notes, addresses)
 * are plain selectable text with an explicit Copy button. Long values wrap; nothing is cut off.
 */
export function FieldRow({
  label,
  value,
  kind = "text",
  format,
  href,
  actions,
  name,
}: {
  label: string
  /** What the value is called in Copy and Show, and in the copy toast, when the label says more ("Password · …"). */
  name?: string
  value: string | null | undefined
  kind?: FieldKind
  /** More buttons after the row's own (Restore in the password history). */
  actions?: ReactNode
  /** How to show a revealed value (card numbers in groups of four); the copy is always the raw value. */
  format?: (value: string) => string
  /** For websites: a safe link to open, or null when the value isn't one. */
  href?: string | null
}) {
  const labelId = useId()
  const [revealed, setRevealed] = useRevealed()
  const [copied, copy] = useCopied()
  if (!value) return null

  const secret = kind === "secret"
  const hidden = secret && !revealed
  const shown = format ? format(value) : value
  const copyLabel = (name ?? label).toLowerCase()

  const copyIcon = (always: boolean) => (
    <IconButton
      label={`Copy ${copyLabel}`}
      onClick={() => copy(value, name ?? label)}
      // The value itself is the keyboard's copy button; this one is for the pointer, unless the value isn't a button.
      tabIndex={always ? undefined : -1}
      aria-hidden={always ? undefined : true}
      className={cn(!always && hoverAction)}
    >
      {copied ? <Check className="text-accent" /> : <Copy />}
    </IconButton>
  )

  return (
    <div className={rowClass}>
      <div className="flex min-w-0 flex-1 flex-col gap-0.5">
        <dt id={labelId} className="text-[12px] text-fg-muted">
          {label}
        </dt>
        <dd className="min-w-0">
          {kind === "multiline" ? (
            <p className="text-sm break-words whitespace-pre-wrap select-text">{value}</p>
          ) : (
            <button
              type="button"
              data-field-value
              aria-label={hidden ? `Copy ${copyLabel}` : `Copy ${copyLabel}: ${shown}`}
              onClick={() => copy(value, name ?? label)}
              className={cn(valueButton, (kind === "mono" || secret) && "font-mono", hidden && "tracking-[0.15em]")}
            >
              {hidden ? MASK : secret ? <SecretText value={shown} /> : shown}
            </button>
          )}
        </dd>
      </div>
      <div className="flex shrink-0 items-center gap-0.5 self-center">
        {secret && (
          <IconButton label={`Show ${copyLabel}`} pressed={revealed} onClick={() => setRevealed(!revealed)}>
            <Eye className={cn(revealed && "text-accent")} />
          </IconButton>
        )}
        {kind === "uri" && href && (
          <a
            href={href}
            target="_blank"
            rel="noopener noreferrer"
            aria-label={`Open ${shown} in a new tab`}
            data-tooltip="Open in a new tab"
            className="inline-flex size-10 shrink-0 items-center justify-center rounded-pn-3 text-fg-muted transition-colors duration-[120ms] hover:bg-hover hover:text-fg pointer-coarse:size-11"
          >
            <ExternalLink aria-hidden className="size-4" />
          </a>
        )}
        {copyIcon(kind === "multiline")}
        {actions}
      </div>
    </div>
  )
}

/** A value the organization doesn't let this member see: named, never shown, no actions. */
export function HiddenFieldRow({ label }: { label: string }) {
  return (
    <div className={cn(rowClass, "hover:bg-transparent")}>
      <div className="flex min-w-0 flex-1 flex-col gap-0.5">
        <dt className="text-[12px] text-fg-muted">{label}</dt>
        <dd className="flex items-center gap-1.5 text-sm text-fg-muted">
          <Lock aria-hidden className="size-3.5" /> Hidden by your organization
        </dd>
      </div>
    </div>
  )
}

/** A row whose value is drawn by its caller (the verification code), in the same frame as the others. */
export function CustomFieldRow({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className={rowClass}>
      <div className="flex min-w-0 flex-1 flex-col gap-0.5">
        <dt className="text-[12px] text-fg-muted">{label}</dt>
        <dd className="min-w-0">{children}</dd>
      </div>
    </div>
  )
}

export { rowClass, hoverAction, valueButton }
