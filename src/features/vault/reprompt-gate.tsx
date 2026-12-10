import { Lock } from "lucide-react"
import { type FormEvent, type ReactNode, useState } from "react"

import { Button } from "@/components/ui/button"
import { TextField } from "@/components/ui/text-field"
import { cn } from "@/lib/cn"
import { errorMessage, messages } from "@/lib/errors"
import { formText } from "@/lib/form"
import { verifyPassword } from "@/lib/session"

/** Checks a re-entered master password, for items with master password re-prompt. */
export function usePasswordCheck() {
  const [pending, setPending] = useState(false)
  const [error, setError] = useState<string | null>(null)

  async function check(password: string): Promise<boolean> {
    setPending(true)
    setError(null)
    try {
      if (await verifyPassword(password)) return true
      setError(messages.wrongPassword)
      return false
    } catch (caught) {
      console.error(caught)
      setError(errorMessage(caught, "unlock"))
      return false
    } finally {
      setPending(false)
    }
  }

  return { check, pending, error }
}

/**
 * The prompt that stands in for a protected item's values until the master password is entered again. It takes focus
 * only when the item was opened on purpose (a click or Enter), never while moving through the list with the arrows.
 */
export function RepromptPrompt({
  onUnlocked,
  autoFocus = false,
  message = "Enter your master password to see its values.",
  action = "Unlock item",
  className,
}: {
  onUnlocked: () => void
  autoFocus?: boolean
  message?: string
  action?: string
  className?: string
}) {
  const { check, pending, error } = usePasswordCheck()

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const form = event.currentTarget
    if (await check(formText(form, "password"))) onUnlocked()
    else form.querySelector<HTMLInputElement>("input[name=password]")?.select()
  }

  return (
    <form onSubmit={submit} className={cn("flex flex-col gap-4 rounded-pn-5 border bg-surface p-5", className)}>
      <div className="flex items-start gap-3">
        <span className="grid size-10 shrink-0 place-items-center rounded-pn-4 bg-muted text-fg-muted">
          <Lock aria-hidden className="size-5" />
        </span>
        <div className="flex flex-col gap-0.5">
          <h3 className="text-[15px] font-semibold">This item is protected</h3>
          <p className="text-[13px] text-fg-muted">{message}</p>
        </div>
      </div>
      <TextField
        label="Master password"
        name="password"
        type="password"
        autoComplete="current-password"
        required
        autoFocus={autoFocus}
        revealable
        capsLockHint
        data-gate-input
        error={error}
      />
      <Button type="submit" variant="primary" loading={pending} className="self-start">
        {pending ? "Checking…" : action}
      </Button>
    </form>
  )
}

/** Items with master password re-prompt open for editing only after the password again. */
export function RepromptGate({
  children,
  required = true,
  message,
  action,
  autoFocus,
  className,
}: {
  children: ReactNode
  /** False for items without re-prompt: the children show straight away. */
  required?: boolean
  message?: string
  action?: string
  autoFocus?: boolean
  className?: string
}) {
  const [confirmed, setConfirmed] = useState(false)
  if (confirmed || !required) return children
  return (
    <RepromptPrompt
      onUnlocked={() => setConfirmed(true)}
      message={message}
      action={action}
      autoFocus={autoFocus}
      className={className}
    />
  )
}
