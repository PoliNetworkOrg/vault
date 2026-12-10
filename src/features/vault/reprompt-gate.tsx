import { type FormEvent, type ReactNode, useState } from "react"

import { Button } from "@/components/ui/button"
import { Spinner } from "@/components/ui/spinner"
import { TextField } from "@/components/ui/text-field"
import { cn } from "@/lib/cn"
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
      setError("That's not your master password.")
      return false
    } catch (caught) {
      console.error(caught)
      setError("The password couldn't be checked. Try again.")
      return false
    } finally {
      setPending(false)
    }
  }

  return { check, pending, error }
}

/** Items with master password re-prompt show their secrets, or open for editing, only after the password again. */
export function RepromptGate({
  children,
  message = "This item is protected. Enter your master password to see it.",
  action = "Show item",
  required = true,
  className,
}: {
  children: ReactNode
  /** False for items without re-prompt: the children show straight away. */
  required?: boolean
  message?: string
  action?: string
  className?: string
}) {
  const [confirmed, setConfirmed] = useState(false)
  const { check, pending, error } = usePasswordCheck()

  if (confirmed || !required) return children

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (await check(formText(event.currentTarget, "password"))) setConfirmed(true)
  }

  return (
    <form onSubmit={submit} className={cn("flex flex-col gap-4 rounded-xl border bg-surface p-5", className)}>
      <p className="text-fg-muted">{message}</p>
      <TextField
        label="Master password"
        name="password"
        type="password"
        autoComplete="current-password"
        required
        autoFocus
        error={error}
      />
      <Button type="submit" variant="primary" disabled={pending} className="self-start">
        {pending && <Spinner />}
        {action}
      </Button>
    </form>
  )
}
