import { useNavigate } from "@tanstack/react-router"
import { type FormEvent, useState } from "react"

import { Button } from "@/components/ui/button"
import { Spinner } from "@/components/ui/spinner"
import { TextField } from "@/components/ui/text-field"
import { formText } from "@/lib/form"
import { WrongPasswordError, getEmail, signOut, unlock } from "@/lib/session"

import { AuthLayout, FormError, errorText } from "./auth-layout"

export function UnlockPage() {
  const navigate = useNavigate()
  const [pending, setPending] = useState(false)
  const [error, setError] = useState<string | null>(null)

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const password = formText(event.currentTarget, "password")
    setPending(true)
    setError(null)
    try {
      await unlock(password)
      await navigate({ to: "/vault", replace: true })
    } catch (caught) {
      if (!(caught instanceof WrongPasswordError)) console.error(caught)
      setError(
        caught instanceof WrongPasswordError ? "That's not the master password for this account." : errorText(caught)
      )
    } finally {
      setPending(false)
    }
  }

  return (
    <AuthLayout
      title="Vault locked"
      description={
        <>
          Signed in as <span className="font-medium text-fg">{getEmail()}</span>
        </>
      }
    >
      <form onSubmit={submit} className="flex flex-col gap-4">
        {/* Lets password managers match the saved credential. */}
        <input type="email" name="email" autoComplete="username" value={getEmail() ?? ""} readOnly hidden />
        <TextField
          label="Master password"
          name="password"
          type="password"
          autoComplete="current-password"
          required
          autoFocus
        />
        <FormError message={error} />
        <Button type="submit" variant="primary" disabled={pending} className="mt-2">
          {pending && <Spinner />}
          {pending ? "Unlocking…" : "Unlock"}
        </Button>
        <Button variant="ghost" onClick={signOut}>
          Sign out
        </Button>
      </form>
    </AuthLayout>
  )
}
