import { getRouteApi } from "@tanstack/react-router"
import { type FormEvent, useRef, useState } from "react"

import { Button } from "@/components/ui/button"
import { InlineAlert } from "@/components/ui/inline-alert"
import { TextField } from "@/components/ui/text-field"
import { errorMessage } from "@/lib/errors"
import { formText } from "@/lib/form"
import { WrongPasswordError, getEmail, signOut, unlock } from "@/lib/session"

import { AuthLayout, selectField } from "./auth-layout"

const route = getRouteApi("/lock")

export function UnlockPage() {
  const navigate = route.useNavigate()
  // The item and filter that were open when the vault locked: ids only.
  const resume = route.useSearch()
  const [pending, setPending] = useState(false)
  const [fieldError, setFieldError] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)
  const passwordRef = useRef<HTMLInputElement>(null)

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const password = formText(event.currentTarget, "password")
    setPending(true)
    setFieldError(null)
    setError(null)
    try {
      await unlock(password)
      await navigate({ to: "/vault", search: { item: resume.item, filter: resume.filter }, replace: true })
    } catch (caught) {
      if (caught instanceof WrongPasswordError) {
        setFieldError(errorMessage(caught, "unlock"))
        selectField(passwordRef.current)
      } else {
        console.error(caught)
        setError(errorMessage(caught, "unlock"))
      }
    } finally {
      setPending(false)
    }
  }

  return (
    <AuthLayout
      title="Vault locked"
      description={
        <>
          Signed in as <span className="font-medium break-all text-fg">{getEmail()}</span>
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
          revealable
          capsLockHint
          inputRef={passwordRef}
          error={fieldError}
        />
        {error && <InlineAlert>{error}</InlineAlert>}
        <Button type="submit" variant="primary" loading={pending} className="mt-2">
          {pending ? "Unlocking…" : "Unlock"}
        </Button>
        <Button variant="ghost" onClick={signOut}>
          Sign out
        </Button>
      </form>
    </AuthLayout>
  )
}
