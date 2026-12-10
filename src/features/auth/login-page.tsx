import { useNavigate } from "@tanstack/react-router"
import { type FormEvent, useRef, useState } from "react"

import { Button } from "@/components/ui/button"
import { InlineAlert } from "@/components/ui/inline-alert"
import { TextField } from "@/components/ui/text-field"
import { ApiError } from "@/lib/api/client"
import { sendEmailLoginCode } from "@/lib/api/identity"
import { errorMessage, messages } from "@/lib/errors"
import { formText } from "@/lib/form"
import { type SignInAttempt, completeSignIn, startSignIn } from "@/lib/session"

import { AuthLayout, selectField } from "./auth-layout"

/** Second factors entered as a typed code, in the order they are offered. WebAuthn and Duo need their own flows. */
const codeProviders: Record<number, { name: string; label: string; hint: string; numeric: boolean }> = {
  0: {
    name: "Authenticator app",
    label: "Verification code",
    hint: "The 6-digit code from your authenticator app.",
    numeric: true,
  },
  3: { name: "YubiKey", label: "YubiKey code", hint: "Insert your YubiKey and touch its button.", numeric: false },
  1: { name: "Email", label: "Verification code", hint: "The code we sent to your email address.", numeric: true },
}

export function LoginPage() {
  const navigate = useNavigate()
  const [attempt, setAttempt] = useState<SignInAttempt | null>(null)
  const [providers, setProviders] = useState<number[]>([])

  const finish = () => navigate({ to: "/vault", replace: true })

  if (attempt && providers.length > 0) {
    return (
      <TwoFactorStep
        attempt={attempt}
        providers={providers}
        onBack={() => {
          setAttempt(null)
          setProviders([])
        }}
        onDone={finish}
      />
    )
  }

  return (
    <CredentialsStep
      onTwoFactor={(nextAttempt, nextProviders) => {
        setAttempt(nextAttempt)
        setProviders(nextProviders)
      }}
      onDone={finish}
    />
  )
}

/** A wrong password or code is a mistake to fix in the field; anything else is shown above the button. */
function isWrongCredentials(error: unknown): boolean {
  return error instanceof ApiError && errorMessage(error, "sign-in") === messages.wrongCredentials
}

function CredentialsStep({
  onTwoFactor,
  onDone,
}: {
  onTwoFactor: (attempt: SignInAttempt, providers: number[]) => void
  onDone: () => void
}) {
  const [pending, setPending] = useState(false)
  const [fieldError, setFieldError] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)
  const passwordRef = useRef<HTMLInputElement>(null)

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const form = event.currentTarget
    setPending(true)
    setFieldError(null)
    setError(null)
    try {
      const attempt = await startSignIn(formText(form, "email"), formText(form, "password"))
      const result = await completeSignIn(attempt)
      if (result.status === "two-factor") onTwoFactor(attempt, result.providers)
      else onDone()
    } catch (caught) {
      if (isWrongCredentials(caught)) {
        setFieldError(messages.wrongCredentials)
        selectField(passwordRef.current)
      } else {
        console.error(caught)
        setError(errorMessage(caught, "sign-in"))
      }
    } finally {
      setPending(false)
    }
  }

  return (
    <AuthLayout
      title="Sign in"
      description="Your vault is decrypted in this browser. The server never sees your master password."
    >
      <form onSubmit={submit} className="flex flex-col gap-4">
        <TextField label="Email" name="email" type="email" autoComplete="username" required autoFocus />
        <TextField
          label="Master password"
          name="password"
          type="password"
          autoComplete="current-password"
          required
          revealable
          capsLockHint
          inputRef={passwordRef}
          error={fieldError}
        />
        {error && <InlineAlert>{error}</InlineAlert>}
        <Button type="submit" variant="primary" loading={pending} className="mt-2">
          {pending ? "Signing in…" : "Sign in"}
        </Button>
      </form>
    </AuthLayout>
  )
}

function TwoFactorStep({
  attempt,
  providers,
  onBack,
  onDone,
}: {
  attempt: SignInAttempt
  providers: number[]
  onBack: () => void
  onDone: () => void
}) {
  const offered = Object.keys(codeProviders)
    .map(Number)
    .filter((id) => providers.includes(id))
  const [provider, setProvider] = useState(offered[0])
  const [pending, setPending] = useState(false)
  const [fieldError, setFieldError] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [emailSent, setEmailSent] = useState(false)
  const tokenRef = useRef<HTMLInputElement>(null)

  if (provider === undefined) {
    return (
      <AuthLayout
        title="Two-step login"
        description="This account's second factor isn't supported here yet. Add an authenticator app, email or YubiKey to your account to sign in with this client."
      >
        <Button onClick={onBack}>Back</Button>
      </AuthLayout>
    )
  }

  const details = codeProviders[provider]!

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const token = formText(event.currentTarget, "token").replace(/\s/g, "")
    setPending(true)
    setFieldError(null)
    setError(null)
    try {
      const result = await completeSignIn(attempt, { provider: provider!, token, remember: false })
      if (result.status === "signed-in") onDone()
      else {
        setFieldError(messages.wrongCode)
        selectField(tokenRef.current)
      }
    } catch (caught) {
      const message = errorMessage(caught, "two-factor")
      if (message === messages.wrongCode) {
        setFieldError(message)
        selectField(tokenRef.current)
      } else {
        console.error(caught)
        setError(message)
      }
    } finally {
      setPending(false)
    }
  }

  async function sendEmail() {
    setError(null)
    try {
      await sendEmailLoginCode(attempt.email, attempt.passwordHash)
      setEmailSent(true)
    } catch (caught) {
      console.error(caught)
      setError(errorMessage(caught, "send-code"))
    }
  }

  return (
    <AuthLayout title="Two-step login" description={`Signed in as ${attempt.email}. One more step.`}>
      <form onSubmit={submit} className="flex flex-col gap-4">
        <TextField
          key={provider}
          label={details.label}
          hint={details.hint}
          name="token"
          autoComplete="one-time-code"
          inputMode={details.numeric ? "numeric" : "text"}
          required
          autoFocus
          inputRef={tokenRef}
          error={fieldError}
          inputClassName="font-mono tracking-wider"
        />
        {provider === 1 && (
          <Button variant="outline" size="sm" onClick={sendEmail} className="self-start">
            {emailSent ? "Send another code" : "Send a code"}
          </Button>
        )}
        {error && <InlineAlert>{error}</InlineAlert>}
        <Button type="submit" variant="primary" loading={pending} className="mt-2">
          {pending ? "Checking…" : "Continue"}
        </Button>
        <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
          <Button variant="ghost" size="sm" onClick={onBack}>
            Back
          </Button>
          {offered
            .filter((id) => id !== provider)
            .map((id) => (
              <Button
                key={id}
                variant="ghost"
                size="sm"
                onClick={() => {
                  setProvider(id)
                  setFieldError(null)
                  setError(null)
                }}
              >
                Use {codeProviders[id]!.name.toLowerCase()}
              </Button>
            ))}
        </div>
      </form>
    </AuthLayout>
  )
}
