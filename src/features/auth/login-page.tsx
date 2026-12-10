import { useNavigate } from "@tanstack/react-router"
import { type FormEvent, useState } from "react"

import { Button } from "@/components/ui/button"
import { Spinner } from "@/components/ui/spinner"
import { TextField } from "@/components/ui/text-field"
import { sendEmailLoginCode } from "@/lib/api/identity"
import { formText } from "@/lib/form"
import { type SignInAttempt, completeSignIn, startSignIn } from "@/lib/session"

import { AuthLayout, FormError, errorText } from "./auth-layout"

/** Second factors entered as a typed code, in the order they are offered. WebAuthn and Duo need their own flows. */
const codeProviders: Record<number, { name: string; hint: string; numeric: boolean }> = {
  0: { name: "Authenticator app", hint: "The 6-digit code from your authenticator app.", numeric: true },
  3: { name: "YubiKey", hint: "Insert your YubiKey and touch its button.", numeric: false },
  1: { name: "Email", hint: "The code we sent to your email address.", numeric: true },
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

function CredentialsStep({
  onTwoFactor,
  onDone,
}: {
  onTwoFactor: (attempt: SignInAttempt, providers: number[]) => void
  onDone: () => void
}) {
  const [pending, setPending] = useState(false)
  const [error, setError] = useState<string | null>(null)

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const form = event.currentTarget
    setPending(true)
    setError(null)
    try {
      const attempt = await startSignIn(formText(form, "email"), formText(form, "password"))
      const result = await completeSignIn(attempt)
      if (result.status === "two-factor") onTwoFactor(attempt, result.providers)
      else onDone()
    } catch (caught) {
      console.error(caught)
      setError(errorText(caught))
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
        <TextField label="Master password" name="password" type="password" autoComplete="current-password" required />
        <FormError message={error} />
        <Button type="submit" variant="primary" disabled={pending} className="mt-2">
          {pending && <Spinner />}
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
  const [error, setError] = useState<string | null>(null)
  const [emailSent, setEmailSent] = useState(false)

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
    setError(null)
    try {
      const result = await completeSignIn(attempt, { provider: provider!, token, remember: false })
      if (result.status === "signed-in") onDone()
      else setError("The code wasn't accepted. Try again.")
    } catch (caught) {
      console.error(caught)
      setError(errorText(caught))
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
      setError(errorText(caught))
    }
  }

  return (
    <AuthLayout title="Two-step login" description={details.hint}>
      <form onSubmit={submit} className="flex flex-col gap-4">
        <TextField
          key={provider}
          label={details.name}
          name="token"
          autoComplete="one-time-code"
          inputMode={details.numeric ? "numeric" : "text"}
          required
          autoFocus
        />
        {provider === 1 && (
          <Button variant="ghost" size="sm" onClick={sendEmail} className="self-start">
            {emailSent ? "Code sent. Send another" : "Send a code"}
          </Button>
        )}
        <FormError message={error} />
        <Button type="submit" variant="primary" disabled={pending} className="mt-2">
          {pending && <Spinner />}
          Continue
        </Button>
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1">
          <Button variant="ghost" size="sm" onClick={onBack}>
            Back
          </Button>
          {offered
            .filter((id) => id !== provider)
            .map((id) => (
              <Button key={id} variant="ghost" size="sm" onClick={() => setProvider(id)}>
                Use {codeProviders[id]!.name.toLowerCase()}
              </Button>
            ))}
        </div>
      </form>
    </AuthLayout>
  )
}
