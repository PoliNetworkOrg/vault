import { useNavigate } from "@tanstack/react-router"
import { type FormEvent, useEffect, useRef, useState } from "react"

import { Button } from "@/components/ui/button"
import { InlineAlert } from "@/components/ui/inline-alert"
import { Spinner } from "@/components/ui/spinner"
import { TextField } from "@/components/ui/text-field"
import { ApiError } from "@/lib/api/client"
import {
  type SsoAvailability,
  type TwoFactorInput,
  isSsoRequired,
  sendEmailLoginCode,
  ssoAvailability,
} from "@/lib/api/identity"
import { SSO_ONLY } from "@/lib/build-config"
import { errorMessage, messages } from "@/lib/errors"
import { formText } from "@/lib/form"
import { pendingInvite } from "@/lib/invite"
import { type SignInAttempt, beginSso, completeSignIn, startSignIn } from "@/lib/session"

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

/**
 * A build with `VITE_SSO_ONLY` has no master password sign-in at all (`src/lib/build-config.ts`): whatever the server
 * says, only single sign-on is offered, and the password form below is left out of the bundle.
 */
export function LoginPage() {
  return SSO_ONLY ? <SsoSignIn /> : <PasswordSignIn />
}

function PasswordSignIn() {
  const navigate = useNavigate()
  const [attempt, setAttempt] = useState<SignInAttempt | null>(null)
  const [providers, setProviders] = useState<number[]>([])

  const finish = () => navigate({ to: "/vault", replace: true })

  if (attempt && providers.length > 0) {
    return (
      <TwoFactorStep
        description={`Signed in as ${attempt.email}. One more step.`}
        providers={providers}
        verify={async (twoFactor) => (await completeSignIn(attempt, twoFactor)).status === "signed-in"}
        sendEmailCode={() => sendEmailLoginCode({ email: attempt.email, passwordHash: attempt.passwordHash })}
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
  const [ssoRequired, setSsoRequired] = useState(false)
  const passwordRef = useRef<HTMLInputElement>(null)
  const sso = useSsoAvailability()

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
      } else if (isSsoRequired(caught)) {
        setSsoRequired(true)
      } else {
        console.error(caught)
        setError(errorMessage(caught, "sign-in"))
      }
    } finally {
      setPending(false)
    }
  }

  if (!sso) {
    return (
      <AuthLayout title="Sign in" description="Your vault is decrypted in this browser.">
        <div className="flex justify-center py-4 text-fg-muted" aria-label="Loading">
          <Spinner />
        </div>
      </AuthLayout>
    )
  }

  if (sso.only || ssoRequired) return <SsoSignIn />

  return (
    <AuthLayout
      title="Sign in"
      description="Your vault is decrypted in this browser. The server never sees your master password."
    >
      <InviteNotice />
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
      {sso.enabled && <SsoButton variant="outline" />}
    </AuthLayout>
  )
}

/** An organization invitation opened while signed out is accepted after signing in (`src/lib/invite.ts`). */
function InviteNotice() {
  const [invite] = useState(pendingInvite)
  if (!invite) return null
  return (
    <InlineAlert tone="info">
      Sign in to accept the invitation to {invite.organizationName || "an organization"}.
    </InlineAlert>
  )
}

/** Single sign-on as the only way in: a build with `VITE_SSO_ONLY`, or a server that refuses password sign-in. */
function SsoSignIn() {
  return (
    <AuthLayout
      title="Sign in"
      description="Sign in with your organization account, then unlock your vault with your master password. The server never sees your master password."
    >
      <InviteNotice />
      <SsoButton variant="primary" />
    </AuthLayout>
  )
}

let availability: Promise<SsoAvailability> | null = null

/**
 * Whether the server offers single sign-on, and whether it refuses master password sign-in; asked once per page load.
 * Not in the query cache, which is cleared on sign-out while this page mounts. When the server can't be asked, the
 * password form is shown.
 */
function useSsoAvailability(): SsoAvailability | null {
  const [value, setValue] = useState<SsoAvailability | null>(null)
  useEffect(() => {
    let active = true
    availability ??= ssoAvailability().catch((error: unknown) => {
      console.error(error)
      availability = null
      return { enabled: false, only: false }
    })
    void availability.then((result) => active && setValue(result))
    return () => {
      active = false
    }
  }, [])
  return value
}

/** Leaves the page for the server's single sign-on; comes back at `/#/sso`. */
function SsoButton({ variant }: { variant: "primary" | "outline" }) {
  const [pending, setPending] = useState(false)
  const [error, setError] = useState<string | null>(null)

  async function start() {
    setPending(true)
    setError(null)
    try {
      await beginSso()
    } catch (caught) {
      console.error(caught)
      setError(errorMessage(caught, "sso"))
      setPending(false)
    }
  }

  return (
    <div className="flex flex-col gap-4">
      {error && <InlineAlert>{error}</InlineAlert>}
      <Button variant={variant} loading={pending} onClick={start}>
        {pending ? "Redirecting…" : "Sign in with single sign-on"}
      </Button>
    </div>
  )
}

/** The second step of a password or single sign-on sign-in. `verify` resolves false when the code was refused. */
export function TwoFactorStep({
  description,
  providers,
  verify,
  sendEmailCode,
  onBack,
  onDone,
}: {
  description: string
  providers: number[]
  verify: (twoFactor: TwoFactorInput) => Promise<boolean>
  sendEmailCode: () => Promise<void>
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
      if (await verify({ provider: provider!, token, remember: false })) onDone()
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
      await sendEmailCode()
      setEmailSent(true)
    } catch (caught) {
      console.error(caught)
      setError(errorMessage(caught, "send-code"))
    }
  }

  return (
    <AuthLayout title="Two-step login" description={description}>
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
