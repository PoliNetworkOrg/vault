import { Navigate, useNavigate } from "@tanstack/react-router"
import { type FormEvent, useEffect, useRef, useState } from "react"

import { Button } from "@/components/ui/button"
import { InlineAlert } from "@/components/ui/inline-alert"
import { Spinner } from "@/components/ui/spinner"
import { TextField } from "@/components/ui/text-field"
import { sendEmailLoginCode } from "@/lib/api/identity"
import type { MasterPasswordPolicy } from "@/lib/api/types"
import { errorMessage } from "@/lib/errors"
import { formText } from "@/lib/form"
import { clearInvite, pendingInvite } from "@/lib/invite"
import {
  type NewSsoAccount,
  type SsoAttempt,
  type SsoSignInResult,
  completeSsoSignIn,
  setSsoMasterPassword,
  startSsoSignIn,
} from "@/lib/session"
import { takeSsoCallback } from "@/lib/sso"
import { loadStrengthEstimator } from "@/lib/strength"

import { AuthLayout, selectField } from "./auth-layout"
import { TwoFactorStep } from "./login-page"

type Run = { attempt: SsoAttempt; result: SsoSignInResult }

let current: Promise<Run> | null = null

/**
 * The exchange for the callback captured at startup, started once: React may render this page twice in development,
 * and the code can be redeemed only once.
 */
function runCallback(): Promise<Run> | null {
  const callback = takeSsoCallback()
  if (callback) {
    current = startSsoSignIn(callback).then(async (attempt) => ({ attempt, result: await completeSsoSignIn(attempt) }))
  }
  return current
}

type Step =
  | { kind: "working" }
  | { kind: "two-factor"; attempt: SsoAttempt; providers: number[] }
  | { kind: "set-password"; account: NewSsoAccount }
  | { kind: "error"; message: string }

function stepFor(attempt: SsoAttempt, result: SsoSignInResult): Step {
  if (result.status === "two-factor") return { kind: "two-factor", attempt, providers: result.providers }
  if (result.status === "needs-password") return { kind: "set-password", account: result.account }
  // Signed in and locked: the route guard moves the page to the lock screen.
  return { kind: "working" }
}

export function SsoPage() {
  const navigate = useNavigate()
  const [run] = useState(runCallback)
  const [step, setStep] = useState<Step>({ kind: "working" })

  useEffect(() => {
    if (!run) return
    let active = true
    run.then(
      ({ attempt, result }) => {
        if (current === run) current = null
        if (active) setStep(stepFor(attempt, result))
      },
      (error: unknown) => {
        if (current === run) current = null
        console.error(error)
        if (active) setStep({ kind: "error", message: errorMessage(error, "sso") })
      }
    )
    return () => {
      active = false
    }
  }, [run])

  if (!run) return <Navigate to="/login" replace />

  const backToSignIn = () => navigate({ to: "/login", replace: true })

  if (step.kind === "two-factor") {
    const { attempt } = step
    return (
      <TwoFactorStep
        description="Signed in with single sign-on. One more step."
        providers={step.providers}
        verify={async (twoFactor) => {
          const result = await completeSsoSignIn(attempt, twoFactor)
          if (result.status === "two-factor") return false
          setStep(stepFor(attempt, result))
          return true
        }}
        sendEmailCode={() => sendEmailLoginCode(null)}
        onBack={backToSignIn}
        onDone={() => {}}
      />
    )
  }

  if (step.kind === "set-password") return <SetPasswordStep account={step.account} onCancel={backToSignIn} />

  if (step.kind === "error") {
    return (
      <AuthLayout title="Sign in" description="Single sign-on didn't complete.">
        <div className="flex flex-col gap-4">
          <InlineAlert>{step.message}</InlineAlert>
          <Button variant="primary" onClick={backToSignIn}>
            Back to sign in
          </Button>
        </div>
      </AuthLayout>
    )
  }

  return (
    <AuthLayout title="Sign in" description="Finishing single sign-on…">
      <div className="flex justify-center py-4 text-fg-muted" aria-label="Signing in">
        <Spinner />
      </div>
    </AuthLayout>
  )
}

/** Bitwarden's minimum for a master password; an organization's policy can raise it. */
const MIN_LENGTH = 12

/** What the password lacks under the organization's policy, as a sentence, or null. */
async function policyProblem(password: string, email: string, policy: MasterPasswordPolicy | null) {
  const minLength = Math.max(MIN_LENGTH, policy?.minLength ?? 0)
  if (password.length < minLength) return `Use at least ${minLength} characters.`
  if (policy?.requireLower && !/[a-z]/.test(password)) return "Your organization requires a lowercase letter."
  if (policy?.requireUpper && !/[A-Z]/.test(password)) return "Your organization requires an uppercase letter."
  if (policy?.requireNumbers && !/\d/.test(password)) return "Your organization requires a number."
  if (policy?.requireSpecial && !/[!@#$%^&*]/.test(password)) {
    return "Your organization requires one of these characters: ! @ # $ % ^ & *"
  }
  if (policy?.minComplexity) {
    const estimate = await loadStrengthEstimator()
    if (estimate(password, [email, ...email.split(/[@.]/)]) < policy.minComplexity) {
      return "Your organization requires a stronger password. Add words or characters."
    }
  }
  return null
}

function SetPasswordStep({ account, onCancel }: { account: NewSsoAccount; onCancel: () => void }) {
  const [pending, setPending] = useState(false)
  const [passwordError, setPasswordError] = useState<string | null>(null)
  const [confirmError, setConfirmError] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)
  const passwordRef = useRef<HTMLInputElement>(null)
  const confirmRef = useRef<HTMLInputElement>(null)
  const minLength = Math.max(MIN_LENGTH, account.policy?.minLength ?? 0)

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const form = event.currentTarget
    const password = formText(form, "password")
    setPasswordError(null)
    setConfirmError(null)
    setError(null)
    setPending(true)
    try {
      const problem = await policyProblem(password, account.email, account.policy)
      if (problem) {
        setPasswordError(problem)
        selectField(passwordRef.current)
        return
      }
      if (formText(form, "confirm") !== password) {
        setConfirmError("The passwords don't match.")
        selectField(confirmRef.current)
        return
      }
      const invite = pendingInvite()
      // Joined with the password: nothing is left to accept once the vault opens.
      await setSsoMasterPassword(account, password, invite?.organizationId)
      if (invite) clearInvite()
      // Unlocked: the route guard moves the page to the vault.
    } catch (caught) {
      console.error(caught)
      setError(errorMessage(caught, "set-password"))
    } finally {
      setPending(false)
    }
  }

  return (
    <AuthLayout
      title="Choose a master password"
      description={
        <>
          Signed in as <span className="font-medium break-all text-fg">{account.email}</span>. Your master password
          encrypts your vault in this browser. Nobody can recover it for you, so keep it safe.
        </>
      }
    >
      <form onSubmit={submit} className="flex flex-col gap-4">
        <input type="email" name="email" autoComplete="username" value={account.email} readOnly hidden />
        <TextField
          label="Master password"
          name="password"
          type="password"
          autoComplete="new-password"
          hint={`At least ${minLength} characters.`}
          required
          autoFocus
          revealable
          capsLockHint
          inputRef={passwordRef}
          error={passwordError}
        />
        <TextField
          label="Confirm master password"
          name="confirm"
          type="password"
          autoComplete="new-password"
          required
          revealable
          inputRef={confirmRef}
          error={confirmError}
        />
        {error && <InlineAlert>{error}</InlineAlert>}
        <Button type="submit" variant="primary" loading={pending} className="mt-2">
          {pending ? "Creating your vault…" : "Create vault"}
        </Button>
        <Button variant="ghost" onClick={onCancel}>
          Cancel
        </Button>
      </form>
    </AuthLayout>
  )
}
