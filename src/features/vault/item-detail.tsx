import { Link } from "@tanstack/react-router"
import { ArrowLeft, Eye, EyeOff, ExternalLink, Star } from "lucide-react"
import { type FormEvent, type ReactNode, useState } from "react"

import { Button, IconButton } from "@/components/ui/button"
import { CopyButton } from "@/components/ui/copy-button"
import { Spinner } from "@/components/ui/spinner"
import { TextField } from "@/components/ui/text-field"
import { CipherType, FieldType } from "@/lib/api/types"
import { cn } from "@/lib/cn"
import { formText } from "@/lib/form"
import { verifyPassword } from "@/lib/session"
import type { Vault, VaultItem } from "@/lib/vault/decrypt"
import { typeLabels } from "@/lib/vault/filter"

import { ItemIcon } from "./item-icon"
import { TotpCode } from "./totp-code"

const dateFormat = new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "short" })

/** One labelled value. `secret` values start hidden; `copy` false drops the copy button. */
function Field({
  label,
  value,
  secret = false,
  mono = false,
  multiline = false,
  copy = true,
  children,
}: {
  label: string
  value: string | null | undefined
  secret?: boolean
  mono?: boolean
  multiline?: boolean
  copy?: boolean
  children?: ReactNode
}) {
  const [revealed, setRevealed] = useState(false)
  if (!value && !children) return null
  const hidden = secret && !revealed

  return (
    <div className="flex min-h-14 items-center gap-2 px-4 py-2">
      <div className="flex min-w-0 flex-1 flex-col gap-0.5">
        <span className="text-[12px] text-fg-muted">{label}</span>
        {children ?? (
          <span
            className={cn(
              "text-[14px] break-words",
              (mono || secret) && "font-mono",
              multiline ? "whitespace-pre-wrap" : "truncate",
              hidden && "tracking-widest"
            )}
          >
            {hidden ? "••••••••••••" : value}
          </span>
        )}
      </div>
      {secret && value && (
        <IconButton
          label={revealed ? `Hide ${label.toLowerCase()}` : `Show ${label.toLowerCase()}`}
          onClick={() => setRevealed(!revealed)}
        >
          {revealed ? <EyeOff /> : <Eye />}
        </IconButton>
      )}
      {copy && value && <CopyButton value={value} label={`Copy ${label.toLowerCase()}`} />}
    </div>
  )
}

function Card({ title, children }: { title?: string; children: ReactNode }) {
  return (
    <section className="flex flex-col gap-2">
      {title && <h2 className="px-1 text-[13px] font-medium text-fg-muted">{title}</h2>}
      <div className="divide-y rounded-xl border bg-surface">{children}</div>
    </section>
  )
}

function safeHref(uri: string): string | null {
  try {
    const url = new URL(uri.includes("://") ? uri : `https://${uri}`)
    return url.protocol === "https:" || url.protocol === "http:" ? url.href : null
  } catch {
    return null
  }
}

function LoginFields({ item }: { item: VaultItem }) {
  const login = item.login
  if (!login) return null
  return (
    <>
      <Card>
        <Field label="Username" value={login.username} />
        {item.viewPassword ? (
          <Field label="Password" value={login.password} secret />
        ) : (
          login.password && <Field label="Password" value="Hidden by your organization" copy={false} />
        )}
        {login.totp && (
          <Field label="Verification code" value={login.totp} copy={false}>
            <TotpCode secret={login.totp} />
          </Field>
        )}
      </Card>
      {login.uris.length > 0 && (
        <Card title={login.uris.length === 1 ? "Website" : "Websites"}>
          {login.uris.map((uri, index) => {
            const href = safeHref(uri)
            return (
              <div key={`${index}-${uri}`} className="flex min-h-14 items-center gap-2 px-4 py-2">
                <span className="min-w-0 flex-1 truncate text-[14px]">{uri}</span>
                {href && (
                  <a
                    href={href}
                    target="_blank"
                    rel="noopener noreferrer"
                    aria-label={`Open ${uri}`}
                    title="Open"
                    className="inline-flex size-10 shrink-0 items-center justify-center rounded-lg text-fg-muted hover:bg-hover hover:text-fg"
                  >
                    <ExternalLink className="size-4" />
                  </a>
                )}
                <CopyButton value={uri} label="Copy website" />
              </div>
            )
          })}
        </Card>
      )}
    </>
  )
}

function CardFields({ item }: { item: VaultItem }) {
  const card = item.card
  if (!card) return null
  const expiry = [card.expMonth?.padStart(2, "0"), card.expYear].filter(Boolean).join(" / ")
  return (
    <Card>
      <Field label="Cardholder" value={card.cardholderName} />
      <Field label="Brand" value={card.brand} copy={false} />
      <Field label="Number" value={card.number} secret />
      <Field label="Expiration" value={expiry} />
      <Field label="Security code" value={card.code} secret />
    </Card>
  )
}

function IdentityFields({ item }: { item: VaultItem }) {
  const identity = item.identity
  if (!identity) return null
  const name = [identity.title, identity.firstName, identity.middleName, identity.lastName].filter(Boolean).join(" ")
  const address = [
    identity.address1,
    identity.address2,
    identity.address3,
    [identity.postalCode, identity.city, identity.state].filter(Boolean).join(" "),
    identity.country,
  ]
    .filter(Boolean)
    .join("\n")
  return (
    <>
      <Card>
        <Field label="Name" value={name} />
        <Field label="Username" value={identity.username} />
        <Field label="Company" value={identity.company} />
      </Card>
      {(identity.email || identity.phone || address) && (
        <Card title="Contact">
          <Field label="Email" value={identity.email} />
          <Field label="Phone" value={identity.phone} />
          <Field label="Address" value={address} multiline />
        </Card>
      )}
      {(identity.ssn || identity.passportNumber || identity.licenseNumber) && (
        <Card title="Documents">
          <Field label="Social security number" value={identity.ssn} secret />
          <Field label="Passport number" value={identity.passportNumber} secret />
          <Field label="License number" value={identity.licenseNumber} secret />
        </Card>
      )}
    </>
  )
}

function SshKeyFields({ item }: { item: VaultItem }) {
  const key = item.sshKey
  if (!key) return null
  return (
    <Card>
      <Field label="Public key" value={key.publicKey} mono />
      <Field label="Fingerprint" value={key.fingerprint} mono />
      <Field label="Private key" value={key.privateKey} secret />
    </Card>
  )
}

function CustomFields({ item }: { item: VaultItem }) {
  const fields = item.fields.filter((field) => field.type !== FieldType.Linked)
  if (fields.length === 0) return null
  return (
    <Card title="Custom fields">
      {fields.map((field, index) =>
        field.type === FieldType.Hidden && !item.viewPassword ? (
          // Like the password: the value never reaches the page.
          <Field key={index} label={field.name || "Untitled"} value="Hidden by your organization" copy={false} />
        ) : field.type === FieldType.Boolean ? (
          <Field
            key={index}
            label={field.name || "Untitled"}
            value={field.value === "true" ? "Yes" : "No"}
            copy={false}
          />
        ) : (
          <Field
            key={index}
            label={field.name || "Untitled"}
            value={field.value}
            secret={field.type === FieldType.Hidden}
          />
        )
      )}
    </Card>
  )
}

/** Items with master password re-prompt show their secrets only after the password is entered again. */
function RepromptGate({ children }: { children: ReactNode }) {
  const [confirmed, setConfirmed] = useState(false)
  const [pending, setPending] = useState(false)
  const [error, setError] = useState<string | null>(null)

  if (confirmed) return children

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    setPending(true)
    setError(null)
    try {
      if (await verifyPassword(formText(event.currentTarget, "password"))) setConfirmed(true)
      else setError("That's not your master password.")
    } catch (caught) {
      console.error(caught)
      setError("The password couldn't be checked. Try again.")
    } finally {
      setPending(false)
    }
  }

  return (
    <form onSubmit={submit} className="flex flex-col gap-4 rounded-xl border bg-surface p-5">
      <p className="text-fg-muted">This item is protected. Enter your master password to see it.</p>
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
        Show item
      </Button>
    </form>
  )
}

function locationOf(item: VaultItem, vault: Vault): string {
  if (item.organizationId) {
    const organization = vault.organizations.find((candidate) => candidate.id === item.organizationId)
    const collections = vault.collections
      .filter((collection) => item.collectionIds.includes(collection.id))
      .map((collection) => collection.name)
    return [organization?.name, collections.join(", ")].filter(Boolean).join(" › ")
  }
  return vault.folders.find((folder) => folder.id === item.folderId)?.name ?? typeLabels[item.type].singular
}

export function ItemDetail({ item, vault }: { item: VaultItem; vault: Vault }) {
  const body = (
    <>
      {item.type === CipherType.Login && <LoginFields item={item} />}
      {item.type === CipherType.Card && <CardFields item={item} />}
      {item.type === CipherType.Identity && <IdentityFields item={item} />}
      {item.type === CipherType.SshKey && <SshKeyFields item={item} />}
      {item.notes && (
        <Card title="Notes">
          <Field label="Notes" value={item.notes} multiline />
        </Card>
      )}
      <CustomFields item={item} />
    </>
  )

  return (
    <article className="mx-auto flex w-full max-w-2xl flex-col gap-6 px-4 py-4 shell:px-8 shell:py-8">
      <Link
        to="/vault"
        search={(prev) => ({ ...prev, item: undefined })}
        className="inline-flex h-8 items-center gap-1.5 self-start rounded-lg pr-2 text-[13px] font-medium text-fg-muted hover:text-fg wide:hidden"
      >
        <ArrowLeft className="size-4" /> All items
      </Link>
      <header className="flex items-center gap-4">
        <ItemIcon item={item} size="lg" />
        <div className="flex min-w-0 flex-col gap-0.5">
          <h1 className="flex items-center gap-2 text-xl font-semibold">
            <span className="truncate">{item.name}</span>
            {item.favorite && <Star aria-label="Favorite" className="size-4 shrink-0 fill-current text-fg-subtle" />}
          </h1>
          <p className="truncate text-[13px] text-fg-muted">{locationOf(item, vault)}</p>
        </div>
      </header>

      {item.deletedDate && (
        <p className="rounded-lg bg-warning-bg px-3 py-2 text-[13px] text-warning">
          In the trash since {dateFormat.format(new Date(item.deletedDate))}.
        </p>
      )}

      {item.broken ? (
        <p className="rounded-lg bg-danger-bg px-3 py-2 text-[13px] text-danger">
          This item couldn't be decrypted with your keys. It may belong to an organization you no longer have access to.
        </p>
      ) : item.reprompt ? (
        <RepromptGate>
          <div className="flex flex-col gap-6">{body}</div>
        </RepromptGate>
      ) : (
        body
      )}

      <p className="px-1 text-[12px] text-fg-subtle">Last edited {dateFormat.format(new Date(item.revisionDate))}</p>
    </article>
  )
}
