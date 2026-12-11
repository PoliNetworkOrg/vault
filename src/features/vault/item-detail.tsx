import { ChevronLeft, Pencil } from "lucide-react"
import { type ReactNode, useId, useState } from "react"

import { Button } from "@/components/ui/button"
import { InlineAlert } from "@/components/ui/inline-alert"
import { CipherType, FieldType } from "@/lib/api/types"
import { formatDateTime, groupCardNumber, trashAge } from "@/lib/format"
import type { Vault, VaultItem } from "@/lib/vault/decrypt"
import { typeLabels } from "@/lib/vault/filter"
import { safeHref } from "@/lib/vault/validate"

import { CustomFieldRow, FieldGroup, FieldRow, HiddenFieldRow } from "./field-row"
import { HistorySection } from "./history/history-section"
import { ItemActions, canEditItem } from "./item-actions"
import { ItemIcon } from "./item-icon"
import { RepromptPrompt } from "./reprompt-gate"
import { TotpCode } from "./totp-code"

function LoginFields({ item }: { item: VaultItem }) {
  const login = item.login
  if (!login) return null
  const hasMain = login.username || login.password || login.totp
  return (
    <>
      {hasMain && (
        <FieldGroup>
          <FieldRow label="Username" value={login.username} />
          {item.viewPassword ? (
            <FieldRow label="Password" value={login.password} kind="secret" />
          ) : (
            login.password && <HiddenFieldRow label="Password" />
          )}
          {login.totp &&
            (item.viewPassword ? (
              <CustomFieldRow label="Verification code">
                <TotpCode secret={login.totp} />
              </CustomFieldRow>
            ) : (
              <HiddenFieldRow label="Verification code" />
            ))}
        </FieldGroup>
      )}
      {login.uris.length > 0 && (
        <FieldGroup title={login.uris.length > 1 ? "Websites" : undefined}>
          {login.uris.map((uri, index) => (
            <FieldRow
              key={`${index}-${uri}`}
              label={login.uris.length === 1 ? "Website" : `Website ${index + 1}`}
              value={uri}
              kind="uri"
              href={safeHref(uri)}
            />
          ))}
        </FieldGroup>
      )}
    </>
  )
}

function CardFields({ item }: { item: VaultItem }) {
  const card = item.card
  if (!card) return null
  const expiry = [card.expMonth?.padStart(2, "0"), card.expYear].filter(Boolean).join(" / ")
  return (
    <FieldGroup>
      <FieldRow label="Cardholder" value={card.cardholderName} />
      <FieldRow label="Brand" value={card.brand} />
      <FieldRow label="Number" value={card.number} kind="secret" format={groupCardNumber} />
      <FieldRow label="Expiration" value={expiry} kind="mono" />
      <FieldRow label="Security code" value={card.code} kind="secret" />
    </FieldGroup>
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
      {(name || identity.username || identity.company) && (
        <FieldGroup title="Personal details">
          <FieldRow label="Name" value={name} />
          <FieldRow label="Username" value={identity.username} />
          <FieldRow label="Company" value={identity.company} />
        </FieldGroup>
      )}
      {(identity.email || identity.phone || address) && (
        <FieldGroup title="Contact">
          <FieldRow label="Email" value={identity.email} />
          <FieldRow label="Phone" value={identity.phone} />
          <FieldRow label="Address" value={address} kind="multiline" />
        </FieldGroup>
      )}
      {(identity.ssn || identity.passportNumber || identity.licenseNumber) && (
        <FieldGroup title="Documents">
          <FieldRow label="Social security number" value={identity.ssn} kind="secret" />
          <FieldRow label="Passport number" value={identity.passportNumber} kind="secret" />
          <FieldRow label="License number" value={identity.licenseNumber} kind="secret" />
        </FieldGroup>
      )}
    </>
  )
}

function SshKeyFields({ item }: { item: VaultItem }) {
  const key = item.sshKey
  if (!key) return null
  return (
    <FieldGroup>
      <FieldRow label="Public key" value={key.publicKey} kind="mono" />
      <FieldRow label="Fingerprint" value={key.fingerprint} kind="mono" />
      <FieldRow label="Private key" value={key.privateKey} kind="secret" />
    </FieldGroup>
  )
}

function CustomFields({ item }: { item: VaultItem }) {
  const fields = item.fields.filter((field) => field.type !== FieldType.Linked)
  if (fields.length === 0) return null
  return (
    <FieldGroup title="Custom fields">
      {fields.map((field, index) => {
        const label = field.name || "Untitled"
        if (field.type === FieldType.Hidden && !item.viewPassword) {
          // Like the password: the value never reaches the page.
          return <HiddenFieldRow key={index} label={label} />
        }
        if (field.type === FieldType.Boolean) {
          return <FieldRow key={index} label={label} value={field.value === "true" ? "Yes" : "No"} />
        }
        return (
          <FieldRow
            key={index}
            label={label}
            value={field.value}
            kind={field.type === FieldType.Hidden ? "secret" : "text"}
          />
        )
      })}
    </FieldGroup>
  )
}

/** "Login · Università", or "Login · PoliNetwork › Admins" for an organization's item. */
export function itemMeta(item: VaultItem, vault: Vault): string {
  const type = typeLabels[item.type].singular
  if (item.organizationId) {
    const organization = vault.organizations.find((candidate) => candidate.id === item.organizationId)
    const collections = vault.collections
      .filter((collection) => item.collectionIds.includes(collection.id))
      .map((collection) => collection.name)
    return [type, [organization?.name, collections.join(", ")].filter(Boolean).join(" › ")].filter(Boolean).join(" · ")
  }
  const folder = vault.folders.find((candidate) => candidate.id === item.folderId)?.name
  return folder ? `${type} · ${folder}` : type
}

function Metadata({ item }: { item: VaultItem }) {
  const created = typeof item.encrypted.creationDate === "string" ? item.encrypted.creationDate : null
  const passwordChanged = item.encrypted.login?.passwordRevisionDate ?? null
  const rows: [string, string | null][] = [
    ["Last edited", item.revisionDate],
    ["Password changed", passwordChanged],
    ["Created", created],
  ]
  return (
    <dl className="flex flex-col gap-1 px-1 text-[12px] text-fg-muted">
      {rows.map(
        ([label, value]) =>
          value && (
            <div key={label} className="flex gap-1.5">
              <dt>{label}</dt>
              <dd className="tabular-nums">{formatDateTime(value)}</dd>
            </div>
          )
      )}
    </dl>
  )
}

/** "In the trash for 12 days, since 28 Nov 2026, 09:10." Trash is kept until someone deletes the item forever. */
function trashBanner(deletedDate: string): string {
  const age = trashAge(deletedDate, Date.now())
  const since = formatDateTime(deletedDate)
  return age === "today" || age === "yesterday"
    ? `Moved to the trash ${age}, ${since}.`
    : `In the trash for ${age}, since ${since}.`
}

interface ItemDetailProps {
  item: VaultItem
  vault: Vault
  onEdit: () => void
  onDeleted: () => void
  /** Phone: the back button's destination ("All items", "Social") and what it does. */
  backLabel: string
  onBack: () => void
  /** The item replaces the list (phone): its title is the page's `h1`. Beside the list it is an `h2`. */
  stacked: boolean
  /** Focus the re-prompt field when the item opens (opened with a click or Enter, not the arrow keys). */
  focusGate: boolean
  /** Esc inside the item: back to the list. */
  onEscape: () => void
}

/**
 * One item: the hero header (icon, full name, type and location, actions), its fields in cards, notes, custom fields
 * and the item's dates. Protected items show the re-prompt in place of their values.
 */
export function ItemDetail({
  item,
  vault,
  onEdit,
  onDeleted,
  backLabel,
  onBack,
  stacked,
  focusGate,
  onEscape,
}: ItemDetailProps) {
  const titleId = useId()
  const [unlocked, setUnlocked] = useState(!item.reprompt)
  const Heading = stacked ? "h1" : "h2"
  const actions = (layout: "hero" | "bar") => (
    <ItemActions item={item} vault={vault} unlocked={unlocked} onEdit={onEdit} onDeleted={onDeleted} layout={layout} />
  )

  const secureNote = item.type === CipherType.SecureNote
  const body: ReactNode = (
    <>
      {item.type === CipherType.Login && <LoginFields item={item} />}
      {item.type === CipherType.Card && <CardFields item={item} />}
      {item.type === CipherType.Identity && <IdentityFields item={item} />}
      {item.type === CipherType.SshKey && <SshKeyFields item={item} />}
      {item.notes && (
        // A secure note is its notes: one card, no title, so "Notes" isn't said twice.
        <FieldGroup title={secureNote ? undefined : "Notes"}>
          <FieldRow label="Notes" value={item.notes} kind="multiline" />
        </FieldGroup>
      )}
      <CustomFields item={item} />
      <HistorySection item={item} vault={vault} />
    </>
  )

  return (
    <article
      aria-labelledby={titleId}
      data-item-pane
      className="flex w-full min-w-0 flex-col"
      onKeyDown={(event) => {
        if (event.key !== "Escape" || event.defaultPrevented) return
        if ((event.target as Element).closest("[role=menu], dialog")) return
        event.preventDefault()
        onEscape()
      }}
    >
      {/* Phone: the item's own top bar, with the back button naming where it goes. */}
      <div className="sticky top-0 z-10 box-content flex h-14 shrink-0 items-center gap-1 border-b bg-nav px-1 pt-[env(safe-area-inset-top)] shell:hidden">
        <button
          type="button"
          onClick={onBack}
          aria-label={`Back to ${backLabel}`}
          className="inline-flex h-11 min-w-0 items-center gap-0.5 rounded-pn-3 pr-3 pl-1 text-[15px] font-medium text-accent hover:bg-hover"
        >
          <ChevronLeft aria-hidden className="size-5 shrink-0" />
          <span className="truncate">{backLabel}</span>
        </button>
        <div className="ml-auto">{actions("bar")}</div>
      </div>

      <div className="flex w-full max-w-[720px] flex-col gap-6 px-4 pt-5 pb-10 shell:px-6 shell:pt-6 wide:px-8 wide:pt-8">
        {/* The actions sit beside the title only when the pane has room for both (a container query, not the
            window: at 760–900px the pane beside the list is narrower than a phone). */}
        <header className="flex flex-col gap-4 @lg:flex-row @lg:items-start">
          <div className="flex min-w-0 flex-1 items-center gap-4">
            <ItemIcon item={item} size="lg" />
            <div className="flex min-w-0 flex-col gap-0.5">
              <Heading
                id={titleId}
                tabIndex={-1}
                data-item-title
                title={item.name}
                className="line-clamp-3 text-[22px] leading-tight font-semibold [overflow-wrap:anywhere] outline-none shell:text-2xl"
              >
                {item.name}
              </Heading>
              <p className="text-[13px] text-fg-muted">{itemMeta(item, vault)}</p>
            </div>
          </div>
          <div className="hidden shrink-0 shell:flex">{actions("hero")}</div>
        </header>

        {item.deletedDate && <InlineAlert tone="warning">{trashBanner(item.deletedDate)}</InlineAlert>}
        {!item.canEdit && !item.broken && !item.deletedDate && (
          <InlineAlert tone="info">Read only: your organization lets you see this item but not change it.</InlineAlert>
        )}

        {item.broken ? (
          <InlineAlert>
            This item couldn't be decrypted with your keys. It may belong to an organization you no longer have access
            to.
          </InlineAlert>
        ) : unlocked ? (
          body
        ) : (
          <RepromptPrompt
            onUnlocked={() => {
              setUnlocked(true)
              // The form that had focus is gone: continue from the first value, ready to copy.
              requestAnimationFrame(() => {
                const pane = document.getElementById(titleId)?.closest("article")
                pane?.querySelector<HTMLElement>("[data-field-value]")?.focus()
              })
            }}
            autoFocus={focusGate}
          />
        )}

        {canEditItem(item) && (
          <Button onClick={onEdit} className="w-full shell:hidden">
            <Pencil /> Edit item
          </Button>
        )}

        <Metadata item={item} />
      </div>
    </article>
  )
}
