import { useQueryClient } from "@tanstack/react-query"
import { ChevronLeft, Star } from "lucide-react"
import { useEffect, useRef } from "react"

import { Button, IconButton } from "@/components/ui/button"
import { ConfirmDialog } from "@/components/ui/dialog"
import { InlineAlert } from "@/components/ui/inline-alert"
import { Kbd } from "@/components/ui/kbd"
import { SelectField } from "@/components/ui/select-field"
import { Spinner } from "@/components/ui/spinner"
import { Switch } from "@/components/ui/switch"
import { TextField } from "@/components/ui/text-field"
import { TextAreaField } from "@/components/ui/textarea-field"
import { CollectionPicker } from "@/features/vault/collection-picker"
import { announceEdit } from "@/features/vault/history/undo"
import { ItemIcon } from "@/features/vault/item-icon"
import { typeIcons } from "@/features/vault/nav"
import { modKey } from "@/features/vault/sidebar"
import { CipherType, type IdentityField } from "@/lib/api/types"
import { cn } from "@/lib/cn"
import { loadStrengthEstimator } from "@/lib/strength"
import { toast } from "@/lib/toast"
import type { Vault } from "@/lib/vault/decrypt"
import type { ItemDraft } from "@/lib/vault/draft"
import { typeLabels } from "@/lib/vault/filter"
import {
  itemCollections,
  keyAllowsWrites,
  organizationOf,
  personalOwnershipRestricted,
  targetOrganizations,
  writableCollections,
} from "@/lib/vault/organizations"
import { identityLabels } from "@/lib/vault/validate"

import { CustomFieldList, LockedField, PasswordInput, SecretField, Section, UriList, privateInput } from "./form-fields"
import { type FormTarget, type ItemForm as ItemFormState, useItemForm } from "./use-item-form"
import { useUnsavedChanges } from "./use-unsaved-changes"

const cardBrands = [
  "Visa",
  "Mastercard",
  "Amex",
  "Discover",
  "Diners Club",
  "JCB",
  "Maestro",
  "UnionPay",
  "RuPay",
  "Other",
]
const months = Array.from({ length: 12 }, (_, index) => String(index + 1))
const monthNames = new Intl.DateTimeFormat(undefined, { month: "long" })

/** A select's options plus the stored value when it isn't one of them, so an edit never silently changes it. */
function withStored(options: string[], stored: string): string[] {
  return stored && !options.includes(stored) ? [stored, ...options] : options
}

interface ItemFormProps {
  target: FormTarget
  vault: Vault
  /** The item was saved. */
  onSaved: (id: string) => void
  /** The user asked to leave the form. Navigation away is guarded while there are unsaved changes. */
  onCancel: () => void
}

/**
 * Creates or edits an item, in the item pane's column: the name in the hero, the same cards as the item view, and a
 * sticky footer with Cancel and Save. State and saving live in `useItemForm`; this is only the markup. Loaded lazily,
 * with the password strength estimator, when the editor first opens.
 */
export function ItemForm({ target, vault, onSaved, onCancel }: ItemFormProps) {
  const queryClient = useQueryClient()
  const form = useItemForm(target, vault)
  const blocker = useUnsavedChanges(form.dirty && form.save.status !== "saving")
  const formRef = useRef<HTMLFormElement>(null)
  const { draft, errors } = form

  // The strength meter's dictionaries load in the background as soon as the editor opens.
  useEffect(() => {
    loadStrengthEstimator().catch((error: unknown) => console.error(error))
  }, [])

  // After a refused save, move focus to the first field with an error.
  const errorCount = Object.keys(errors).length
  useEffect(() => {
    if (errorCount > 0) formRef.current?.querySelector<HTMLElement>('[aria-invalid="true"]')?.focus()
  }, [errorCount])

  const item = target.kind === "edit" ? target.item : null
  const type = target.kind === "edit" ? target.item.type : target.type
  const typeName = typeLabels[type].singular

  async function submit() {
    const saved = await form.submit()
    if (!saved) return
    if (item && saved.edit) announceEdit(queryClient, item, saved.edit, "Item saved.")
    else toast({ title: `${typeName} created.` })
    onSaved(saved.id)
    // Back in the item view, focus goes to its title, so the next Tab starts from the top of the item.
    requestAnimationFrame(() => document.querySelector<HTMLElement>("[data-item-title]")?.focus())
  }

  // Esc cancels and Ctrl/⌘+Enter saves, from any field of the form, or when nothing has focus (after a removed
  // row, for one). Keys pressed in a dialog or elsewhere on the page are left alone.
  const latest = useRef({ onCancel, saving: false })
  latest.current = { onCancel, saving: form.save.status === "saving" }
  useEffect(() => {
    const onKeyDown = (event: globalThis.KeyboardEvent) => {
      const target = event.target as Node
      const inForm = formRef.current?.contains(target) || target === document.body
      if (!inForm || event.defaultPrevented) return
      if (event.key === "Escape") {
        event.preventDefault()
        latest.current.onCancel()
      } else if (event.key === "Enter" && (event.metaKey || event.ctrlKey)) {
        event.preventDefault()
        if (!latest.current.saving) formRef.current?.requestSubmit()
      }
    }
    document.addEventListener("keydown", onKeyDown)
    return () => document.removeEventListener("keydown", onKeyDown)
  }, [])

  const title = item ? "Edit item" : `New ${typeName.toLowerCase()}`
  const organization = organizationOf(vault, item?.organizationId)
  const itemCollectionNames = item ? itemCollections(item, vault).map((collection) => collection.name) : []
  const saving = form.save.status === "saving"
  const TypeIcon = typeIcons[type]

  return (
    <div className="flex min-h-full w-full flex-col">
      {/* Phone: the editor's own top bar. */}
      <div className="sticky top-0 z-10 box-content flex h-14 shrink-0 items-center gap-1 border-b bg-nav px-1 pt-[env(safe-area-inset-top)] shell:hidden">
        <button
          type="button"
          onClick={onCancel}
          className="inline-flex h-11 items-center gap-0.5 rounded-pn-3 pr-3 pl-1 text-[15px] font-medium text-accent hover:bg-hover"
        >
          <ChevronLeft aria-hidden className="size-5" /> Cancel
        </button>
        <span className="min-w-0 truncate text-[15px] font-semibold">{title}</span>
      </div>

      {form.loadError || (!item && !form.owner) ? (
        <div className="max-w-[720px] p-4 shell:p-6 wide:p-8">
          <InlineAlert>
            {form.loadError ??
              "You can't add items: your organization doesn't allow personal items, and there's no collection you can add to."}
          </InlineAlert>
        </div>
      ) : !draft ? (
        <p role="status" className="flex items-center gap-2 p-4 text-fg-muted shell:p-6 wide:p-8">
          <Spinner /> Opening the item…
        </p>
      ) : (
        <form
          ref={formRef}
          noValidate
          autoComplete="off"
          aria-label={item ? `Edit ${item.name}` : title}
          onSubmit={(event) => {
            event.preventDefault()
            submit().catch((error: unknown) => console.error(error))
          }}
          className="flex flex-1 flex-col"
        >
          <div className="flex w-full max-w-[720px] flex-col gap-6 px-4 pt-5 pb-8 shell:px-6 shell:pt-6 wide:px-8 wide:pt-8">
            <h1 className="sr-only shell:not-sr-only shell:text-[13px] shell:font-medium shell:text-fg-muted">
              {title}
            </h1>
            {/* In a narrow pane the icon gives way, so the name field gets the width. */}
            <div className="flex items-start gap-3 @md:gap-4">
              {item ? (
                <span className="hidden shrink-0 @md:block">
                  <ItemIcon item={item} size="lg" />
                </span>
              ) : (
                <span className="hidden size-14 shrink-0 place-items-center rounded-pn-5 bg-sunken text-fg-muted shadow-media @md:grid">
                  <TypeIcon aria-hidden className="size-7" />
                </span>
              )}
              <div className="flex min-w-0 flex-1 flex-col gap-3">
                <TextField
                  label="Name"
                  name="name"
                  required
                  autoFocus
                  value={draft.name}
                  error={errors.name}
                  onChange={(event) => form.update((next) => void (next.name = event.target.value))}
                  inputClassName="h-11 text-lg font-semibold pointer-fine:text-lg"
                  {...privateInput}
                />
                <div className="grid grid-cols-1 gap-3 @lg:grid-cols-2">
                  <SelectField
                    label="Folder"
                    value={draft.folderId ?? ""}
                    onChange={(event) => form.update((next) => void (next.folderId = event.target.value || null))}
                  >
                    <option value="">No folder</option>
                    {vault.folders.map((folder) => (
                      <option key={folder.id} value={folder.id}>
                        {folder.name}
                      </option>
                    ))}
                  </SelectField>
                  {organization && (
                    <div className="flex min-w-0 flex-col gap-1.5">
                      <span className="text-[13px] font-medium">Organization</span>
                      <p className="flex h-10 items-center truncate text-fg-muted">{organization.name}</p>
                    </div>
                  )}
                  {!item && <OwnerSelect form={form} vault={vault} />}
                </div>
                {organization && itemCollectionNames.length > 0 && (
                  <p className="text-[13px] text-fg-muted">
                    In {itemCollectionNames.join(", ")}. Change collections from the item's ⋯ menu.
                  </p>
                )}
              </div>
              <IconButton
                label={draft.favorite ? "Favorite" : "Add to favorites"}
                pressed={draft.favorite}
                onClick={() => form.update((next) => void (next.favorite = !next.favorite))}
                className="mt-[26px]"
              >
                <Star className={cn(draft.favorite && "fill-current text-accent")} />
              </IconButton>
            </div>

            <FormNotices form={form} />

            {!item && form.owner?.organizationId && (
              <div className="rounded-pn-5 border bg-surface p-4">
                <CollectionPicker
                  vault={vault}
                  organizationId={form.owner.organizationId}
                  value={form.owner.collectionIds}
                  onChange={(collectionIds) =>
                    form.owner?.organizationId &&
                    form.setOwner({ organizationId: form.owner.organizationId, collectionIds })
                  }
                  error={errors["owner.collections"]}
                />
              </div>
            )}

            {draft.type === CipherType.Login && (
              <LoginSection form={form} draft={draft} viewPassword={item?.viewPassword ?? true} />
            )}
            {draft.type === CipherType.Card && <CardSection form={form} draft={draft} />}
            {draft.type === CipherType.Identity && <IdentitySection form={form} draft={draft} />}
            {draft.type === CipherType.SshKey && <SshKeySection draft={draft} />}

            <Section title="Notes">
              <TextAreaField
                label="Notes"
                hideLabel
                name="notes"
                rows={draft.type === CipherType.SecureNote ? 8 : 4}
                value={draft.notes}
                error={errors.notes}
                onChange={(event) => form.update((next) => void (next.notes = event.target.value))}
                {...privateInput}
              />
            </Section>

            <Section title="Custom fields">
              <CustomFieldList
                fields={draft.fields}
                errors={errors}
                viewPassword={item?.viewPassword ?? true}
                onChange={(fields) => form.update((next) => void (next.fields = fields))}
              />
            </Section>

            <div className="rounded-pn-5 border bg-surface p-4">
              <Switch
                label="Ask for the master password"
                hint="Shows, edits or deletes this item only after the master password is entered again."
                checked={draft.reprompt}
                onChange={(reprompt) => form.update((next) => void (next.reprompt = reprompt))}
              />
            </div>
          </div>

          <footer className="sticky bottom-0 mt-auto border-t bg-surface pb-[env(safe-area-inset-bottom)]">
            <div className="flex max-w-[720px] items-center justify-end gap-2 px-4 py-3 shell:px-6 wide:px-8">
              <p className="mr-auto hidden items-center gap-1 text-[12px] text-fg-muted pointer-fine:flex">
                <Kbd>{modKey}</Kbd>
                <Kbd>↵</Kbd> to save · <Kbd>Esc</Kbd> to cancel
              </p>
              <Button onClick={onCancel} className="max-shell:flex-1">
                Cancel
              </Button>
              <Button
                type="submit"
                variant="primary"
                loading={saving}
                aria-keyshortcuts="Control+Enter Meta+Enter"
                className="max-shell:flex-1"
              >
                {saving ? "Saving…" : item ? "Save item" : `Create ${typeName.toLowerCase()}`}
              </Button>
            </div>
          </footer>
        </form>
      )}

      <ConfirmDialog
        open={blocker.status === "blocked"}
        onCancel={() => blocker.reset?.()}
        onConfirm={() => blocker.proceed?.()}
        title="Discard changes?"
        description="Your edits to this item will be lost."
        cancelLabel="Keep editing"
        confirmLabel="Discard"
      />
    </div>
  )
}

/** The select's value while no owner is chosen; not an organization id (those are UUIDs) nor "" (My vault). */
const CHOOSE = "choose"

/**
 * Where a new item goes: My vault or one of the organizations taking new items, starting from the scope being looked
 * at. My vault isn't offered when a policy forbids personal items; an organization whose key changed is listed but
 * can't be chosen.
 */
function OwnerSelect({ form, vault }: { form: ItemFormState; vault: Vault }) {
  const restricted = personalOwnershipRestricted(vault)
  const targets = targetOrganizations(vault)
  if (!form.owner || (targets.length === 0 && !restricted)) return null
  return (
    <SelectField
      label="Owner"
      value={form.owner.organizationId === undefined ? CHOOSE : (form.owner.organizationId ?? "")}
      error={form.errors["owner.organization"]}
      hint={restricted ? "Your organization's policy keeps every item in the organization." : undefined}
      onChange={(event) => {
        if (event.target.value === CHOOSE) return
        const organizationId = event.target.value || null
        const writable = organizationId ? writableCollections(vault, organizationId) : []
        form.setOwner({
          organizationId,
          collectionIds: writable.length === 1 && writable[0] ? [writable[0].id] : [],
        })
      }}
    >
      {form.owner.organizationId === undefined && (
        <option value={CHOOSE} disabled>
          Choose an organization
        </option>
      )}
      {targets.map((organization) => (
        <option key={organization.id} value={organization.id} disabled={!keyAllowsWrites(organization)}>
          {keyAllowsWrites(organization)
            ? organization.name
            : `${organization.name} (${organization.lookalike ? "under review" : "key changed"}, blocked)`}
        </option>
      ))}
      {!restricted && <option value="">My vault</option>}
    </SelectField>
  )
}

function FormNotices({ form }: { form: ItemFormState }) {
  const { save } = form
  return (
    <>
      {form.changedElsewhere && save.status !== "conflict" && (
        <InlineAlert tone="warning">
          This item was changed somewhere else after you started editing. Saving will fail; copy what you need first.
        </InlineAlert>
      )}
      {save.status === "conflict" && (
        <div role="alert">
          <InlineAlert tone="warning">
            <p>
              This item was changed somewhere else since you opened it, so your changes weren't saved. Copy anything you
              want to keep, then load the current version and edit it again.
            </p>
            <Button
              size="sm"
              className="self-start"
              onClick={() => {
                form.reload().catch((error: unknown) => console.error(error))
              }}
            >
              Discard my changes and load the current version
            </Button>
          </InlineAlert>
        </div>
      )}
      {save.status === "error" && <InlineAlert>{save.message}</InlineAlert>}
    </>
  )
}

function LoginSection({ form, draft, viewPassword }: { form: ItemFormState; draft: ItemDraft; viewPassword: boolean }) {
  const { errors } = form
  return (
    <>
      <Section>
        <TextField
          label="Username"
          name="username"
          value={draft.login.username}
          error={errors["login.username"]}
          onChange={(event) => form.update((next) => void (next.login.username = event.target.value))}
          {...privateInput}
        />
        {viewPassword ? (
          <PasswordInput
            value={draft.login.password}
            error={errors["login.password"]}
            userInputs={[draft.name, draft.login.username, ...draft.login.uris.map((uri) => uri.value)]}
            onChange={(password) => form.update((next) => void (next.login.password = password))}
          />
        ) : (
          <LockedField label="Password" />
        )}
        {viewPassword ? (
          <SecretField
            label="Authenticator key"
            name="totp"
            hint="Paste the setup key or the otpauth:// link (steam:// keys work too)."
            inputClassName="font-mono"
            value={draft.login.totp}
            error={errors["login.totp"]}
            onChange={(event) => form.update((next) => void (next.login.totp = event.target.value))}
          />
        ) : (
          <LockedField label="Authenticator key" />
        )}
      </Section>
      <Section title="Websites">
        <UriList
          uris={draft.login.uris}
          errors={errors}
          onChange={(uris) => form.update((next) => void (next.login.uris = uris))}
        />
      </Section>
    </>
  )
}

function CardSection({ form, draft }: { form: ItemFormState; draft: ItemDraft }) {
  const { errors } = form
  const card = draft.card
  const set = (field: keyof ItemDraft["card"], value: string) => form.update((next) => void (next.card[field] = value))
  return (
    <Section title="Card">
      <TextField
        label="Cardholder name"
        value={card.cardholderName}
        error={errors["card.cardholderName"]}
        onChange={(event) => set("cardholderName", event.target.value)}
        {...privateInput}
      />
      <SelectField label="Brand" value={card.brand} onChange={(event) => set("brand", event.target.value)}>
        <option value="">Not set</option>
        {withStored(cardBrands, card.brand).map((brand) => (
          <option key={brand} value={brand}>
            {brand}
          </option>
        ))}
      </SelectField>
      <SecretField
        label="Number"
        inputMode="numeric"
        value={card.number}
        error={errors["card.number"]}
        onChange={(event) => set("number", event.target.value)}
      />
      <div className="grid grid-cols-2 gap-4">
        <SelectField
          label="Expiration month"
          value={card.expMonth}
          error={errors["card.expMonth"]}
          onChange={(event) => set("expMonth", event.target.value)}
        >
          <option value="">Not set</option>
          {withStored(months, card.expMonth).map((month) => (
            <option key={month} value={month}>
              {months.includes(month)
                ? `${month.padStart(2, "0")} – ${monthNames.format(new Date(2000, Number(month) - 1, 1))}`
                : month}
            </option>
          ))}
        </SelectField>
        <TextField
          label="Expiration year"
          inputMode="numeric"
          placeholder="2030"
          maxLength={4}
          value={card.expYear}
          error={errors["card.expYear"]}
          onChange={(event) => set("expYear", event.target.value)}
          {...privateInput}
        />
      </div>
      <SecretField
        label="Security code"
        inputMode="numeric"
        maxLength={4}
        value={card.code}
        error={errors["card.code"]}
        onChange={(event) => set("code", event.target.value)}
      />
    </Section>
  )
}

const identityGroups: { title: string; fields: IdentityField[]; secret?: boolean }[] = [
  { title: "Personal details", fields: ["title", "firstName", "middleName", "lastName", "username", "company"] },
  {
    title: "Contact",
    fields: ["email", "phone", "address1", "address2", "address3", "city", "state", "postalCode", "country"],
  },
  { title: "Documents", fields: ["ssn", "passportNumber", "licenseNumber"], secret: true },
]

function IdentitySection({ form, draft }: { form: ItemFormState; draft: ItemDraft }) {
  const { errors } = form
  return (
    <>
      {identityGroups.map((group) => (
        <Section key={group.title} title={group.title}>
          <div className="grid grid-cols-1 gap-4 @lg:grid-cols-2">
            {group.fields.map((field) => {
              const props = {
                label: identityLabels[field],
                value: draft.identity[field],
                error: errors[`identity.${field}`],
                onChange: (event: { target: { value: string } }) =>
                  form.update((next) => void (next.identity[field] = event.target.value)),
              }
              return group.secret ? (
                <SecretField key={field} {...props} />
              ) : (
                <TextField
                  key={field}
                  {...props}
                  type={field === "email" ? "email" : field === "phone" ? "tel" : "text"}
                  {...privateInput}
                />
              )
            })}
          </div>
        </Section>
      ))}
    </>
  )
}

function SshKeySection({ draft }: { draft: ItemDraft }) {
  return (
    <Section title="SSH key">
      <p className="text-[13px] text-fg-muted">
        The key itself can't be changed here: a new private key needs its public key and fingerprint computed again.
        Everything else about the item can be edited.
      </p>
      <div className="flex flex-col gap-1.5">
        <span className="text-[13px] font-medium">Public key</span>
        <p className="font-mono text-[13px] break-all">{draft.sshKey.publicKey || "—"}</p>
      </div>
      <div className="flex flex-col gap-1.5">
        <span className="text-[13px] font-medium">Fingerprint</span>
        <p className="font-mono text-[13px] break-all">{draft.sshKey.fingerprint || "—"}</p>
      </div>
    </Section>
  )
}
