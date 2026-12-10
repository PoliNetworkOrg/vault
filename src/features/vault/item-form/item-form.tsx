import { useEffect, useRef } from "react"

import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import { Dialog, DialogActions } from "@/components/ui/dialog"
import { SelectField } from "@/components/ui/select-field"
import { Spinner } from "@/components/ui/spinner"
import { TextField } from "@/components/ui/text-field"
import { TextAreaField } from "@/components/ui/textarea-field"
import { CipherType, type IdentityField } from "@/lib/api/types"
import type { Vault } from "@/lib/vault/decrypt"
import type { ItemDraft } from "@/lib/vault/draft"
import { typeLabels } from "@/lib/vault/filter"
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

/** Creates or edits an item. State and saving live in `useItemForm`; this is only the markup. */
export function ItemForm({ target, vault, onSaved, onCancel }: ItemFormProps) {
  const form = useItemForm(target, vault)
  const blocker = useUnsavedChanges(form.dirty && form.save.status !== "saving")
  const formRef = useRef<HTMLFormElement>(null)
  const { draft, errors } = form

  // After a refused save, move focus to the first field with an error.
  const errorCount = Object.keys(errors).length
  useEffect(() => {
    if (errorCount > 0) formRef.current?.querySelector<HTMLElement>('[aria-invalid="true"]')?.focus()
  }, [errorCount])

  async function submit() {
    const id = await form.submit()
    if (id) onSaved(id)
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

  const item = target.kind === "edit" ? target.item : null
  const typeName = typeLabels[target.kind === "edit" ? target.item.type : target.type].singular
  const title = item ? `Edit ${item.name}` : `New ${typeName.toLowerCase()}`
  const organization = item?.organizationId
    ? vault.organizations.find((candidate) => candidate.id === item.organizationId)
    : undefined
  const saving = form.save.status === "saving"

  return (
    <div className="mx-auto flex w-full max-w-2xl flex-col gap-6 px-4 py-4 shell:px-8 shell:py-8">
      {form.loadError ? (
        <p role="alert" className="rounded-lg bg-danger-bg px-3 py-2 text-[13px] text-danger">
          {form.loadError}
        </p>
      ) : !draft ? (
        <p className="flex items-center gap-2 text-fg-muted">
          <Spinner /> Opening the item…
        </p>
      ) : (
        <form
          ref={formRef}
          noValidate
          autoComplete="off"
          aria-label={title}
          onSubmit={(event) => {
            event.preventDefault()
            submit().catch((error: unknown) => console.error(error))
          }}
          className="flex flex-col gap-6"
        >
          <header className="flex flex-wrap items-center justify-between gap-3">
            <h1 className="min-w-0 truncate text-xl font-semibold">{title}</h1>
            <div className="flex items-center gap-2">
              <Button variant="ghost" onClick={onCancel}>
                Cancel
              </Button>
              <Button type="submit" variant="primary" disabled={saving} aria-keyshortcuts="Control+Enter Meta+Enter">
                {saving && <Spinner />}
                Save
              </Button>
            </div>
          </header>

          <FormNotices form={form} />

          <Section>
            <TextField
              label="Name"
              name="name"
              required
              autoFocus={!item}
              value={draft.name}
              error={errors.name}
              onChange={(event) => form.update((next) => void (next.name = event.target.value))}
              {...privateInput}
            />
            <div className="grid grid-cols-1 gap-4 shell:grid-cols-2">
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
                <div className="flex flex-col gap-1.5">
                  <span className="text-[13px] font-medium">Organization</span>
                  <p className="flex h-10 items-center truncate text-fg-muted">{organization.name}</p>
                </div>
              )}
            </div>
            <Checkbox
              label="Favorite"
              checked={draft.favorite}
              onChange={(event) => form.update((next) => void (next.favorite = event.target.checked))}
            />
            <Checkbox
              label="Ask for the master password"
              hint="Before showing, editing or deleting this item."
              checked={draft.reprompt}
              onChange={(event) => form.update((next) => void (next.reprompt = event.target.checked))}
            />
          </Section>

          {draft.type === CipherType.Login && (
            <LoginSection form={form} draft={draft} viewPassword={item?.viewPassword ?? true} />
          )}
          {draft.type === CipherType.Card && <CardSection form={form} draft={draft} />}
          {draft.type === CipherType.Identity && <IdentitySection form={form} draft={draft} />}
          {draft.type === CipherType.SshKey && <SshKeySection draft={draft} />}

          <Section title="Notes">
            <TextAreaField
              label="Notes"
              name="notes"
              rows={5}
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

          <p className="px-1 text-[12px] text-fg-subtle">
            Press <kbd className="font-mono">Ctrl</kbd> or <kbd className="font-mono">⌘</kbd> +{" "}
            <kbd className="font-mono">Enter</kbd> to save, <kbd className="font-mono">Esc</kbd> to cancel.
          </p>
        </form>
      )}

      <Dialog
        open={blocker.status === "blocked"}
        onClose={() => blocker.reset?.()}
        title="Discard your changes?"
        description="What you changed in this item hasn't been saved."
      >
        <DialogActions>
          <Button autoFocus onClick={() => blocker.reset?.()}>
            Keep editing
          </Button>
          <Button variant="danger" onClick={() => blocker.proceed?.()}>
            Discard changes
          </Button>
        </DialogActions>
      </Dialog>
    </div>
  )
}

function FormNotices({ form }: { form: ItemFormState }) {
  const { save } = form
  return (
    <>
      {form.changedElsewhere && save.status !== "conflict" && (
        <p className="rounded-lg bg-warning-bg px-3 py-2 text-[13px] text-warning">
          This item was changed somewhere else after you started editing. Saving will fail; copy what you need first.
        </p>
      )}
      {save.status === "conflict" && (
        <div role="alert" className="flex flex-col gap-3 rounded-lg bg-warning-bg px-3 py-3 text-[13px] text-warning">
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
        </div>
      )}
      {save.status === "error" && (
        <p role="alert" className="rounded-lg bg-danger-bg px-3 py-2 text-[13px] text-danger">
          {save.message}
        </p>
      )}
    </>
  )
}

function LoginSection({ form, draft, viewPassword }: { form: ItemFormState; draft: ItemDraft; viewPassword: boolean }) {
  const { errors } = form
  return (
    <>
      <Section title="Login">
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
            onChange={(password) => form.update((next) => void (next.login.password = password))}
          />
        ) : (
          <LockedField label="Password" />
        )}
        {viewPassword ? (
          <SecretField
            label="Authenticator key (TOTP)"
            name="totp"
            hint="A base32 key, an otpauth:// URI or a steam:// key."
            value={draft.login.totp}
            error={errors["login.totp"]}
            onChange={(event) => form.update((next) => void (next.login.totp = event.target.value))}
          />
        ) : (
          <LockedField label="Authenticator key (TOTP)" />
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
          <div className="grid grid-cols-1 gap-4 shell:grid-cols-2">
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
