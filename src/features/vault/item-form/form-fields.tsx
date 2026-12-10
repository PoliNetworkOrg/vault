import { ArrowDown, ArrowUp, Eye, EyeOff, Lock, Plus, Trash2, WandSparkles } from "lucide-react"
import { type ComponentProps, type ReactNode, type RefObject, useRef, useState } from "react"

import { Button, IconButton } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import { MenuButton } from "@/components/ui/menu"
import { TextField } from "@/components/ui/text-field"
import { FieldType } from "@/lib/api/types"
import { cn } from "@/lib/cn"
import { type FieldDraft, type UriDraft, draftId } from "@/lib/vault/draft"
import type { DraftErrors } from "@/lib/vault/validate"

import { PasswordGenerator } from "./password-generator"

/**
 * Props every input in the item form shares: values typed into a vault never go to the browser's autofill history
 * or to a spell-checking service.
 */
export const privateInput = { autoComplete: "off", spellCheck: false, autoCapitalize: "off", autoCorrect: "off" }

/** A titled group of fields. */
export function Section({ title, children }: { title?: string; children: ReactNode }) {
  return (
    <fieldset className="flex min-w-0 flex-col gap-4">
      {title && <legend className="mb-3 px-1 text-[13px] font-medium text-fg-muted">{title}</legend>}
      <div className="flex flex-col gap-4 rounded-xl border bg-surface p-4">{children}</div>
    </fieldset>
  )
}

/** A text input with buttons beside it, top-aligned with the input whatever the label or error below. */
function WithButtons({ children, buttons, row }: { children: ReactNode; buttons: ReactNode; row?: boolean }) {
  return (
    <div data-row={row || undefined} className="flex items-start gap-1">
      <div className="min-w-0 flex-1">{children}</div>
      <div className="mt-[26px] flex shrink-0 items-center">{buttons}</div>
    </div>
  )
}

/** A value that starts hidden, with a button to show it. */
export function SecretField({ label, ...props }: Omit<ComponentProps<typeof TextField>, "type">) {
  const [revealed, setRevealed] = useState(false)
  return (
    <WithButtons
      buttons={
        <IconButton
          label={revealed ? `Hide ${label.toLowerCase()}` : `Show ${label.toLowerCase()}`}
          onClick={() => setRevealed(!revealed)}
        >
          {revealed ? <EyeOff /> : <Eye />}
        </IconButton>
      }
    >
      <TextField label={label} type={revealed ? "text" : "password"} {...privateInput} {...props} />
    </WithButtons>
  )
}

/** The login password, with the generator. */
export function PasswordInput({
  value,
  onChange,
  error,
}: {
  value: string
  onChange: (value: string) => void
  error?: string
}) {
  const [revealed, setRevealed] = useState(false)
  const [generating, setGenerating] = useState(false)
  return (
    <div className="flex flex-col gap-3">
      <WithButtons
        buttons={
          <>
            <IconButton label={revealed ? "Hide password" : "Show password"} onClick={() => setRevealed(!revealed)}>
              {revealed ? <EyeOff /> : <Eye />}
            </IconButton>
            <IconButton
              label="Generate a password"
              aria-expanded={generating}
              onClick={() => setGenerating(!generating)}
            >
              <WandSparkles />
            </IconButton>
          </>
        }
      >
        <TextField
          label="Password"
          name="password"
          type={revealed ? "text" : "password"}
          value={value}
          error={error}
          onChange={(event) => onChange(event.target.value)}
          {...privateInput}
        />
      </WithButtons>
      {generating && (
        <PasswordGenerator
          onClose={() => setGenerating(false)}
          onUse={(password) => {
            onChange(password)
            setGenerating(false)
          }}
        />
      )}
    </div>
  )
}

/** A value the organization doesn't let this member see: shown as locked, kept as it is. */
export function LockedField({ label }: { label: string }) {
  return (
    <div className="flex flex-col gap-1.5">
      <span className="text-[13px] font-medium">{label}</span>
      <p className="flex h-10 items-center gap-2 rounded-lg border border-dashed px-3 text-fg-muted">
        <Lock aria-hidden className="size-4" /> Hidden by your organization
      </p>
    </div>
  )
}

/**
 * After a row is removed its button is gone, and focus would fall back to the page, where the form's keyboard
 * shortcuts no longer reach. Focus moves to the row that took its place, else the previous one, else the add button.
 */
function focusAfterRemoval(list: RefObject<HTMLDivElement | null>, index: number) {
  requestAnimationFrame(() => {
    const rows = list.current?.querySelectorAll<HTMLElement>("[data-row]") ?? []
    const row = rows[Math.min(index, rows.length - 1)]
    const target =
      row?.querySelector<HTMLElement>("input, textarea, select") ??
      list.current?.querySelector<HTMLElement>("[data-add]")
    target?.focus()
  })
}

function moveTo<T>(list: T[], from: number, to: number): T[] {
  if (to < 0 || to >= list.length) return list
  const next = [...list]
  const [entry] = next.splice(from, 1)
  next.splice(to, 0, entry!)
  return next
}

/** Buttons to move a row up or down and to remove it. */
function RowButtons({
  index,
  count,
  noun,
  onMove,
  onRemove,
}: {
  index: number
  count: number
  noun: string
  onMove: (to: number) => void
  onRemove: () => void
}) {
  return (
    <>
      <IconButton label={`Move ${noun} up`} size="sm" disabled={index === 0} onClick={() => onMove(index - 1)}>
        <ArrowUp />
      </IconButton>
      <IconButton
        label={`Move ${noun} down`}
        size="sm"
        disabled={index === count - 1}
        onClick={() => onMove(index + 1)}
      >
        <ArrowDown />
      </IconButton>
      <IconButton label={`Remove ${noun}`} size="sm" onClick={onRemove}>
        <Trash2 />
      </IconButton>
    </>
  )
}

export function UriList({
  uris,
  errors,
  onChange,
}: {
  uris: UriDraft[]
  errors: DraftErrors
  onChange: (uris: UriDraft[]) => void
}) {
  const listRef = useRef<HTMLDivElement>(null)
  return (
    <div ref={listRef} className="flex flex-col gap-3">
      {uris.map((entry, index) => (
        <WithButtons
          key={entry.id}
          row
          buttons={
            <RowButtons
              index={index}
              count={uris.length}
              noun={`website ${index + 1}`}
              onMove={(to) => onChange(moveTo(uris, index, to))}
              onRemove={() => {
                onChange(uris.filter((candidate) => candidate.id !== entry.id))
                focusAfterRemoval(listRef, index)
              }}
            />
          }
        >
          <TextField
            label={`Website ${index + 1}`}
            name={`uri-${index}`}
            inputMode="url"
            placeholder="example.org"
            value={entry.value}
            error={errors[`login.uris.${entry.id}`]}
            onChange={(event) =>
              onChange(
                uris.map((candidate) =>
                  candidate.id === entry.id ? { ...candidate, value: event.target.value } : candidate
                )
              )
            }
            {...privateInput}
          />
        </WithButtons>
      ))}
      <Button
        size="sm"
        data-add
        className="self-start"
        onClick={() => onChange([...uris, { id: draftId(), value: "", source: null }])}
      >
        <Plus /> Add website
      </Button>
    </div>
  )
}

const fieldTypeLabels: Record<number, string> = {
  [FieldType.Text]: "Text",
  [FieldType.Hidden]: "Hidden",
  [FieldType.Boolean]: "Checkbox",
  [FieldType.Linked]: "Linked",
}

export function CustomFieldList({
  fields,
  errors,
  viewPassword,
  onChange,
}: {
  fields: FieldDraft[]
  errors: DraftErrors
  /** False when the organization hides passwords: hidden fields can't be seen or changed, only kept. */
  viewPassword: boolean
  onChange: (fields: FieldDraft[]) => void
}) {
  const set = (id: string, patch: Partial<FieldDraft>) =>
    onChange(fields.map((field) => (field.id === id ? { ...field, ...patch } : field)))
  const listRef = useRef<HTMLDivElement>(null)
  const add = (type: number) =>
    onChange([
      ...fields,
      { id: draftId(), name: "", value: type === FieldType.Boolean ? "false" : "", type, source: null },
    ])

  return (
    <div ref={listRef} className="flex flex-col gap-3">
      {fields.map((field, index) => {
        const locked = field.type === FieldType.Hidden && !viewPassword
        const noun = `field ${field.name || index + 1}`
        const nameInput = (
          <TextField
            label="Field name"
            value={field.name}
            error={errors[`fields.${field.id}.name`]}
            onChange={(event) => set(field.id, { name: event.target.value })}
            {...privateInput}
          />
        )
        let valueInput: ReactNode
        if (locked) valueInput = <LockedField label="Value" />
        else if (field.type === FieldType.Linked) {
          valueInput = <p className="text-[13px] text-fg-muted">Linked to another field of the item. Kept as it is.</p>
        } else if (field.type === FieldType.Boolean) {
          valueInput = (
            <Checkbox
              label="Checked"
              checked={field.value === "true"}
              onChange={(event) => set(field.id, { value: event.target.checked ? "true" : "false" })}
            />
          )
        } else if (field.type === FieldType.Hidden) {
          valueInput = (
            <SecretField
              label="Value"
              value={field.value}
              error={errors[`fields.${field.id}.value`]}
              onChange={(event) => set(field.id, { value: event.target.value })}
            />
          )
        } else {
          valueInput = (
            <TextField
              label="Value"
              value={field.value}
              error={errors[`fields.${field.id}.value`]}
              onChange={(event) => set(field.id, { value: event.target.value })}
              {...privateInput}
            />
          )
        }

        return (
          <div key={field.id} data-row className={cn("flex flex-col gap-3", index > 0 && "border-t pt-3")}>
            <div className="flex items-center justify-between gap-2">
              <span className="text-[12px] font-medium tracking-wide text-fg-subtle uppercase">
                {fieldTypeLabels[field.type] ?? "Field"}
              </span>
              <div className="flex items-center">
                {!locked && (
                  <RowButtons
                    index={index}
                    count={fields.length}
                    noun={noun}
                    onMove={(to) => onChange(moveTo(fields, index, to))}
                    onRemove={() => {
                      onChange(fields.filter((candidate) => candidate.id !== field.id))
                      focusAfterRemoval(listRef, index)
                    }}
                  />
                )}
              </div>
            </div>
            {locked ? <p className="text-[13px]">{field.name || "Untitled"}</p> : nameInput}
            {valueInput}
          </div>
        )
      })}
      <MenuButton
        data-add
        label="Add field"
        align="start"
        items={[
          { label: "Text", onSelect: () => add(FieldType.Text) },
          { label: "Hidden", onSelect: () => add(FieldType.Hidden) },
          { label: "Checkbox", onSelect: () => add(FieldType.Boolean) },
        ]}
        className="inline-flex h-8 items-center gap-2 rounded-lg border border-line-strong bg-surface px-3 text-[13px] font-medium hover:bg-hover [&_svg]:size-4"
      >
        <Plus aria-hidden /> Add field
      </MenuButton>
    </div>
  )
}
