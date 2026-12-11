import { ArrowDown, ArrowUp, Dices, Lock, Plus, Trash2 } from "lucide-react"
import { type ComponentProps, type ReactNode, type RefObject, useId, useRef, useState } from "react"

import { Button, IconButton } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import { MenuButton } from "@/components/ui/menu"
import { TextField } from "@/components/ui/text-field"
import { FieldType } from "@/lib/api/types"
import { cn } from "@/lib/cn"
import { type FieldDraft, type UriDraft, draftId } from "@/lib/vault/draft"
import type { DraftErrors } from "@/lib/vault/validate"

import { PasswordGenerator } from "./password-generator"
import { StrengthMeter } from "./strength-meter"

/**
 * Props every input in the item form shares: values typed into a vault never go to the browser's autofill history
 * or to a spell-checking service.
 */
export const privateInput = { autoComplete: "off", spellCheck: false, autoCapitalize: "off", autoCorrect: "off" }

/** A titled group of fields. */
export function Section({ title, children }: { title?: string; children: ReactNode }) {
  return (
    <fieldset className="flex min-w-0 flex-col">
      {title && <legend className="mb-2 px-1 text-sm font-semibold">{title}</legend>}
      <div className="flex flex-col gap-4 rounded-pn-5 border bg-surface p-4">{children}</div>
    </fieldset>
  )
}

/**
 * A text input with buttons beside it, top-aligned with the input whatever the label or error below. A row's buttons
 * (move, remove) go under the input in a narrow pane, where three 44px targets would leave the input too little room.
 */
function WithButtons({ children, buttons, row }: { children: ReactNode; buttons: ReactNode; row?: boolean }) {
  return (
    <div
      data-row={row || undefined}
      className={cn("flex items-start gap-1", row && "@max-md:flex-col @max-md:items-stretch")}
    >
      <div className="min-w-0 flex-1">{children}</div>
      <div className={cn("mt-[26px] flex shrink-0 items-center", row && "@max-md:mt-0 @max-md:self-end")}>
        {buttons}
      </div>
    </div>
  )
}

/** A value that starts hidden, with a button inside the field to show it. */
export function SecretField(props: Omit<ComponentProps<typeof TextField>, "type">) {
  return <TextField type="password" revealable {...privateInput} {...props} />
}

/** The login password: shown on request, with the generator and a strength meter under it. */
export function PasswordInput({
  value,
  onChange,
  error,
  userInputs,
}: {
  value: string
  onChange: (value: string) => void
  error?: string
  /** The item's name, username and websites, which weaken a password that contains them. */
  userInputs: string[]
}) {
  const [generating, setGenerating] = useState(false)
  const meterId = useId()
  return (
    <div className="flex flex-col gap-2">
      <TextField
        label="Password"
        name="password"
        type="password"
        revealable
        value={value}
        error={error}
        aria-describedby={value ? meterId : undefined}
        onChange={(event) => onChange(event.target.value)}
        inputClassName="font-mono"
        trailing={
          <IconButton
            label="Generate a password"
            size="sm"
            aria-expanded={generating}
            onClick={() => setGenerating(!generating)}
            className="pointer-coarse:size-11"
          >
            <Dices />
          </IconButton>
        }
        {...privateInput}
      />
      <StrengthMeter id={meterId} password={value} userInputs={userInputs} />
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
      <p className="flex h-10 items-center gap-2 rounded-pn-3 border border-dashed border-line-strong px-3 text-fg-muted">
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
                // A value the user types is theirs: it gets a checksum on save, even in a restored entry.
                uris.map(({ unvouched, ...candidate }) =>
                  candidate.id === entry.id
                    ? { ...candidate, value: event.target.value }
                    : { ...candidate, ...(unvouched && { unvouched }) }
                )
              )
            }
            {...privateInput}
          />
        </WithButtons>
      ))}
      <Button
        size="sm"
        variant="ghost"
        data-add
        className="self-start px-2.5 text-accent hover:text-accent"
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
              <span className="text-[13px] font-medium text-fg-muted">{fieldTypeLabels[field.type] ?? "Field"}</span>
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
        tooltip={false}
        className="inline-flex h-8 items-center gap-2 self-start rounded-pn-3 px-2.5 text-[13px] font-medium text-accent transition-colors duration-[120ms] hover:bg-hover pointer-coarse:h-11 [&_svg]:size-4"
      >
        <Plus aria-hidden /> Add field
      </MenuButton>
    </div>
  )
}
