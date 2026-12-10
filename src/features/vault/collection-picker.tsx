import { CircleAlert, Lock } from "lucide-react"
import { useId } from "react"

import { cn } from "@/lib/cn"
import type { Vault } from "@/lib/vault/decrypt"
import { collectionTree, flattenTree } from "@/lib/vault/organizations"

/**
 * The collections an item is in, as checkboxes nested like the sidebar. Only collections this account can add items
 * to can be ticked; one the item is in but this account can't change stays shown, ticked and locked, so nothing is
 * taken out of it by accident.
 */
export function CollectionPicker({
  vault,
  organizationId,
  value,
  onChange,
  locked = [],
  error,
  legend = "Collections",
}: {
  vault: Vault
  organizationId: string
  value: readonly string[]
  onChange: (ids: string[]) => void
  /** Collections the item is in that this account can't change. */
  locked?: readonly string[]
  error?: string | null
  legend?: string
}) {
  const id = useId()
  const nodes = flattenTree(
    collectionTree(
      vault.collections.filter(
        (collection) =>
          collection.organizationId === organizationId && (!collection.readOnly || locked.includes(collection.id))
      )
    )
  )

  return (
    <fieldset
      aria-describedby={error ? `${id}-error` : `${id}-hint`}
      aria-invalid={error ? true : undefined}
      className="flex min-w-0 flex-col gap-1.5"
    >
      <legend className="mb-1.5 text-[13px] font-medium">{legend}</legend>
      {nodes.length === 0 ? (
        <p className="text-[13px] text-fg-muted">There's no collection here you can add items to.</p>
      ) : (
        <ul
          className={cn(
            "flex max-h-64 flex-col overflow-y-auto rounded-pn-3 border bg-surface py-1",
            error ? "border-danger-solid" : "border-line-strong"
          )}
        >
          {nodes.map((node) => {
            const isLocked = locked.includes(node.collection.id)
            const checked = isLocked || value.includes(node.collection.id)
            const inputId = `${id}-${node.collection.id}`
            return (
              <li key={node.collection.id}>
                <label
                  htmlFor={inputId}
                  title={node.collection.name}
                  className={cn(
                    "flex min-h-9 items-center gap-2.5 pr-3 text-sm pointer-coarse:min-h-11",
                    isLocked ? "text-fg-muted" : "cursor-pointer hover:bg-hover"
                  )}
                  style={{ paddingLeft: 12 + node.depth * 20 }}
                >
                  <input
                    id={inputId}
                    type="checkbox"
                    checked={checked}
                    disabled={isLocked}
                    onChange={(event) =>
                      onChange(
                        event.target.checked
                          ? [...value, node.collection.id]
                          : value.filter((entry) => entry !== node.collection.id)
                      )
                    }
                    className="size-4 shrink-0 accent-[var(--pn-accent-solid)]"
                  />
                  <span className="min-w-0 flex-1 truncate">{node.label}</span>
                  {isLocked && (
                    <span className="flex shrink-0 items-center gap-1 text-[12px]">
                      <Lock aria-hidden className="size-3" /> Can't change
                    </span>
                  )}
                  {!isLocked && node.collection.hidePasswords && (
                    <span className="shrink-0 text-[12px] text-fg-muted">Passwords hidden</span>
                  )}
                </label>
              </li>
            )
          })}
        </ul>
      )}
      {error ? (
        <p id={`${id}-error`} role="alert" className="flex items-start gap-1.5 text-[13px] text-danger">
          <CircleAlert aria-hidden className="mt-0.5 size-3.5 shrink-0" />
          {error}
        </p>
      ) : (
        <p id={`${id}-hint`} className="text-[13px] text-fg-muted">
          Everyone with access to a ticked collection can see the item.
        </p>
      )}
    </fieldset>
  )
}
