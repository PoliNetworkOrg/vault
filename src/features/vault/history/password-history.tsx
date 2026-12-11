import { useQueryClient } from "@tanstack/react-query"
import { RotateCcw } from "lucide-react"
import { useEffect, useState } from "react"

import { IconButton } from "@/components/ui/button"
import { errorMessage } from "@/lib/errors"
import { formatDateTime } from "@/lib/format"
import { getKeys } from "@/lib/session"
import { toast } from "@/lib/toast"
import { type Vault, type VaultItem, cipherKey, ownerKey } from "@/lib/vault/decrypt"
import { ConflictError, storeCipher } from "@/lib/vault/mutations"
import {
  type PasswordHistoryEntry,
  type RestoreTarget,
  decryptPasswordHistory,
  restoreTarget,
} from "@/lib/vault/password-history"
import { canRestoreHere, restorePasswordHistory } from "@/lib/vault/restore"
import { RestoreError } from "@/lib/vault/snapshot"

import { FieldRow } from "../field-row"
import { announceEdit } from "./undo"

/**
 * The item's previous passwords and hidden field values, newest first: masked, with Show and Copy like any secret,
 * the date each was replaced, and Restore, which puts the value back through the normal edit path (the value it
 * replaces goes into the history in turn). Decrypted into component state only, when the list is opened.
 */
export function PasswordHistoryList({ item, vault }: { item: VaultItem; vault: Vault }) {
  const queryClient = useQueryClient()
  const [entries, setEntries] = useState<PasswordHistoryEntry[] | null>(null)
  const [failed, setFailed] = useState(false)
  const [pending, setPending] = useState<number | null>(null)
  const cipher = item.encrypted

  useEffect(() => {
    let current = true
    ;(async () => {
      const key = await cipherKey(cipher, await ownerKey(cipher, vault, getKeys()))
      const decrypted = await decryptPasswordHistory(cipher, key)
      if (current) setEntries(decrypted)
    })().catch((error: unknown) => {
      console.error(error)
      if (current) setFailed(true)
    })
    return () => {
      current = false
    }
  }, [cipher, vault])

  if (failed) return <p className="px-4 py-3 text-[13px] text-danger">The password history couldn't be decrypted.</p>
  if (!entries) return null

  async function restore(index: number, entry: PasswordHistoryEntry, target: RestoreTarget) {
    setPending(index)
    try {
      const edit = await restorePasswordHistory(item, vault, entry.value, target)
      await storeCipher(queryClient, edit.cipher)
      announceEdit(
        queryClient,
        item,
        edit,
        target.kind === "password" ? "Password restored." : `${target.name} restored.`
      )
    } catch (error) {
      console.error(error)
      toast({
        tone: "error",
        title:
          error instanceof ConflictError
            ? "Couldn't restore: the item changed somewhere else. Sync and try again."
            : `Couldn't restore. ${error instanceof RestoreError ? error.message : errorMessage(error, "action")}`,
      })
    } finally {
      setPending(null)
    }
  }

  return (
    <PasswordHistoryRows
      item={item}
      entries={entries}
      restorable={canRestoreHere(item, vault)}
      pending={pending}
      onRestore={(index, entry, target) => void restore(index, entry, target)}
    />
  )
}

/** The rows of the password history, every value behind Show like any secret. */
export function PasswordHistoryRows({
  item,
  entries,
  restorable,
  pending,
  onRestore,
}: {
  item: VaultItem
  entries: PasswordHistoryEntry[]
  restorable: boolean
  pending: number | null
  onRestore: (index: number, entry: PasswordHistoryEntry, target: RestoreTarget) => void
}) {
  return (
    <dl className="divide-y">
      {entries.map((entry, index) => {
        const target = restoreTarget(entry.value, item)
        const name = target?.kind === "field" ? target.name : target ? "Password" : "Previous value"
        const value = target?.kind === "field" ? target.value : entry.value
        const date = formatDateTime(entry.lastUsedDate)
        return (
          <FieldRow
            key={`${index}-${entry.lastUsedDate}`}
            label={date ? `${name} · replaced ${date}` : name}
            name={
              target?.kind === "field"
                ? `Previous value of ${target.name}`
                : target
                  ? "Previous password"
                  : "Previous value"
            }
            value={value || " "}
            kind="secret"
            actions={
              restorable &&
              target && (
                <IconButton
                  label={`Restore this ${target.kind === "password" ? "password" : "value"}`}
                  disabled={pending !== null}
                  onClick={() => onRestore(index, entry, target)}
                >
                  <RotateCcw />
                </IconButton>
              )
            }
          />
        )
      })}
    </dl>
  )
}
