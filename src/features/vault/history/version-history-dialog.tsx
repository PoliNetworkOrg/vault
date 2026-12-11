import { useQuery, useQueryClient } from "@tanstack/react-query"
import { Eye, History, Lock, RotateCcw } from "lucide-react"
import { useEffect, useState } from "react"

import { Button, IconButton } from "@/components/ui/button"
import { Dialog } from "@/components/ui/dialog"
import { EmptyState } from "@/components/ui/empty-state"
import { InlineAlert } from "@/components/ui/inline-alert"
import { Spinner } from "@/components/ui/spinner"
import { cn } from "@/lib/cn"
import { errorMessage } from "@/lib/errors"
import { formatDateTime } from "@/lib/format"
import type { Vault, VaultItem } from "@/lib/vault/decrypt"
import { type DiffRow, type HistoryVersion, MAX_VERSIONS, MIN_VERSIONS, diffSnapshots } from "@/lib/vault/history"
import { ConflictError, storeCipher } from "@/lib/vault/mutations"
import { canRestoreHere, loadItemHistory, restoreVersion } from "@/lib/vault/restore"
import { RestoreError } from "@/lib/vault/snapshot"

import { MASK, SecretText } from "../field-row"
import { ServerActivity } from "./server-activity"
import { announceEdit } from "./undo"

const otherApps = "Changes made in other apps aren't recorded here."

/** A revealed value is hidden again when the tab is hidden, like the item's own values. */
function useRevealed(): [boolean, (revealed: boolean) => void] {
  const [revealed, setRevealed] = useState(false)
  useEffect(() => {
    if (!revealed) return
    const onVisibility = () => {
      if (document.hidden) setRevealed(false)
    }
    document.addEventListener("visibilitychange", onVisibility)
    return () => document.removeEventListener("visibilitychange", onVisibility)
  }, [revealed])
  return [revealed, setRevealed]
}

function Value({ row, value, revealed, hidden }: { row: DiffRow; value: string; revealed: boolean; hidden: boolean }) {
  if (value === "") return <span className="text-fg-muted">Not set</span>
  if (hidden) {
    return (
      <span className="inline-flex items-center gap-1.5 text-fg-muted">
        <Lock aria-hidden className="size-3.5" /> Hidden by your organization
      </span>
    )
  }
  if (row.kind === "secret") {
    return revealed ? (
      <span className="font-mono [overflow-wrap:anywhere]">
        <SecretText value={value} />
      </span>
    ) : (
      <span className="font-mono tracking-[0.15em]" aria-label="Hidden">
        {MASK}
      </span>
    )
  }
  return (
    <span
      className={cn(
        "[overflow-wrap:anywhere]",
        (row.kind === "multiline" || row.kind === "list") && "whitespace-pre-wrap"
      )}
    >
      {value}
    </span>
  )
}

function DiffRowView({
  row,
  orgHidden,
  restorable,
  pending,
  onRestore,
}: {
  row: DiffRow
  /** The viewer may not see this value at all. */
  orgHidden: boolean
  restorable: boolean
  pending: boolean
  onRestore: () => void
}) {
  const [revealed, setRevealed] = useRevealed()
  const secret = row.kind === "secret" && !orgHidden
  return (
    <div className="flex items-start gap-2 py-3 pr-2 pl-4">
      <div className="flex min-w-0 flex-1 flex-col gap-1.5">
        <dt className="text-[12px] text-fg-muted">{row.label}</dt>
        <dd className="grid grid-cols-1 gap-1.5 text-sm shell:grid-cols-2 shell:gap-4">
          <div className="flex min-w-0 flex-col gap-0.5">
            <span className="text-[12px] text-fg-muted">This version</span>
            <Value row={row} value={row.before} revealed={revealed} hidden={orgHidden} />
          </div>
          <div className="flex min-w-0 flex-col gap-0.5">
            <span className="text-[12px] text-fg-muted">Now</span>
            <Value row={row} value={row.after} revealed={revealed} hidden={orgHidden} />
          </div>
        </dd>
      </div>
      <div className="flex shrink-0 items-center gap-0.5">
        {secret && (
          <IconButton
            label={`Show ${row.label.toLowerCase()}`}
            pressed={revealed}
            onClick={() => setRevealed(!revealed)}
          >
            <Eye className={cn(revealed && "text-accent")} />
          </IconButton>
        )}
        {restorable && (
          <IconButton
            label={`Restore ${row.label.toLowerCase()} from this version`}
            disabled={pending}
            onClick={onRestore}
          >
            <RotateCcw />
          </IconButton>
        )}
      </div>
    </div>
  )
}

function versionAuthor(version: HistoryVersion, vault: Vault): string {
  if (version.author.id === vault.userId) return "you"
  return version.author.email ?? "another account"
}

/**
 * The item's earlier versions: one per change made in this app, each the item as it was before that change, by
 * whom and when. A version is compared with the item as it is now, secrets masked until shown, and can be restored
 * whole or one value at a time. A restore is an edit like any other: it adds a version and can be undone.
 */
export function VersionHistoryDialog({ item, vault, onClose }: { item: VaultItem; vault: Vault; onClose: () => void }) {
  const queryClient = useQueryClient()
  const history = useQuery({
    queryKey: ["item-history", item.id, item.revisionDate],
    queryFn: () => loadItemHistory(item, vault),
    staleTime: 0,
    gcTime: 0,
    retry: false,
  })
  const [selectedId, setSelectedId] = useState<string | null>(null)
  const [pending, setPending] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)

  // The server's copy is newer than the vault's (an edit elsewhere since the last sync): restores build on it.
  const fresh = history.data?.cipher
  useEffect(() => {
    if (fresh && fresh.revisionDate !== item.revisionDate) {
      storeCipher(queryClient, fresh).catch((caught: unknown) => console.error(caught))
    }
  }, [fresh, item.revisionDate, queryClient])

  const data = history.data
  const versions = data?.versions ?? []
  const selected = versions.find((version) => version.id === selectedId) ?? versions[0]
  const rows = data && selected ? diffSnapshots(selected.snapshot, data.current, { folders: vault.folders }) : []
  const restorable = canRestoreHere(item, vault) && fresh?.revisionDate === item.revisionDate

  async function restore(version: HistoryVersion, row: DiffRow | null) {
    setPending(row?.path ?? "all")
    setError(null)
    try {
      const edit = await restoreVersion(item, vault, version.snapshot, row?.path ?? "all")
      await storeCipher(queryClient, edit.cipher)
      announceEdit(queryClient, item, edit, row ? `${row.label} restored.` : "Version restored.")
      if (!row) onClose()
    } catch (caught) {
      console.error(caught)
      setError(
        caught instanceof ConflictError
          ? "The item changed somewhere else. Close this, sync and try again."
          : caught instanceof RestoreError
            ? caught.message
            : errorMessage(caught, "action")
      )
    } finally {
      setPending(null)
    }
  }

  return (
    <Dialog open onClose={onClose} title="Version history" description={otherApps} size="lg" closeButton>
      {history.isPending ? (
        <p role="status" className="flex items-center gap-2 text-fg-muted">
          <Spinner /> Loading the history…
        </p>
      ) : history.error ? (
        <InlineAlert>The history couldn't be loaded. {errorMessage(history.error, "generic")}</InlineAlert>
      ) : (
        <div className="flex flex-col gap-4">
          {data?.damaged && (
            <InlineAlert tone="warning">
              Part of this item's history couldn't be read, so some versions may be missing.
            </InlineAlert>
          )}
          {data?.newer && (
            <InlineAlert tone="info">
              Some versions were saved by a newer version of this app and aren't shown.
            </InlineAlert>
          )}
          {item.deletedDate && (
            <InlineAlert tone="info">Restore the item from the trash to restore a version.</InlineAlert>
          )}
          {!item.canEdit && !item.deletedDate && (
            <InlineAlert tone="info">Read only: you can look at earlier versions but not restore them.</InlineAlert>
          )}
          {item.canEdit && !item.viewPassword && (
            <InlineAlert tone="info">
              Your organization hides this item's passwords, so versions can't be restored here.
            </InlineAlert>
          )}
          {error && <InlineAlert>{error}</InlineAlert>}

          {versions.length === 0 ? (
            <EmptyState icon={History} title="No earlier versions yet" className="py-2">
              A version is kept each time the item is changed in this app.
            </EmptyState>
          ) : (
            <div className="grid grid-cols-1 gap-4 shell:grid-cols-[200px_1fr]">
              <ol aria-label="Versions" className="flex max-h-48 flex-col gap-1 overflow-y-auto shell:max-h-[60vh]">
                {versions.map((version, index) => {
                  const current = version.id === selected?.id
                  return (
                    <li key={version.id}>
                      <button
                        type="button"
                        aria-current={current ? "true" : undefined}
                        onClick={() => setSelectedId(version.id)}
                        className={cn(
                          "flex w-full flex-col items-start rounded-pn-3 px-3 py-2 text-left transition-colors duration-[120ms]",
                          current ? "bg-row-selected" : "hover:bg-hover"
                        )}
                      >
                        <span className="text-sm font-medium tabular-nums">{formatDateTime(version.replacedAt)}</span>
                        <span className="w-full truncate text-[12px] text-fg-muted">
                          {index === 0 ? "Before the last change" : "Before a change"} by{" "}
                          {versionAuthor(version, vault)}
                        </span>
                      </button>
                    </li>
                  )
                })}
              </ol>

              {selected && (
                <section aria-label="Differences from now" className="flex min-w-0 flex-col gap-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <p className="text-[13px] text-fg-muted">
                      The item before{" "}
                      {versionAuthor(selected, vault) === "you" ? "your" : `${versionAuthor(selected, vault)}'s`} change
                      of <span className="tabular-nums">{formatDateTime(selected.replacedAt)}</span>
                    </p>
                    {restorable && rows.length > 0 && (
                      <Button
                        size="sm"
                        variant="primary"
                        loading={pending === "all"}
                        disabled={pending !== null}
                        onClick={() => void restore(selected, null)}
                      >
                        <RotateCcw /> Restore this version
                      </Button>
                    )}
                  </div>
                  {rows.length === 0 ? (
                    <p className="rounded-pn-5 border bg-surface px-4 py-3 text-sm text-fg-muted">
                      Same as the item now.
                    </p>
                  ) : (
                    <dl className="divide-y overflow-hidden rounded-pn-5 border bg-surface">
                      {rows.map((row) => (
                        <DiffRowView
                          key={`${selected.id}-${row.path}`}
                          row={row}
                          orgHidden={row.orgHidden && !item.viewPassword}
                          restorable={restorable}
                          pending={pending !== null}
                          onRestore={() => void restore(selected, row)}
                        />
                      ))}
                    </dl>
                  )}
                </section>
              )}
            </div>
          )}

          <p className="text-[12px] text-fg-muted">
            Up to {MAX_VERSIONS} versions are kept for 180 days; the {MIN_VERSIONS} most recent are always kept.
          </p>
          {item.organizationId && <ServerActivity item={item} />}
        </div>
      )}
    </Dialog>
  )
}
