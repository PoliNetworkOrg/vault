/**
 * Reading and writing an item's version history, an encrypted attachment encrypted exactly as Bitwarden clients
 * encrypt attachments, so that every Bitwarden client keeps it through its own edits, shares it with everyone who can
 * see the item, and moves it with the item through the trash.
 *
 *   attachment key  64 random bytes, encrypted with the item's key (its cipher key, else its owner's key)
 *   file name       `HISTORY_FILE_NAME`, encrypted with the item's key
 *   contents        the JSON of `HistoryFile`, encrypted with the attachment key (`encryptArrayBuffer`)
 *
 * Uploads use Vaultwarden's v2 attachment API: `POST /api/ciphers/{id}/attachment/v2` creates the record and
 * `POST /api/ciphers/{id}/attachment/{attachmentId}` stores the bytes. Attachments don't change the item's revision
 * date, so writing the history doesn't trip the revision check of the edit that follows.
 */
import { ApiError } from "@/lib/api/client"
import type { Cipher, CipherAttachment } from "@/lib/api/types"
import { decryptArrayBuffer, encryptArrayBuffer, encryptedArrayBufferLength } from "@/lib/crypto/enc-array-buffer"
import { DecryptionError, decryptBytes, decryptString, encryptBytes, encryptString } from "@/lib/crypto/enc-string"
import { type Bytes, bytesToUtf8, utf8ToBytes } from "@/lib/crypto/encoding"
import { type SymmetricKey, importAuthenticatedKey, takeAuthenticatedKey } from "@/lib/crypto/symmetric-key"
import { authedFetch } from "@/lib/session"

import {
  HISTORY_FILE_NAME,
  type HistoryAuthor,
  HistoryFormatError,
  type HistoryVersion,
  type ItemSnapshot,
  MIN_VERSIONS,
  NewerHistoryError,
  addVersion,
  historyLimits,
  mergeVersions,
  parseHistoryFile,
  serializeHistoryFile,
} from "./history"

const SAFE_ID = /^[A-Za-z0-9-]{1,64}$/

const cipherPath = (id: string) => `/api/ciphers/${encodeURIComponent(id)}`
const attachmentPath = (cipherId: string, attachmentId: string) =>
  `${cipherPath(cipherId)}/attachment/${encodeURIComponent(attachmentId)}`

// ---------------------------------------------------------------------------------------------------------------
// Attachments

/**
 * The same-origin path to download an attachment from, taken from the server's answer. Only the download token is
 * used; the host and path are this client's own, so a server can't point the download anywhere else.
 */
export function attachmentDownloadPath(url: string, cipherId: string, attachmentId: string): string {
  if (!SAFE_ID.test(cipherId) || !SAFE_ID.test(attachmentId)) throw new Error("Unexpected attachment id")
  let parsed: URL
  try {
    parsed = new URL(url, "https://vault.invalid")
  } catch {
    throw new Error("Unexpected attachment location")
  }
  const expected = `/attachments/${cipherId}/${attachmentId}`
  if (!parsed.pathname.endsWith(expected)) throw new Error("Unexpected attachment location")
  const token = parsed.searchParams.get("token")
  if (!token || token.length > 4096 || !/^[A-Za-z0-9._-]+$/.test(token)) throw new Error("Unexpected attachment token")
  return `${expected}?token=${token}`
}

async function downloadAttachment(cipherId: string, attachmentId: string, limit: number): Promise<Bytes> {
  const { url } = await authedFetch<{ url?: unknown }>(attachmentPath(cipherId, attachmentId))
  if (typeof url !== "string") throw new Error("The server didn't say where the attachment is")
  const response = await fetch(attachmentDownloadPath(url, cipherId, attachmentId))
  if (!response.ok) throw new ApiError(response.status, `The server answered with status ${response.status}`, null)
  const length = Number(response.headers.get("Content-Length"))
  if (length > limit) throw new HistoryFormatError("Invalid history file: too large")
  const bytes = new Uint8Array(await response.arrayBuffer())
  if (bytes.length > limit) throw new HistoryFormatError("Invalid history file: too large")
  return bytes
}

/** Reads and decrypts an attachment of the item, verifying its MAC. */
export async function readAttachment(
  cipherId: string,
  attachment: Pick<CipherAttachment, "id" | "key">,
  itemKey: SymmetricKey,
  limit: number
): Promise<Bytes> {
  if (!attachment.key) throw new DecryptionError("Attachment without its own key")
  const key = await takeAuthenticatedKey(await decryptBytes(attachment.key, itemKey))
  return decryptArrayBuffer(await downloadAttachment(cipherId, attachment.id, limit), key)
}

/** Encrypts and uploads a file as a new attachment of the item; returns the attachment's id. */
export async function uploadAttachment(
  cipherId: string,
  fileName: string,
  contents: Bytes,
  itemKey: SymmetricKey
): Promise<string> {
  const raw = crypto.getRandomValues(new Uint8Array(64))
  const [key, encryptedName, data] = await Promise.all([
    encryptBytes(raw, itemKey),
    encryptString(fileName, itemKey),
    importAuthenticatedKey(raw).then((attachmentKey) => encryptArrayBuffer(contents, attachmentKey)),
  ]).finally(() => raw.fill(0))
  const created = await authedFetch<{ attachmentId?: unknown; fileUploadType?: unknown }>(
    `${cipherPath(cipherId)}/attachment/v2`,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ key, fileName: encryptedName, fileSize: data.length, adminRequest: false }),
    }
  )
  const id = created.attachmentId
  if (typeof id !== "string" || !SAFE_ID.test(id)) throw new Error("The server answered with an unexpected attachment")
  try {
    // 0 is a direct upload to the server itself; anything else (Bitwarden's cloud storage) isn't supported.
    if (created.fileUploadType !== 0) throw new Error("This server stores attachments in a way the client can't use")
    const form = new FormData()
    form.append("data", new Blob([data], { type: "application/octet-stream" }), encryptedName)
    await authedFetch(attachmentPath(cipherId, id), { method: "POST", body: form })
  } catch (error) {
    // Don't leave an empty record behind.
    await deleteAttachment(cipherId, id).catch((cleanup: unknown) => console.error(cleanup))
    throw error
  }
  return id
}

export async function deleteAttachment(cipherId: string, attachmentId: string): Promise<void> {
  await authedFetch(attachmentPath(cipherId, attachmentId), { method: "DELETE" })
}

// ---------------------------------------------------------------------------------------------------------------
// History files

/** The item's attachments that are history files, found by their decrypted name. */
export async function historyAttachments(cipher: Cipher, key: SymmetricKey): Promise<CipherAttachment[]> {
  const found: CipherAttachment[] = []
  for (const attachment of cipher.attachments ?? []) {
    if (typeof attachment.id !== "string" || !SAFE_ID.test(attachment.id) || !attachment.fileName) continue
    try {
      if ((await decryptString(attachment.fileName, key)) === HISTORY_FILE_NAME) found.push(attachment)
    } catch (error) {
      // Another attachment this key can't open: not ours to judge.
      console.error(error)
    }
  }
  return found
}

export interface LoadedHistory {
  /** Every version from the files that could be read, merged, newest first. Not yet filtered for display. */
  versions: HistoryVersion[]
  /** Files whose versions are in `versions`, or that can never be read (bad MAC, bad format): the next write
   *  replaces them. Files that failed for a passing reason (network) or come from a newer client stay. */
  replaceable: string[]
  /** Some history file couldn't be read. */
  damaged: boolean
  /** Some history file was written by a newer version of this client. */
  newer: boolean
}

export async function loadHistory(cipher: Cipher, key: SymmetricKey): Promise<LoadedHistory> {
  const files = (await historyAttachments(cipher, key)).slice(0, historyLimits.files)
  const lists: HistoryVersion[][] = []
  const replaceable: string[] = []
  let damaged = false
  let newer = false
  for (const file of files) {
    if (Number(file.size) > historyLimits.fileBytes) {
      damaged = true
      continue
    }
    try {
      const bytes = await readAttachment(cipher.id, file, key, historyLimits.fileBytes)
      lists.push(parseHistoryFile(bytesToUtf8(bytes), cipher.id))
      replaceable.push(file.id)
    } catch (error) {
      if (error instanceof NewerHistoryError) {
        newer = true
        continue
      }
      console.error(error)
      damaged = true
      if (error instanceof DecryptionError || error instanceof HistoryFormatError) replaceable.push(file.id)
    }
  }
  return { versions: mergeVersions(...lists), replaceable, damaged, newer }
}

export class HistoryTooLargeError extends Error {}

/** A history file written for an edit that hasn't been sent yet. */
export interface PendingHistory {
  cipherId: string
  /** The new file, holding the state the edit replaces and everything from the files it was merged from. */
  fileId: string
  /** The files merged into the new one: deleted once the edit has landed. */
  replaced: string[]
}

export interface PrepareHistoryOptions {
  /** The item as the server has it right now, checked against the revision being edited. */
  current: Cipher
  /** The key that encrypts the item now: it reads the existing history files. */
  key: SymmetricKey
  /** The key the item has once the edit lands, which the new file is written under; `key` when it doesn't change. */
  writeKey?: SymmetricKey
  /** The item's values before the edit. */
  before: ItemSnapshot
  author: HistoryAuthor
  now: Date
}

/**
 * Step 1 of an edit: uploads a new history file with the state the edit is about to replace. The old files stay until
 * the edit has landed (`commitHistory`); if it doesn't, the new file is removed (`discardHistory`). Should the cleanup
 * itself fail, the new entry's revision is still the item's revision, and readers don't show it (`visibleVersions`).
 */
export async function prepareHistory({
  current,
  key,
  writeKey = key,
  before,
  author,
  now,
}: PrepareHistoryOptions): Promise<PendingHistory> {
  const loaded = await loadHistory(current, key)
  const version: HistoryVersion = {
    id: crypto.randomUUID(),
    revisionDate: current.revisionDate,
    replacedAt: now.toISOString(),
    author,
    snapshot: before,
  }
  let versions = addVersion(loaded.versions, version, now)
  let contents = utf8ToBytes(serializeHistoryFile(current.id, versions))
  // An oversized file (long notes in many versions) drops its oldest versions, down to the minimum kept.
  while (encryptedArrayBufferLength(contents.length) > historyLimits.fileBytes && versions.length > MIN_VERSIONS) {
    versions = versions.slice(0, -1)
    contents = utf8ToBytes(serializeHistoryFile(current.id, versions))
  }
  if (encryptedArrayBufferLength(contents.length) > historyLimits.fileBytes) {
    throw new HistoryTooLargeError("The item's history is too large to store")
  }
  const fileId = await uploadAttachment(current.id, HISTORY_FILE_NAME, contents, writeKey)
  return { cipherId: current.id, fileId, replaced: loaded.replaceable }
}

/** Step 3 after a landed edit: the new file replaces the old ones. Best effort; readers merge leftovers. */
export async function commitHistory(pending: PendingHistory): Promise<void> {
  for (const id of pending.replaced) {
    await deleteAttachment(pending.cipherId, id).catch((error: unknown) => console.error(error))
  }
}

/**
 * History files this page uploaded for an edit that was refused and couldn't delete, by item id: retried at the
 * item's next edit or move (`removeOrphanedHistory`). Memory only, and ids only. Such a file is under the item key the
 * refused edit would have given the item, which never landed: no one can open it, and the move guard refuses an item
 * holding it as an attachment it can't check, so the item would stay keyless and unmovable for good.
 */
const orphaned = new Map<string, Set<string>>()

/** Step 3 after a refused edit: the new file goes, so no version claims a change that never happened. */
export async function discardHistory(pending: PendingHistory): Promise<void> {
  try {
    await deleteAttachment(pending.cipherId, pending.fileId)
  } catch (error) {
    console.error(error)
    orphaned.set(pending.cipherId, (orphaned.get(pending.cipherId) ?? new Set()).add(pending.fileId))
  }
}

/**
 * Deletes, again, the history files of this item that `discardHistory` couldn't delete, where the server still lists
 * them, and returns `attachments` without those now gone. Only ids this page uploaded itself and meant to delete are
 * ever retried; one that still can't be deleted is tried again next time.
 */
export async function removeOrphanedHistory(
  cipherId: string,
  attachments: CipherAttachment[] | null | undefined
): Promise<CipherAttachment[] | null | undefined> {
  const ids = orphaned.get(cipherId)
  if (!ids || !attachments) return attachments
  const listed = new Set(attachments.map((attachment) => attachment.id))
  const gone = new Set<string>()
  // A snapshot: another save of the item may add a file while this waits, which `attachments` predates. It isn't
  // "no longer listed", so it stays for the next retry.
  for (const id of Array.from(ids)) {
    if (!listed.has(id)) {
      gone.add(id)
      continue
    }
    try {
      await deleteAttachment(cipherId, id)
      gone.add(id)
    } catch (error) {
      console.error(error)
    }
  }
  for (const id of gone) ids.delete(id)
  if (ids.size === 0) orphaned.delete(cipherId)
  return attachments.filter((attachment) => !gone.has(attachment.id))
}
