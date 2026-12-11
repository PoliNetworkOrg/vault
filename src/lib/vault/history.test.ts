import { describe, expect, it } from "vite-plus/test"

import { CipherType, FieldType } from "@/lib/api/types"

import { type ItemDraft, draftId, emptyDraft } from "./draft"
import {
  HISTORY_FORMAT,
  HISTORY_FORMAT_VERSION,
  type HistoryVersion,
  HistoryFormatError,
  MAX_VERSIONS,
  MIN_VERSIONS,
  NewerHistoryError,
  addVersion,
  applySnapshot,
  diffSnapshots,
  historyLimits,
  mergeVersions,
  parseHistoryFile,
  pruneVersions,
  serializeHistoryFile,
  visibleVersions,
} from "./history"
import { applyPasswordHistory, restoreTarget } from "./password-history"
import { RestoreError, sameSnapshot, snapshotFromDraft } from "./snapshot"

const ITEM = "7d8e3c62-6a0a-4f4b-9b0e-2b8f3d1c0a11"
const DAY = 24 * 60 * 60 * 1000
const now = new Date("2026-12-10T12:00:00.000Z")

function login(): ItemDraft {
  const draft = emptyDraft(CipherType.Login)
  draft.name = "GitHub"
  draft.login.username = "polinetwork-bot"
  draft.login.password = "old password"
  draft.login.uris = [
    { id: draftId(), value: "https://github.com/login", source: 0 },
    { id: draftId(), value: "https://github.com", source: 1 },
  ]
  draft.fields = [
    { id: draftId(), name: "PIN", value: "1234", type: FieldType.Hidden, source: 0 },
    { id: draftId(), name: "Linked", value: "", type: FieldType.Linked, source: 1 },
  ]
  return draft
}

function version(daysAgo: number, overrides: Partial<HistoryVersion> = {}): HistoryVersion {
  const replacedAt = new Date(now.getTime() - daysAgo * DAY).toISOString()
  return {
    id: crypto.randomUUID(),
    revisionDate: replacedAt,
    replacedAt,
    author: { id: "a1b2c3", email: "tester@example.org" },
    snapshot: snapshotFromDraft(login()),
    ...overrides,
  }
}

const file = (versions: unknown[], extra: Record<string, unknown> = {}) =>
  JSON.stringify({ format: HISTORY_FORMAT, version: HISTORY_FORMAT_VERSION, itemId: ITEM, versions, ...extra })

describe("history file", () => {
  it("round-trips", () => {
    const versions = [version(1), version(2)]
    expect(parseHistoryFile(serializeHistoryFile(ITEM, versions), ITEM)).toEqual(versions)
  })

  it("refuses a file of another item, a wrong format, unknown keys and bad values", () => {
    const good = version(1)
    expect(() => parseHistoryFile(serializeHistoryFile("another-item", [good]), ITEM)).toThrow(HistoryFormatError)
    expect(() => parseHistoryFile("not json", ITEM)).toThrow(HistoryFormatError)
    expect(() => parseHistoryFile(file([good], { format: "other" }), ITEM)).toThrow(HistoryFormatError)
    expect(() => parseHistoryFile(file([good], { extra: 1 }), ITEM)).toThrow(HistoryFormatError)
    expect(() => parseHistoryFile(file([{ ...good, url: "https://evil.example" }]), ITEM)).toThrow(HistoryFormatError)
    expect(() => parseHistoryFile(file([{ ...good, replacedAt: "yesterday" }]), ITEM)).toThrow(HistoryFormatError)
    expect(() => parseHistoryFile(file([{ ...good, id: "../../api" }]), ITEM)).toThrow(HistoryFormatError)
    const badFolder = { ...good, snapshot: { ...good.snapshot, folderId: "a/b" } }
    expect(() => parseHistoryFile(file([badFolder]), ITEM)).toThrow(HistoryFormatError)
    const badField = { ...good, snapshot: { ...good.snapshot, fields: [{ name: "x", value: "y", type: 9 }] } }
    expect(() => parseHistoryFile(file([badField]), ITEM)).toThrow(HistoryFormatError)
    const cardOnLogin = { ...good, snapshot: { ...good.snapshot, card: { number: "4111" } } }
    expect(() => parseHistoryFile(file([cardOnLogin]), ITEM)).toThrow(HistoryFormatError)
    expect(() => parseHistoryFile(file([good, good]), ITEM)).toThrow(HistoryFormatError)
  })

  it("enforces size limits", () => {
    const huge = version(1)
    huge.snapshot.notes = "x".repeat(historyLimits.string + 1)
    expect(() => parseHistoryFile(serializeHistoryFile(ITEM, [huge]), ITEM)).toThrow(HistoryFormatError)
    const many = Array.from({ length: historyLimits.versions + 1 }, (_, index) => version(index))
    expect(() => parseHistoryFile(serializeHistoryFile(ITEM, many), ITEM)).toThrow(HistoryFormatError)
    expect(() => parseHistoryFile(" ".repeat(historyLimits.fileBytes + 1), ITEM)).toThrow(HistoryFormatError)
  })

  it("leaves a newer format alone", () => {
    expect(() => parseHistoryFile(file([], { version: 3, somethingNew: true }), ITEM)).toThrow(NewerHistoryError)
  })

  it("records which websites were verified, and reads a version 1 file as none verified (A-05)", () => {
    const draft = login()
    draft.login.uris[0]!.verified = true
    const recorded = version(1, { snapshot: snapshotFromDraft(draft) })
    expect(recorded.snapshot.login?.uriVerified).toEqual([true, false])
    expect(parseHistoryFile(serializeHistoryFile(ITEM, [recorded]), ITEM)[0]?.snapshot.login?.uriVerified).toEqual([
      true,
      false,
    ])

    // Version 1 had no checks: the same file, read as version 1, vouches for nothing.
    const { uriVerified: _, ...oldLogin } = recorded.snapshot.login!
    const old = { ...recorded, snapshot: { ...recorded.snapshot, login: oldLogin } }
    const [read] = parseHistoryFile(file([old], { version: 1 }), ITEM)
    expect(read?.snapshot.login?.uriVerified).toEqual([false, false])
    // Each version reads only its own shape.
    expect(() => parseHistoryFile(file([recorded], { version: 1 }), ITEM)).toThrow(HistoryFormatError)
    expect(() => parseHistoryFile(file([old]), ITEM)).toThrow(HistoryFormatError)
    for (const uriVerified of [[true], [true, "yes"], [true, false, true]]) {
      const bad = {
        ...recorded,
        snapshot: { ...recorded.snapshot, login: { ...recorded.snapshot.login, uriVerified } },
      }
      expect(() => parseHistoryFile(file([bad]), ITEM)).toThrow(HistoryFormatError)
    }
  })
})

describe("retention", () => {
  it("keeps at most 30 versions, none older than 180 days, but always the 5 most recent", () => {
    const recent = Array.from({ length: 40 }, (_, index) => version(index))
    expect(pruneVersions(recent, now)).toHaveLength(MAX_VERSIONS)

    const old = Array.from({ length: 8 }, (_, index) => version(200 + index))
    const kept = pruneVersions(old, now)
    expect(kept).toHaveLength(MIN_VERSIONS)
    expect(kept.map((entry) => entry.id)).toEqual(old.slice(0, MIN_VERSIONS).map((entry) => entry.id))

    const mixed = [version(1), version(2), version(179), version(181), version(400), version(3), version(4), version(5)]
    expect(pruneVersions(mixed, now).map((entry) => entry.replacedAt)).toEqual(
      [1, 2, 3, 4, 5, 179].map((days) => new Date(now.getTime() - days * DAY).toISOString())
    )
  })

  it("merges files from concurrent edits without duplicates", () => {
    const shared = version(3)
    const merged = mergeVersions([version(1), shared], [shared, version(2)])
    expect(merged).toHaveLength(3)
    expect(merged.map((entry) => entry.replacedAt)).toEqual(
      merged
        .map((entry) => entry.replacedAt)
        .sort()
        .reverse()
    )
  })

  it("hides a version written for an edit that never landed, and replaces it on the next attempt", () => {
    const landed = version(2)
    const orphan = version(0, { revisionDate: "2026-12-10T11:00:00.000000Z" })
    // The item still has the revision the orphan recorded: its edit didn't happen.
    expect(visibleVersions([orphan, landed], "2026-12-10T11:00:00.000Z")).toEqual([landed])
    // The next attempt on the same state replaces the orphan rather than adding a second entry.
    const retry = version(0, { revisionDate: "2026-12-10T11:00:00.000Z" })
    expect(addVersion([orphan, landed], retry, now).map((entry) => entry.id)).toEqual([retry.id, landed.id])
  })
})

describe("snapshots, differences and restoring", () => {
  it("ignores changes a version doesn't record", () => {
    const before = login()
    expect(sameSnapshot(snapshotFromDraft(before), snapshotFromDraft({ ...before, favorite: true }))).toBe(true)
    expect(sameSnapshot(snapshotFromDraft(before), snapshotFromDraft({ ...before, name: "Other" }))).toBe(false)
  })

  it("lists what differs, secrets marked", () => {
    const before = login()
    const after = structuredClone(before)
    after.login.password = "new password"
    after.notes = "Added"
    after.fields[0]!.value = "9999"
    after.fields.push({ id: draftId(), name: "Extra", value: "x", type: FieldType.Text, source: null })
    const rows = diffSnapshots(snapshotFromDraft(before), snapshotFromDraft(after), { folders: [] })
    expect(rows.map((row) => [row.path, row.kind, row.before, row.after])).toEqual([
      ["login.password", "secret", "old password", "new password"],
      ["notes", "multiline", "", "Added"],
      ["field:1:PIN#0", "secret", "1234", "9999"],
      ["field:0:Extra#0", "text", "", "x"],
    ])
    expect(rows.find((row) => row.path === "login.password")?.orgHidden).toBe(true)
  })

  it("restores a whole version onto the current item, keeping entries that line up", () => {
    const before = login()
    const current = structuredClone(before)
    current.name = "GitHub (renamed)"
    current.login.password = "new password"
    current.login.uris = [current.login.uris[1]!, { id: draftId(), value: "https://example.org", source: null }]
    current.fields[0]!.value = "9999"
    current.fields.push({ id: draftId(), name: "Extra", value: "x", type: FieldType.Text, source: null })

    const restored = applySnapshot(current, snapshotFromDraft(before), "all", { folderIds: new Set() })
    expect(snapshotFromDraft(restored)).toEqual(snapshotFromDraft(before))
    // The website that still exists keeps its source (match setting, checksum); the other comes back as new.
    expect(restored.login.uris.map((uri) => [uri.value, uri.source])).toEqual([
      ["https://github.com/login", null],
      ["https://github.com", 1],
    ])
    // The hidden field and the linked field keep their source; the field added later is gone.
    expect(restored.fields.map((field) => [field.name, field.source])).toEqual([
      ["PIN", 0],
      ["Linked", 1],
    ])
  })

  it("vouches again only for websites verified in the version or in the item now (A-05)", () => {
    const before = login()
    before.login.uris = [
      { id: draftId(), value: "https://github.com", source: 0, verified: true },
      // A value the server may have moved here: shown, never checked.
      { id: draftId(), value: "moved", source: 1, verified: false },
      { id: draftId(), value: "https://example.org", source: 2, verified: false },
    ]
    const current = structuredClone(before)
    current.login.uris = [{ id: draftId(), value: "https://example.org", source: 0, verified: true }]
    const restored = applySnapshot(current, snapshotFromDraft(before), "login.uris", { folderIds: new Set() })
    expect(restored.login.uris.map(({ value, source, unvouched }) => [value, source, unvouched ?? false])).toEqual([
      ["https://github.com", null, false],
      ["moved", null, true],
      // Still in the item, and verified there: its entry stays as it is.
      ["https://example.org", 0, false],
    ])

    // A version 1 snapshot (nothing recorded) vouches for none of the websites it brings back.
    const old = snapshotFromDraft(before)
    old.login!.uriVerified = old.login!.uris.map(() => false)
    const fromOld = applySnapshot(current, old, "all", { folderIds: new Set() })
    expect(fromOld.login.uris.map((uri) => uri.unvouched ?? false)).toEqual([true, true, false])
  })

  it("restores one value and nothing else", () => {
    const before = login()
    const current = structuredClone(before)
    current.name = "Renamed"
    current.login.password = "new password"
    const restored = applySnapshot(current, snapshotFromDraft(before), "login.password", { folderIds: new Set() })
    expect(restored.login.password).toBe("old password")
    expect(restored.name).toBe("Renamed")

    const removed = structuredClone(before)
    removed.fields = removed.fields.slice(1)
    const field = applySnapshot(removed, snapshotFromDraft(before), "field:1:PIN#0", { folderIds: new Set() })
    expect(field.fields.map((entry) => [entry.name, entry.value, entry.source])).toEqual([
      ["Linked", "", 1],
      ["PIN", "1234", null],
    ])
  })

  it("restores a folder only when it is one of the viewer's", () => {
    const before = { ...login(), folderId: "folder-1" }
    const current = { ...login(), folderId: null }
    expect(applySnapshot(current, snapshotFromDraft(before), "all", { folderIds: new Set() }).folderId).toBeNull()
    expect(
      applySnapshot(current, snapshotFromDraft(before), "all", { folderIds: new Set(["folder-1"]) }).folderId
    ).toBe("folder-1")
  })

  it("refuses a version of another type", () => {
    const note = { ...emptyDraft(CipherType.SecureNote), name: "Note" }
    expect(() => applySnapshot(login(), snapshotFromDraft(note), "all", { folderIds: new Set() })).toThrow(RestoreError)
  })
})

describe("password history", () => {
  it("restores an entry to the hidden field it came from, else to the password", () => {
    const draft = login()
    draft.fields.push({ id: draftId(), name: "PIN code", value: "1", type: FieldType.Hidden, source: null })
    expect(restoreTarget("PIN code: 5555", draft)).toEqual({ kind: "field", name: "PIN code", value: "5555" })
    expect(restoreTarget("PIN: 4321", draft)).toEqual({ kind: "field", name: "PIN", value: "4321" })
    expect(restoreTarget("hunter2", draft)).toEqual({ kind: "password" })
    expect(restoreTarget("hunter2", { ...emptyDraft(CipherType.SecureNote), fields: [] })).toBeNull()

    expect(applyPasswordHistory(draft, "hunter2", { kind: "password" }).login.password).toBe("hunter2")
    const pin = applyPasswordHistory(draft, "PIN: 4321", { kind: "field", name: "PIN", value: "4321" })
    expect(pin.fields[0]!.value).toBe("4321")
    expect(pin.login.password).toBe("old password")
  })
})
