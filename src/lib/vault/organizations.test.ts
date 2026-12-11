import { describe, expect, it } from "vite-plus/test"

import { CipherType, OrganizationRole, PolicyType } from "@/lib/api/types"

import type { Vault, VaultCollection, VaultItem, VaultOrganization } from "./decrypt"
import { filterCounts, matchesFilter } from "./filter"
import {
  canEditHere,
  canShare,
  collectionTree,
  confirmedHere,
  defaultOwner,
  flattenTree,
  itemAccess,
  itemLocation,
  keyAllowsWrites,
  personalOwnershipRestricted,
  writableCollections,
} from "./organizations"

const collection = (id: string, name: string, access: Partial<VaultCollection> = {}): VaultCollection => ({
  id,
  organizationId: "org",
  name,
  readOnly: false,
  hidePasswords: false,
  manage: false,
  ...access,
})

const organization = (role: number | null, id = "org"): VaultOrganization => ({
  id,
  name: id === "org" ? "PoliNetwork" : "Other",
  role,
  evidence: { verified: 1, failed: 0 },
  trust: { status: "trusted" },
  compared: false,
  confirmed: null,
  isNew: false,
  lookalike: false,
  renamedFrom: null,
})

function item(id: string, overrides: Partial<VaultItem> = {}): VaultItem {
  return {
    id,
    type: CipherType.Login,
    name: id,
    notes: null,
    favorite: false,
    folderId: null,
    organizationId: null,
    collectionIds: [],
    reprompt: false,
    viewPassword: true,
    canEdit: true,
    canDelete: true,
    canRestore: true,
    revisionDate: "2026-12-01T00:00:00Z",
    deletedDate: null,
    broken: false,
    unsupported: false,
    login: null,
    card: null,
    identity: null,
    sshKey: null,
    fields: [],
    encrypted: {} as VaultItem["encrypted"],
    ...overrides,
  }
}

const collections = [
  collection("admins", "Admins"),
  collection("servers", "Admins/Servers"),
  collection("db", "Admins/Servers/Database"),
  collection("social", "Social", { readOnly: true }),
  collection("ig", "Social/Instagram"),
  collection("orphan", "Board/Minutes"),
  collection("other-admins", "Admins/Elsewhere", { organizationId: "other" }),
]

describe("collectionTree", () => {
  it("nests by the slashes in names, like Bitwarden, within one organization", () => {
    const tree = collectionTree(collections.filter((entry) => entry.organizationId === "org"))
    const shape = (nodes: ReturnType<typeof collectionTree>): unknown =>
      nodes.map((node) => [node.label, node.depth, ...(node.children.length ? [shape(node.children)] : [])])
    expect(shape(tree)).toEqual([
      ["Admins", 0, [["Servers", 1, [["Database", 2]]]]],
      // No "Board" collection: the orphan keeps the rest of its name at the top.
      ["Board/Minutes", 0],
      ["Social", 0, [["Instagram", 1]]],
    ])
    expect(flattenTree(tree).map((node) => node.collection.id)).toEqual([
      "admins",
      "servers",
      "db",
      "orphan",
      "social",
      "ig",
    ])
  })

  it("nests under the nearest existing parent", () => {
    const tree = collectionTree([collection("a", "A"), collection("abc", "A/B/C")])
    expect(tree[0]?.children.map((node) => node.label)).toEqual(["B/C"])
  })
})

describe("collection filters", () => {
  it("show and count a collection's own items and those of the collections nested in it", () => {
    const items = [
      item("in-admins", { organizationId: "org", collectionIds: ["admins"] }),
      item("in-db", { organizationId: "org", collectionIds: ["db"] }),
      item("in-both", { organizationId: "org", collectionIds: ["admins", "servers"] }),
      item("elsewhere", { organizationId: "other", collectionIds: ["other-admins"] }),
    ]
    const shown = (id: string) =>
      items.filter((entry) => matchesFilter(entry, `collection:${id}`, collections)).map((entry) => entry.id)
    expect(shown("admins")).toEqual(["in-admins", "in-db", "in-both"])
    expect(shown("servers")).toEqual(["in-db", "in-both"])
    expect(shown("db")).toEqual(["in-db"])

    const counts = filterCounts(items, collections)
    for (const id of ["admins", "servers", "db", "other-admins"]) {
      expect(counts.get(`collection:${id}`)).toBe(shown(id).length)
    }
    expect(counts.get("org:org")).toBe(3)
    expect(counts.get("my-vault")).toBeUndefined()
  })
})

describe("personal ownership policy", () => {
  const policy = { organizationId: "org", type: PolicyType.PersonalOwnership, enabled: true }
  it("binds users and managers, not owners and admins, and only when enabled", () => {
    const vault = (role: number | null, enabled = true) => ({
      organizations: [organization(role)],
      policies: [{ ...policy, enabled }],
    })
    expect(personalOwnershipRestricted(vault(OrganizationRole.User))).toBe(true)
    expect(personalOwnershipRestricted(vault(OrganizationRole.Custom))).toBe(true)
    expect(personalOwnershipRestricted(vault(null))).toBe(true)
    expect(personalOwnershipRestricted(vault(OrganizationRole.Owner))).toBe(false)
    expect(personalOwnershipRestricted(vault(OrganizationRole.Admin))).toBe(false)
    expect(personalOwnershipRestricted(vault(OrganizationRole.User, false))).toBe(false)
  })

  it("decides where a new item goes", () => {
    const base = { organizations: [organization(OrganizationRole.User)], collections }
    const free = { ...base, policies: [] }
    const bound = { ...base, policies: [policy] }

    expect(defaultOwner(free, "all")).toEqual({ organizationId: null, collectionIds: [] })
    expect(defaultOwner(free, "my-vault")).toEqual({ organizationId: null, collectionIds: [] })
    expect(defaultOwner(free, "collection:servers")).toEqual({ organizationId: "org", collectionIds: ["servers"] })
    // A read-only collection can't take it: the organization, no collection chosen yet.
    expect(defaultOwner(free, "collection:social")).toEqual({ organizationId: "org", collectionIds: [] })
    expect(defaultOwner(free, "org:org")).toEqual({ organizationId: "org", collectionIds: [] })

    // The policy names no organization of its own: with none confirmed on this device, the user chooses.
    expect(defaultOwner(bound, "all")).toEqual({ organizationId: undefined, collectionIds: [] })
    expect(defaultOwner(bound, "my-vault")).toEqual({ organizationId: undefined, collectionIds: [] })
    const confirmed = {
      ...bound,
      organizations: [{ ...organization(OrganizationRole.User), confirmed: "compared" as const }],
    }
    expect(defaultOwner(confirmed, "all")).toEqual({ organizationId: "org", collectionIds: [] })
    expect(defaultOwner({ ...confirmed, collections: [collection("only", "Only")] }, "all")).toEqual({
      organizationId: "org",
      collectionIds: ["only"],
    })
    expect(defaultOwner({ ...bound, collections: [collection("ro", "RO", { readOnly: true })] }, "all")).toBeNull()
  })

  it("never routes a policy-bound item to an organization the user hasn't confirmed alone", () => {
    const org = (id: string, fields: Partial<VaultOrganization> = {}) => ({
      ...organization(OrganizationRole.User, id),
      ...fields,
    })
    const writable = [collection("a", "A"), { ...collection("b", "B"), organizationId: "other" }]
    const policies = [policy, { ...policy, organizationId: "other" }]
    const owner = (organizations: VaultOrganization[]) =>
      defaultOwner({ organizations, collections: writable, policies }, "all")

    // Two organizations, neither confirmed: no default, whichever name sorts first.
    expect(owner([org("org"), org("other")])?.organizationId).toBeUndefined()
    // Exactly one confirmed: that one, compared or not.
    expect(owner([org("org"), org("other", { confirmed: "not-compared" })])).toEqual({
      organizationId: "other",
      collectionIds: ["b"],
    })
    // Both confirmed: the user chooses.
    expect(
      owner([org("org", { confirmed: "compared" }), org("other", { confirmed: "compared" })])?.organizationId
    ).toBeUndefined()
    // A confirmation doesn't count for a look-alike or a changed key.
    expect(
      owner([org("org", { confirmed: "compared", lookalike: true }), org("other")])?.organizationId
    ).toBeUndefined()
    expect(
      owner([org("org", { confirmed: "compared", trust: { status: "changed" } }), org("other")])?.organizationId
    ).toBeUndefined()
    // The scope being looked at still wins: the user chose it.
    expect(
      defaultOwner({ organizations: [org("org"), org("other")], collections: writable, policies }, "org:other")
    ).toEqual({ organizationId: "other", collectionIds: ["b"] })
  })

  it("doesn't allow writes to a look-alike, and counts only usable confirmed organizations", () => {
    const base = organization(OrganizationRole.User)
    expect(keyAllowsWrites(base)).toBe(true)
    expect(keyAllowsWrites({ ...base, trust: { status: "unverified", reason: "no-data" } })).toBe(true)
    expect(keyAllowsWrites({ ...base, lookalike: true })).toBe(false)
    expect(keyAllowsWrites({ ...base, trust: { status: "changed" } })).toBe(false)
    expect(confirmedHere(base)).toBe(false)
    expect(confirmedHere({ ...base, confirmed: "not-compared" })).toBe(true)
    expect(confirmedHere({ ...base, confirmed: "compared", trust: { status: "unavailable" } })).toBe(false)
  })
})

describe("itemAccess", () => {
  const vault = (role: number | null) =>
    ({ organizations: [organization(role)], collections }) as unknown as Pick<Vault, "organizations" | "collections">

  it("reads what the server says, and who manages the item", () => {
    const readOnly = item("ro", { organizationId: "org", collectionIds: ["social"], canEdit: false })
    expect(itemAccess(readOnly, vault(OrganizationRole.User))).toEqual({
      readOnly: true,
      passwordHidden: false,
      manage: false,
      canEditCollections: false,
    })
    const hidden = item("hp", { organizationId: "org", collectionIds: ["ig"], viewPassword: false })
    expect(itemAccess(hidden, vault(OrganizationRole.User))).toMatchObject({
      passwordHidden: true,
      canEditCollections: false,
    })
    const managed = { ...hidden, collectionIds: ["ig", "managed"] }
    const withManaged = {
      organizations: [organization(OrganizationRole.User)],
      collections: [...collections, collection("managed", "Managed", { manage: true })],
    } as unknown as Pick<Vault, "organizations" | "collections">
    expect(itemAccess(managed, withManaged)).toMatchObject({ manage: true, canEditCollections: true })
    expect(itemAccess(readOnly, vault(OrganizationRole.Admin))).toMatchObject({ manage: true })
    expect(itemAccess(item("personal"), vault(OrganizationRole.User)).canEditCollections).toBe(false)
  })

  it("names where the item lives", () => {
    const shared = item("s", { organizationId: "org", collectionIds: ["servers", "ig"] })
    expect(itemLocation(shared, vault(OrganizationRole.User))).toEqual({
      organization: "PoliNetwork",
      collections: ["Admins/Servers", "Social/Instagram"],
    })
    expect(itemLocation(item("p"), vault(OrganizationRole.User))).toBeNull()
    expect(writableCollections({ collections }, "org").map((entry) => entry.id)).not.toContain("social")
  })
})

describe("items of a type this app doesn't show (F-2)", () => {
  const vault = {
    organizations: [organization(OrganizationRole.Admin)],
    collections,
    policies: [],
  } as unknown as Vault

  it("offer no edit, move or collection change, whatever the server allows", () => {
    // Even with every flag the server can set, and an admin's manage access.
    const shared = item("bank", {
      type: 7 as CipherType,
      unsupported: true,
      organizationId: "org",
      collectionIds: ["ig"],
    })
    expect(canEditHere(shared, vault)).toBe(false)
    expect(itemAccess(shared, vault).canEditCollections).toBe(false)
    const personal = item("passport", { type: 8 as CipherType, unsupported: true })
    expect(canEditHere(personal, vault)).toBe(false)
    expect(canShare(personal, vault)).toBe(false)
    // The same items of a known type: the gates are what refuses.
    expect(canEditHere({ ...shared, unsupported: false }, vault)).toBe(true)
    expect(itemAccess({ ...shared, unsupported: false }, vault).canEditCollections).toBe(true)
    expect(canShare({ ...personal, unsupported: false }, vault)).toBe(true)
  })
})
