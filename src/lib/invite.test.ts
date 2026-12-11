import { afterEach, beforeEach, describe, expect, it, vi } from "vite-plus/test"

const accepted: { path: string; body: unknown }[] = []
vi.mock("@/lib/session", () => ({
  authedFetch: async (path: string, init: RequestInit = {}) => {
    accepted.push({ path, body: JSON.parse(init.body as string) })
    return null
  },
}))

const { acceptPendingInvite, captureInvite, clearInvite, parseInvite, pendingInvite } = await import("./invite")

const stored = new Map<string, string>()
const org = "0a1b2c3d-1111-4222-8333-444455556666"
const member = "9f8e7d6c-aaaa-4bbb-8ccc-ddddeeeeffff"
// The query of Vaultwarden 1.37's invitation link (`src/mail.rs`).
const link = `#/accept-organization/?email=new%40example.org&organizationName=PoliNetwork&organizationId=${org}&organizationUserId=${member}&token=eyJ.invite.jwt&orgSsoIdentifier=${org}&initOrganization=false&orgUserHasExistingUser=false`

beforeEach(() => {
  stored.clear()
  vi.stubGlobal("sessionStorage", {
    getItem: (key: string) => stored.get(key) ?? null,
    setItem: (key: string, value: string) => stored.set(key, value),
    removeItem: (key: string) => stored.delete(key),
  })
})
afterEach(() => vi.unstubAllGlobals())

describe("organization invitations", () => {
  it("keeps the link's invitation for this tab and takes it out of the URL", () => {
    const replaceState = vi.fn()
    captureInvite({ hash: link, pathname: "/", search: "" } as Location, { replaceState } as unknown as History)
    expect(replaceState).toHaveBeenCalledWith(null, "", "/#/")
    expect(pendingInvite()).toEqual({
      organizationId: org,
      organizationUserId: member,
      organizationName: "PoliNetwork",
      email: "new@example.org",
      token: "eyJ.invite.jwt",
    })
    clearInvite()
    expect(pendingInvite()).toBeNull()
  })

  it("refuses ids that aren't ids, so they can't change the accept call's path", () => {
    expect(parseInvite(`organizationId=../../accounts&organizationUserId=${member}&token=t`)).toBeNull()
    expect(parseInvite(`organizationId=${org}&organizationUserId=${member}`)).toBeNull()
  })

  it("leaves other URLs alone", () => {
    const replaceState = vi.fn()
    captureInvite({ hash: "#/vault", pathname: "/", search: "" } as Location, { replaceState } as unknown as History)
    expect(replaceState).not.toHaveBeenCalled()
    expect(pendingInvite()).toBeNull()
  })
})

describe("accepting an invitation", () => {
  it("sends the token, and never enrolls in the organization's account recovery", async () => {
    captureInvite(
      { hash: link, pathname: "/", search: "" } as Location,
      { replaceState: vi.fn() } as unknown as History
    )
    expect(await acceptPendingInvite()).toBe("PoliNetwork")
    // A reset password key would be this account's user key encrypted to a key the server provides.
    expect(accepted).toEqual([
      {
        path: `/api/organizations/${org}/users/${member}/accept`,
        body: { token: "eyJ.invite.jwt", resetPasswordKey: null },
      },
    ])
    expect(pendingInvite()).toBeNull()
    expect(await acceptPendingInvite()).toBeNull()
    expect(accepted).toHaveLength(1)
  })
})
