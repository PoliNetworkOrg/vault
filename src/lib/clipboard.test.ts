import { afterEach, beforeEach, describe, expect, it, vi } from "vite-plus/test"

type Clipboard = typeof import("@/lib/clipboard")

/** A fake system clipboard, a page that can lose focus, and a `clipboard-read` permission in a chosen state. */
function setup({ readPermission = "prompt" as PermissionState | "unsupported", stored = null as string | null } = {}) {
  let content = ""
  let focused = true
  const writeText = vi.fn(async (text: string) => {
    if (!focused) throw new DOMException("Document is not focused.", "NotAllowedError")
    content = text
  })
  const readText = vi.fn(async () => content)
  const query = vi.fn(async () => {
    if (readPermission === "unsupported") throw new TypeError("'clipboard-read' is not a valid PermissionName")
    return { state: readPermission } as PermissionStatus
  })
  const storage = new Map<string, string>(stored === null ? [] : [["clipboard-clear", stored]])

  vi.stubGlobal("navigator", { clipboard: { writeText, readText }, permissions: { query } })
  vi.stubGlobal("window", new EventTarget())
  vi.stubGlobal("document", new EventTarget())
  vi.stubGlobal("localStorage", {
    getItem: (key: string) => storage.get(key) ?? null,
    setItem: (key: string, value: string) => storage.set(key, value),
  })

  return {
    writeText,
    readText,
    query,
    storage,
    content: () => content,
    /** Something copied outside the app. */
    copyElsewhere: (text: string) => {
      content = text
    },
    blur: () => {
      focused = false
    },
    /** The page gets focus back, announced by `event`. */
    focus: (event: "focus" | "visibilitychange" = "focus") => {
      focused = true
      if (event === "focus") window.dispatchEvent(new Event("focus"))
      else document.dispatchEvent(new Event("visibilitychange"))
    },
  }
}

let clipboard: Clipboard

async function load(): Promise<Clipboard> {
  vi.resetModules()
  clipboard = await import("@/lib/clipboard")
  return clipboard
}

beforeEach(() => {
  vi.useFakeTimers()
  vi.spyOn(console, "error").mockImplementation(() => {})
})

afterEach(() => {
  vi.useRealTimers()
  vi.unstubAllGlobals()
  vi.restoreAllMocks()
})

describe("clipboard clearing", () => {
  it("clears after the default delay of one minute", async () => {
    const env = setup()
    await load()

    expect(await clipboard.copyToClipboard("hunter2")).toBe(60)
    expect(env.content()).toBe("hunter2")

    await vi.advanceTimersByTimeAsync(59_000)
    expect(env.content()).toBe("hunter2")
    await vi.advanceTimersByTimeAsync(1_000)
    expect(env.content()).toBe("")
    expect(clipboard.hasPendingClear()).toBe(false)
  })

  it("uses the stored preference", async () => {
    const env = setup({ stored: "10" })
    await load()

    expect(await clipboard.copyToClipboard("hunter2")).toBe(10)
    await vi.advanceTimersByTimeAsync(10_000)
    expect(env.content()).toBe("")
  })

  it("falls back to the default when storage is unavailable or holds something unknown", async () => {
    setup({ stored: "42" })
    expect((await load()).getClearDelay()).toBe(60)

    vi.stubGlobal("localStorage", undefined)
    const loaded = await load()
    expect(loaded.getClearDelay()).toBe(60)
    loaded.setClearDelay(30) // must not throw without storage
    expect(loaded.getClearDelay()).toBe(30)
  })

  it("restarts the timer when something else is copied", async () => {
    const env = setup()
    await load()

    await clipboard.copyToClipboard("first")
    await vi.advanceTimersByTimeAsync(45_000)
    await clipboard.copyToClipboard("second")

    await vi.advanceTimersByTimeAsync(45_000)
    expect(env.content()).toBe("second")
    await vi.advanceTimersByTimeAsync(15_000)
    expect(env.content()).toBe("")
    expect(env.writeText).toHaveBeenCalledTimes(3)
  })

  it("never clears when set to Never", async () => {
    const env = setup()
    await load()
    clipboard.setClearDelay(null)
    expect(env.storage.get("clipboard-clear")).toBe("never")

    expect(await clipboard.copyToClipboard("hunter2")).toBeNull()
    await vi.advanceTimersByTimeAsync(60 * 60_000)
    expect(env.content()).toBe("hunter2")
    expect(clipboard.hasPendingClear()).toBe(false)
  })

  it("applies a changed preference to the value already copied", async () => {
    const env = setup()
    await load()

    await clipboard.copyToClipboard("hunter2")
    await vi.advanceTimersByTimeAsync(5_000)
    clipboard.setClearDelay(10)
    await vi.advanceTimersByTimeAsync(5_000)
    expect(env.content()).toBe("")
  })

  it("retries a refused clear when the page gets focus back, only while it is due", async () => {
    const env = setup()
    await load()

    await clipboard.copyToClipboard("hunter2")
    env.blur()
    await vi.advanceTimersByTimeAsync(60_000)
    expect(env.content()).toBe("hunter2")
    expect(clipboard.hasPendingClear()).toBe(true)

    env.focus()
    await vi.advanceTimersByTimeAsync(0)
    expect(env.content()).toBe("")
    expect(clipboard.hasPendingClear()).toBe(false)

    // Once cleared, focus no longer touches the clipboard.
    env.copyElsewhere("later")
    env.focus()
    await vi.advanceTimersByTimeAsync(0)
    expect(env.content()).toBe("later")
  })

  it("doesn't clear early when the page gets focus before the delay", async () => {
    const env = setup()
    await load()

    await clipboard.copyToClipboard("hunter2")
    await vi.advanceTimersByTimeAsync(10_000)
    env.focus("focus")
    env.focus("visibilitychange")
    await vi.advanceTimersByTimeAsync(0)
    expect(env.content()).toBe("hunter2")
  })

  it("retries on visibilitychange too", async () => {
    const env = setup()
    await load()

    await clipboard.copyToClipboard("hunter2")
    env.blur()
    await vi.advanceTimersByTimeAsync(60_000)
    expect(env.content()).toBe("hunter2")

    env.focus("visibilitychange")
    await vi.advanceTimersByTimeAsync(0)
    expect(env.content()).toBe("")
  })

  it("makes a best effort on pagehide", async () => {
    const env = setup()
    await load()

    await clipboard.copyToClipboard("hunter2")
    window.dispatchEvent(new Event("pagehide"))
    await vi.advanceTimersByTimeAsync(0)
    expect(env.content()).toBe("")
  })

  it("leaves a different value alone when it can read the clipboard", async () => {
    const env = setup({ readPermission: "granted" })
    await load()

    await clipboard.copyToClipboard("hunter2")
    env.copyElsewhere("something else")
    await vi.advanceTimersByTimeAsync(60_000)
    expect(env.readText).toHaveBeenCalled()
    expect(env.content()).toBe("something else")
    expect(clipboard.hasPendingClear()).toBe(false)
  })

  it("clears its own value when it can read the clipboard, whatever the line endings", async () => {
    const env = setup({ readPermission: "granted" })
    await load()

    await clipboard.copyToClipboard("line one\nline two")
    env.copyElsewhere("line one\r\nline two")
    await vi.advanceTimersByTimeAsync(60_000)
    expect(env.content()).toBe("")
  })

  it.each(["prompt", "denied", "unsupported"] as const)(
    "never reads the clipboard without a granted permission (%s), and clears unconditionally",
    async (readPermission) => {
      const env = setup({ readPermission })
      await load()

      await clipboard.copyToClipboard("hunter2")
      env.copyElsewhere("something else")
      await vi.advanceTimersByTimeAsync(60_000)
      expect(env.readText).not.toHaveBeenCalled()
      expect(env.content()).toBe("")
    }
  )

  it("doesn't overwrite a value copied while a clear is in flight", async () => {
    const env = setup({ readPermission: "granted" })
    await load()

    await clipboard.copyToClipboard("first")
    let release = () => {}
    env.readText.mockImplementationOnce(
      () =>
        new Promise((resolve) => {
          release = () => resolve("first")
        })
    )
    await vi.advanceTimersByTimeAsync(60_000) // the clear is waiting on readText
    await clipboard.copyToClipboard("second")
    release()
    await vi.advanceTimersByTimeAsync(0)
    expect(env.content()).toBe("second")
    expect(clipboard.hasPendingClear()).toBe(true)
  })
})

describe("clearing when the session ends", () => {
  it.each(["lock", "signOut"] as const)("%s clears a pending value right away", async (action) => {
    const env = setup()
    await load()
    const session = await import("@/lib/session")

    await clipboard.copyToClipboard("hunter2")
    session[action]()
    await vi.advanceTimersByTimeAsync(0)
    expect(env.content()).toBe("")
    expect(clipboard.hasPendingClear()).toBe(false)
  })

  it("retries a clear refused at lock once the page is focused again", async () => {
    const env = setup()
    await load()
    const session = await import("@/lib/session")

    await clipboard.copyToClipboard("hunter2")
    env.blur()
    session.lock()
    await vi.advanceTimersByTimeAsync(0)
    expect(env.content()).toBe("hunter2")

    env.focus()
    await vi.advanceTimersByTimeAsync(0)
    expect(env.content()).toBe("")
  })

  it("leaves the clipboard alone when nothing is pending", async () => {
    const env = setup()
    await load()
    const session = await import("@/lib/session")

    clipboard.setClearDelay(null)
    await clipboard.copyToClipboard("hunter2")
    session.lock()
    session.signOut()
    await vi.advanceTimersByTimeAsync(0)
    expect(env.content()).toBe("hunter2")
    expect(env.writeText).toHaveBeenCalledTimes(1)
  })
})
