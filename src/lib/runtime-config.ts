/**
 * Settings of this deployment, read at run time from `/client-config.json` on the client's own origin.
 *
 * The published image generates the file at container start from its environment (`VAULT_SSO_ORIGIN`,
 * `docker/entrypoint/16-client-config.sh`) and nginx serves it itself, outside the proxied paths, so the Vaultwarden
 * server can neither supply nor change it. That keeps the deployment's own addresses out of the repository and the
 * public image. A missing file (development, or a build served by Vaultwarden itself) means no restriction.
 *
 * Unlike `build-config.ts`, these settings come from the host, not the build: only ever restrictions, never a way to
 * turn a build-time protection off. `VITE_SSO_ONLY` stays build-time.
 */
import { UserFacingError } from "@/lib/user-error"

export interface RuntimeConfig {
  /** The only origin single sign-on may start at (`authorizeUrl`); null: wherever the server says. */
  ssoOrigin: string | null
}

export const RUNTIME_CONFIG_PATH = "/client-config.json"

const unrestricted: RuntimeConfig = { ssoOrigin: null }

export class RuntimeConfigError extends UserFacingError {
  constructor() {
    super("This client's configuration couldn't be loaded. Reload the page and try again.")
    this.name = "RuntimeConfigError"
  }
}

/** An http(s) origin, exactly: scheme, host and an optional port, nothing else. */
function origin(value: unknown): string | null {
  if (value === undefined || value === null || value === "") return null
  if (typeof value !== "string") throw new RuntimeConfigError()
  let url: URL
  try {
    url = new URL(value)
  } catch {
    throw new RuntimeConfigError()
  }
  const bare = url.pathname === "/" && !url.search && !url.hash && !url.username && !url.password
  if ((url.protocol !== "https:" && url.protocol !== "http:") || !bare || value.endsWith("?") || value.endsWith("#")) {
    throw new RuntimeConfigError()
  }
  return url.origin
}

/** The file's settings. Anything malformed is refused: a restriction that can't be read is not dropped. */
export function parseRuntimeConfig(value: unknown): RuntimeConfig {
  if (value === null || typeof value !== "object" || Array.isArray(value)) throw new RuntimeConfigError()
  const entry = value as Record<string, unknown>
  return { ssoOrigin: origin(entry.ssoOrigin) }
}

let loading: Promise<RuntimeConfig> | null = null

/**
 * The deployment's settings, fetched once per page from the client's own origin. A 404 is no file (no restriction);
 * any other failure throws, so a restriction is never skipped because its file didn't load.
 */
export function runtimeConfig(): Promise<RuntimeConfig> {
  loading ??= (async () => {
    const response = await fetch(RUNTIME_CONFIG_PATH, {
      headers: { Accept: "application/json" },
      cache: "no-store",
      credentials: "omit",
      redirect: "error",
    })
    if (response.status === 404) return unrestricted
    if (!response.ok) throw new RuntimeConfigError()
    let parsed: unknown
    try {
      parsed = await response.json()
    } catch (error) {
      console.error(error)
      throw new RuntimeConfigError()
    }
    return parseRuntimeConfig(parsed)
  })().catch((error: unknown) => {
    loading = null
    throw error
  })
  return loading
}

/** For tests: forget the loaded settings. */
export function resetRuntimeConfig() {
  loading = null
}
