/**
 * Vaultwarden answers in camelCase or PascalCase depending on the endpoint and the server version, so every response
 * is normalized to camelCase keys before it is read. Snake-case OAuth fields (`access_token`) are left as they are.
 */
export function camelizeKeys(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(camelizeKeys)
  if (value === null || typeof value !== "object") return value
  return Object.fromEntries(
    Object.entries(value).map(([key, inner]) => [key.charAt(0).toLowerCase() + key.slice(1), camelizeKeys(inner)])
  )
}

export class ApiError extends Error {
  readonly status: number
  readonly body: unknown

  constructor(status: number, message: string, body: unknown) {
    super(message)
    this.status = status
    this.body = body
  }
}

interface ErrorBody {
  message?: string
  error_description?: string
  errorModel?: { message?: string } | null
  validationErrors?: Record<string, string[]> | null
}

function errorMessage(body: ErrorBody | null, status: number): string {
  const validation = body?.validationErrors ? Object.values(body.validationErrors).flat()[0] : undefined
  return (
    validation ||
    body?.errorModel?.message ||
    body?.message ||
    body?.error_description ||
    `The server answered with status ${status}`
  )
}

/** A same-origin call to the Vaultwarden API. Throws `ApiError` for any non-2xx answer. */
export async function apiFetch<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers)
  headers.set("Accept", "application/json")
  const response = await fetch(path, { ...init, headers })
  const text = await response.text()
  let body: unknown = null
  if (text) {
    try {
      body = camelizeKeys(JSON.parse(text))
    } catch {
      body = text
    }
  }
  if (!response.ok) {
    throw new ApiError(
      response.status,
      errorMessage(typeof body === "object" ? (body as ErrorBody) : null, response.status),
      body
    )
  }
  return body as T
}
