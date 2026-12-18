export type Rule = { id: string; description: string }

export type LoginMethod = "password" | "browser"

/** When players may rename their account: never, once a Minecraft account takes the name, or whenever they like. */
export type Renames = "never" | "when-taken" | "always"

export type SiteConfig = {
  passkeys: boolean
  accentColor: string
  renames: Renames
  host: string
  address: string
  requireWebGrant: boolean
  loginMethods: LoginMethod[]
  approvalSameNetwork: boolean
  grantMinutes: number
  loginTimeoutSeconds: number
  rememberDays: number
  policy: {
    rules: Rule[]
    minLength: number
    maxLength: number
    requireLowercase: boolean
    requireUppercase: boolean
    requireDigit: boolean
    requireSymbol: boolean
    forbidUsername: boolean
  }
}

/** The account this browser is signed in to. */
export type Account = {
  username: string
  createdAt: number
  lastLoginAt: number | null
  /** A Minecraft account has the name, so this account can't join under it until it is renamed. */
  nameTaken: boolean
  canRename: boolean
  signedInAt?: number
  expiresAt?: number
  persistent?: boolean
}

export type ApiResult<T = Record<string, unknown>> = {
  ok: boolean
  status: number
  message: string
  data: T
}

const FAILED = "Couldn't reach the server. Check your connection and try again."

/**
 * Calls the CrackAuth API. Never throws: network failures come back as a failed result with a message. The session
 * cookie is HttpOnly, so the page never sees it; the browser sends it with these same-origin requests.
 */
export async function api<T = Record<string, unknown>>(
  path: string,
  body?: Record<string, unknown>
): Promise<ApiResult<T>> {
  try {
    const response = await fetch(`/api/${path}`, {
      method: body ? "POST" : "GET",
      headers: body ? { "Content-Type": "application/json" } : undefined,
      body: body ? JSON.stringify(body) : undefined,
      credentials: "same-origin",
      cache: "no-store",
    })
    const json = (await response.json().catch(() => null)) as {
      message?: string
      data?: T
    } | null
    return {
      ok: response.ok && !!json?.data && typeof json.data === "object" && !Array.isArray(json.data),
      status: response.status,
      message: json?.message ?? FAILED,
      data: (json?.data ?? {}) as T,
    }
  } catch {
    return { ok: false, status: 0, message: FAILED, data: {} as T }
  }
}

/** The same checks the server makes, so the page can show which rules a password meets as it is typed. */
export function unmetRules(
  policy: SiteConfig["policy"],
  username: string,
  password: string
): Set<string> {
  const unmet = new Set<string>()
  const length = [...password].length
  if (length < policy.minLength || length > policy.maxLength) unmet.add("length")
  if (policy.requireLowercase && !/\p{Ll}/u.test(password)) unmet.add("lowercase")
  if (policy.requireUppercase && !/\p{Lu}/u.test(password)) unmet.add("uppercase")
  if (policy.requireDigit && !/\p{Nd}/u.test(password)) unmet.add("digit")
  if (policy.requireSymbol && !/[^\p{L}\p{N}\s]/u.test(password)) unmet.add("symbol")
  if (
    policy.forbidUsername &&
    username.length > 0 &&
    password.toLowerCase().includes(username.toLowerCase())
  )
    unmet.add("username")
  return unmet
}

export const NAME_PATTERN = /^[A-Za-z0-9_]{3,16}$/

export function formatDateTime(epochMillis: number): string {
  return new Intl.DateTimeFormat(undefined, {
    day: "numeric",
    month: "short",
    year: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  }).format(new Date(epochMillis))
}

export function formatTime(epochMillis: number): string {
  return new Intl.DateTimeFormat(undefined, { hour: "2-digit", minute: "2-digit", second: "2-digit" }).format(
    new Date(epochMillis)
  )
}

/** mm:ss until a moment, never negative. */
export function clock(millis: number) {
  const seconds = Math.max(0, Math.ceil(millis / 1000))
  return `${Math.floor(seconds / 60)}:${String(seconds % 60).padStart(2, "0")}`
}
