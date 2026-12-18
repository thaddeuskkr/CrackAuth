import { useEffect, useId, useState } from "react"

import { PasswordField } from "@/components/password-field"
import { PasswordRules } from "@/components/password-rules"
import { RememberField } from "@/components/sign-in-form"
import { ResultAlert } from "@/components/result-alert"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Field, FieldDescription, FieldGroup, FieldLabel } from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import { useAccount } from "@/lib/account"
import { type Account, api, formatDateTime, NAME_PATTERN, type SiteConfig, unmetRules } from "@/lib/api"
import { navigate } from "@/lib/router"

type InviteState =
  | { kind: "checking" }
  | { kind: "missing" }
  | { kind: "invalid"; message: string }
  | { kind: "valid"; username?: string; usesLeft: number | null; expiresAt: number | null }

/** The invite token lives in the URL fragment, which browsers never send to the server. */
function readToken() {
  return window.location.hash.replace(/^#/, "").trim()
}

export function InvitePage({ config }: { config: SiteConfig }) {
  const { account, setAccount } = useAccount()
  const [token, setToken] = useState(readToken)
  const [created, setCreated] = useState<string | null>(null)
  useEffect(() => {
    const readLink = () => {
      setCreated(null)
      setToken(readToken())
    }
    window.addEventListener("hashchange", readLink)
    return () => window.removeEventListener("hashchange", readLink)
  }, [])
  if (created && !token && account?.username === created) {
    return (
      <div className="grid gap-4">
        <h1 className="font-heading font-wide text-2xl font-bold tracking-tight">Account created</h1>
        <p className="leading-relaxed text-muted-foreground">
          You're registered and signed in as <strong className="text-foreground">{created}</strong>. Join with
          exactly that name, capitals included.
        </p>
        <Button size="lg" onClick={() => navigate("/")}>
          {config.requireWebGrant ? "Authorize your first join" : "See how to join"}
        </Button>
      </div>
    )
  }

  function registered(next: Account) {
    setAccount(next)
    if (readToken() !== token) return
    window.history.replaceState(null, "", "/invite")
    setToken("")
    setCreated(next.username)
  }

  return <InviteForm key={token + ":" + (account?.username ?? "")} config={config} token={token} registered={registered} />
}

function InviteForm({ config, token, registered }: {
  config: SiteConfig
  token: string
  registered: (account: Account) => void
}) {
  const [invite, setInvite] = useState<InviteState>(token ? { kind: "checking" } : { kind: "missing" })
  const [username, setUsername] = useState("")
  const [password, setPassword] = useState("")
  const [confirm, setConfirm] = useState("")
  const [remember, setRemember] = useState(true)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const rulesId = useId()

  useEffect(() => {
    if (!token) return
    let active = true
    api<{ username?: string; usesLeft: number | null; expiresAt: number | null }>("invite", { token }).then((result) => {
      if (!active) return
      if (result.ok && result.data.username) setUsername(result.data.username)
      setInvite(
        result.ok
          ? { kind: "valid", username: result.data.username, usesLeft: result.data.usesLeft ?? null, expiresAt: result.data.expiresAt ?? null }
          : { kind: "invalid", message: result.message }
      )
    })
    return () => {
      active = false
    }
  }, [token])

  if (invite.kind === "checking") {
    return <p className="text-muted-foreground">Checking your invite link…</p>
  }

  if (invite.kind === "missing" || invite.kind === "invalid") {
    return (
      <div className="grid gap-3">
        <h1 className="font-heading font-wide text-2xl font-bold tracking-tight">
          {invite.kind === "missing" ? "You need an invite link" : "This invite link doesn't work"}
        </h1>
        <p className="leading-relaxed text-muted-foreground">
          {invite.kind === "missing"
            ? "Accounts are created from invite links. Ask an administrator of the server for one, then open it here."
            : invite.message}
        </p>
        <p className="leading-relaxed text-muted-foreground">
          Already have an account?{" "}
          <a className="text-primary underline underline-offset-4" href="/" onClick={(e) => { e.preventDefault(); navigate("/") }}>
            Sign in
          </a>
          .
        </p>
      </div>
    )
  }

  const nameValid = NAME_PATTERN.test(username)
  const passwordOk = unmetRules(config.policy, username, password).size === 0
  const matches = password === confirm
  const ready = nameValid && passwordOk && matches && !busy

  async function submit(event: React.FormEvent) {
    event.preventDefault()
    if (!ready) return
    setBusy(true)
    setError(null)
    const result = await api<Account>("signup", { token, username, password, remember })
    setBusy(false)
    if (result.ok) {
      registered(result.data)
    } else if (result.status === 404) {
      setInvite({ kind: "invalid", message: result.message })
    } else {
      setError(result.message)
    }
  }

  return (
    <form onSubmit={submit} className="grid gap-6" noValidate>
      <div className="grid gap-3">
        <h1 className="font-heading font-wide text-2xl font-bold tracking-tight">Create your account</h1>
        <div className="flex flex-wrap gap-2">
          <Badge variant="secondary">
            {invite.usesLeft === null
              ? "Reusable link"
              : invite.usesLeft === 1
                ? "Last use of this link"
                : `${invite.usesLeft} uses left`}
          </Badge>
          {invite.expiresAt !== null && (
            <Badge variant="secondary">Link expires {formatDateTime(invite.expiresAt)}</Badge>
          )}
        </div>
      </div>
      {error && <ResultAlert ok={false} message={error} />}
      <FieldGroup>
        <Field data-invalid={(username.length > 0 && !nameValid) || undefined}>
          <FieldLabel htmlFor="signup-username">Minecraft name</FieldLabel>
          <Input
            id="signup-username"
            readOnly={!!invite.username}
            name="username"
            autoComplete="username"
            value={username}
            onChange={(event) => setUsername(event.target.value)}
            aria-invalid={(username.length > 0 && !nameValid) || undefined}
            spellCheck={false}
            autoCapitalize="off"
            maxLength={16}
            required
          />
          <FieldDescription>
            3 to 16 letters, digits and underscores. It can't be a name someone owns on Minecraft, and you'll join
            with exactly these capitals.
          </FieldDescription>
        </Field>
        <div className="grid gap-3">
          <PasswordField
            label="Password"
            name="password"
            autoComplete="new-password"
            value={password}
            onChange={setPassword}
            describedBy={rulesId}
          />
          <PasswordRules id={rulesId} policy={config.policy} username={username} password={password} />
        </div>
        <PasswordField
          label="Repeat password"
          name="confirm"
          autoComplete="new-password"
          value={confirm}
          onChange={setConfirm}
          invalid={confirm.length > 0 && !matches}
          description={confirm.length > 0 && !matches ? "The passwords don't match yet." : undefined}
        />
        <RememberField config={config} checked={remember} onChange={setRemember} />
      </FieldGroup>
      <Button type="submit" size="lg" disabled={!ready}>
        {busy ? "Creating account…" : "Create account"}
      </Button>
    </form>
  )
}
