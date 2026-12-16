import { useId, useState } from "react"

import { PasswordField } from "@/components/password-field"
import { PasswordRules } from "@/components/password-rules"
import { ResultAlert } from "@/components/result-alert"
import { SignInForm } from "@/components/sign-in-form"
import { Button } from "@/components/ui/button"
import { FieldGroup } from "@/components/ui/field"
import { useAccount } from "@/lib/account"
import { api, type SiteConfig, unmetRules } from "@/lib/api"

export function PasswordPage({ config }: { config: SiteConfig }) {
  const { account } = useAccount()
  const username = account?.username ?? ""
  const [current, setCurrent] = useState("")
  const [password, setPassword] = useState("")
  const [confirm, setConfirm] = useState("")
  const [busy, setBusy] = useState(false)
  const [result, setResult] = useState<{ ok: boolean; message: string } | null>(null)
  const rulesId = useId()

  if (!account) {
    return (
      <SignInForm
        config={config}
        title="Sign in to change your password"
        description="Forgot it? Ask an administrator to reset it."
      />
    )
  }

  const matches = password === confirm
  const ready =
    current.length > 0 &&
    unmetRules(config.policy, username, password).size === 0 &&
    matches &&
    !busy

  async function submit(event: React.FormEvent) {
    event.preventDefault()
    if (!ready) return
    setBusy(true)
    setResult(null)
    const response = await api("password", { current, password })
    setBusy(false)
    setResult({ ok: response.ok, message: response.message })
    if (response.ok) {
      setCurrent("")
      setPassword("")
      setConfirm("")
    }
  }

  return (
    <form onSubmit={submit} className="grid gap-6" noValidate>
      <div className="grid gap-2">
        <h1 className="font-heading font-wide text-2xl font-bold tracking-tight">Change your password</h1>
        <p className="leading-relaxed text-muted-foreground">
          For <strong className="text-foreground">{username}</strong>. Join authorizations you made before the
          change stop working. Your game disconnects and every other browser is signed out.
        </p>
      </div>
      {result && <ResultAlert ok={result.ok} message={result.message} />}
      <FieldGroup>
        <PasswordField
          label="Current password"
          name="current"
          autoComplete="current-password"
          value={current}
          onChange={setCurrent}
        />
        <div className="grid gap-3">
          <PasswordField
            label="New password"
            name="password"
            autoComplete="new-password"
            value={password}
            onChange={setPassword}
            describedBy={rulesId}
          />
          <PasswordRules id={rulesId} policy={config.policy} username={username} password={password} />
        </div>
        <PasswordField
          label="Repeat new password"
          name="confirm"
          autoComplete="new-password"
          value={confirm}
          onChange={setConfirm}
          invalid={confirm.length > 0 && !matches}
          description={confirm.length > 0 && !matches ? "The passwords don't match yet." : undefined}
        />
      </FieldGroup>
      <Button type="submit" size="lg" disabled={!ready}>
        {busy ? "Changing password…" : "Change password"}
      </Button>
    </form>
  )
}
