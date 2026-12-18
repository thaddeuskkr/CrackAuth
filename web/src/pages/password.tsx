import { useEffect, useId, useState } from "react"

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
  if (!account) {
    return (
      <SignInForm
        config={config}
        title="Sign in to change your password"
        description="Use your Minecraft name and current password."
      />
    )
  }

  return <PasswordForm config={config} username={account.username} />
}

export function ResetPage({ config }: { config: SiteConfig }) {
  const [initial] = useState(() => window.location.hash.slice(1))
  const [preview, setPreview] = useState<
    { token: string; username: string } | { error: string } | null
  >(null)

  useEffect(() => {
    let revision = 0
    async function check(token: string) {
      const request = ++revision
      window.history.replaceState(null, "", "/reset")
      if (!token) {
        setPreview({
          error: "Open the full password reset link from your administrator.",
        })
        return
      }
      setPreview(null)
      const response = await api<{ username: string }>("reset-link", { token })
      if (request !== revision) return
      setPreview(
        response.ok
          ? { token, username: response.data.username }
          : { error: response.message }
      )
    }
    const readLink = () => void check(window.location.hash.slice(1))
    window.addEventListener("hashchange", readLink)
    void check(initial)
    return () => {
      revision++
      window.removeEventListener("hashchange", readLink)
    }
  }, [initial])

  if (!preview)
    return <p className="text-muted-foreground">Checking your reset link…</p>
  if ("error" in preview)
    return <ResultAlert ok={false} message={preview.error} />
  return (
    <PasswordForm
      config={config}
      username={preview.username}
      token={preview.token}
    />
  )
}

export function RecoverPage({ config }: { config: SiteConfig }) {
  return <PasswordForm config={config} username="" recovery />
}

function PasswordForm({
  config,
  username,
  token,
  recovery = false,
}: {
  config: SiteConfig
  username: string
  token?: string
  recovery?: boolean
}) {
  const resetting = recovery || !!token
  const { account, setAccount } = useAccount()
  const [current, setCurrent] = useState("")
  const [password, setPassword] = useState("")
  const [confirm, setConfirm] = useState("")
  const [busy, setBusy] = useState(false)
  const [result, setResult] = useState<{ ok: boolean; message: string } | null>(
    null
  )
  const rulesId = useId()

  const matches = password === confirm
  const ready =
    (token !== undefined || current.trim().length > 0) &&
    unmetRules(config.policy, username, password).size === 0 &&
    matches &&
    !busy

  async function submit(event: React.FormEvent) {
    event.preventDefault()
    if (!ready) return
    setBusy(true)
    setResult(null)
    const response = recovery
      ? await api<{ signedOut: boolean }>("recover", {
          code: current.trim(),
          password,
        })
      : token
        ? await api<{ signedOut: boolean }>("reset-password", {
            token,
            password,
          })
        : await api("password", { current, password })
    setBusy(false)
    setResult({ ok: response.ok, message: response.message })
    if (response.ok) {
      if (resetting && response.data.signedOut) setAccount(null)
      setCurrent("")
      setPassword("")
      setConfirm("")
    }
  }

  if (resetting && result?.ok) {
    return (
      <div className="grid gap-4">
        <ResultAlert ok message={result.message} />
        <a className="text-primary underline underline-offset-4" href="/">
          {account ? "Return to your account" : "Sign in"}
        </a>
      </div>
    )
  }

  return (
    <form onSubmit={submit} className="grid gap-6" noValidate>
      <div className="grid gap-2">
        <h1 className="font-heading text-2xl font-bold tracking-tight font-wide">
          {resetting ? "Reset" : "Change"} your password
        </h1>
        <p className="leading-relaxed text-muted-foreground">
          {username && (
            <>
              For <strong className="text-foreground">{username}</strong>.{" "}
            </>
          )}
          Join authorizations you made before the change stop working. Your game
          disconnects and {resetting ? "every browser" : "every other browser"}{" "}
          is signed out. {resetting && "All passkeys will be removed. "}
          {!recovery && "Any recovery codes will stop working."}
        </p>
      </div>
      {result && <ResultAlert ok={result.ok} message={result.message} />}
      <FieldGroup>
        {recovery ? (
          <PasswordField
            label="Recovery code"
            name="code"
            autoComplete="one-time-code"
            value={current}
            onChange={setCurrent}
          />
        ) : (
          !token && (
            <PasswordField
              label="Current password"
              name="current"
              autoComplete="current-password"
              value={current}
              onChange={setCurrent}
            />
          )
        )}
        <div className="grid gap-3">
          <PasswordField
            label="New password"
            name="password"
            autoComplete="new-password"
            value={password}
            onChange={setPassword}
            describedBy={rulesId}
          />
          <PasswordRules
            id={rulesId}
            policy={config.policy}
            username={username}
            password={password}
          />
        </div>
        <PasswordField
          label="Repeat new password"
          name="confirm"
          autoComplete="new-password"
          value={confirm}
          onChange={setConfirm}
          invalid={confirm.length > 0 && !matches}
          description={
            confirm.length > 0 && !matches
              ? "The passwords don't match yet."
              : undefined
          }
        />
      </FieldGroup>
      <Button type="submit" size="lg" disabled={!ready}>
        {busy ? "Saving…" : resetting ? "Reset password" : "Change password"}
      </Button>
    </form>
  )
}
