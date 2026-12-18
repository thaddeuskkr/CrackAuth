import { useState } from "react"

import { JoinPass } from "@/components/join-pass"
import { LoginHint } from "@/components/login-hint"
import { ResultAlert } from "@/components/result-alert"
import { SignInForm } from "@/components/sign-in-form"
import { Button } from "@/components/ui/button"
import { useAccount } from "@/lib/account"
import { api, formatDateTime, type LoginMethod, type SiteConfig } from "@/lib/api"
import { navigate } from "@/lib/router"

type Pass = {
  username: string
  address: string
  host: string
  expiresAt: number
  issuedAt: number
  loginMethods: LoginMethod[]
}

export function PlayPage({ config }: { config: SiteConfig }) {
  const { account, setAccount } = useAccount()
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [pass, setPass] = useState<Pass | null>(null)
  if (!account) {
    return (
      <SignInForm
        config={config}
        title="Sign in"
        description={
          config.requireWebGrant
            ? "Sign in to authorize your joins."
            : config.loginMethods.includes("browser")
              ? "Sign in to approve your connections."
              : "Sign in to manage your account."
        }
      />
    )
  }

  async function authorize() {
    setBusy(true)
    setError(null)
    const result = await api<Pass>("play", {})
    setBusy(false)
    if (result.status === 401) return setAccount((current) => current === account ? null : current)
    if (result.ok) {
      setPass({ ...result.data, issuedAt: Date.now() })
    } else {
      setError(result.message)
    }
  }

  if (pass) {
    return (
      <div className="grid gap-4">
        <h1 className="font-heading font-wide text-2xl font-bold tracking-tight">You're cleared to join</h1>
        <JoinPass {...pass} onRenew={() => setPass(null)} />
        <p className="text-sm leading-relaxed text-muted-foreground">
          Join from this network within the time shown. If the game says to authorize first, your game is connecting
          from a different address than this page; turn off any VPN and try again.
        </p>
      </div>
    )
  }

  if (account.nameTaken) {
    return (
      <div className="grid gap-6">
        <div className="grid gap-2">
          <h1 className="font-heading font-wide text-2xl font-bold tracking-tight">Your name was taken</h1>
          <p className="leading-relaxed text-muted-foreground">
            Someone renamed their Minecraft account to <strong className="text-foreground">{account.username}</strong>
            , so you can't join under that name any more.{" "}
            {account.canRename
              ? "Choose a new name and you keep your inventory, progress and permissions."
              : "Ask an administrator to give your account a new name. You keep your inventory, progress and permissions."}
          </p>
        </div>
        {account.canRename && (
          <Button size="lg" onClick={() => navigate("/rename")}>
            Choose a new name
          </Button>
        )}
      </div>
    )
  }

  return (
    <div className="grid gap-6">
      <div className="grid gap-2">
        <h1 className="font-heading font-wide text-2xl font-bold tracking-tight">Ready when you are, {account.username}</h1>
        <p className="leading-relaxed text-muted-foreground">
          {config.requireWebGrant ? (
            <>
              Authorize each join before you connect. It lets one connection from your network through within{" "}
              {config.grantMinutes} minutes.
            </>
          ) : (
            <LoginHint config={config} />
          )}
        </p>
      </div>
      {error && <ResultAlert ok={false} message={error} />}
      {config.requireWebGrant && (
        <>
          <Button size="lg" onClick={authorize} disabled={busy}>
            {busy ? "Authorizing…" : "Authorize a join"}
          </Button>
          <p className="text-sm leading-relaxed text-muted-foreground">
            This page sees you at <strong className="text-foreground">{config.address}</strong>. Use it on the same
            network you play from.
          </p>
        </>
      )}
      <p className="border-t pt-4 text-sm text-muted-foreground">
        {account.lastLoginAt
          ? `Your last game login was ${formatDateTime(account.lastLoginAt)}.`
          : "You haven't played yet."}
      </p>
    </div>
  )
}
