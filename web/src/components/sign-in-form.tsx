import { passkey, supportsPasskeys } from "@/lib/passkeys"
import { useState } from "react"

import { PasswordField } from "@/components/password-field"
import { ResultAlert } from "@/components/result-alert"
import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import {
  Field,
  FieldDescription,
  FieldGroup,
  FieldLabel,
} from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import { useAccount } from "@/lib/account"
import { type Account, api, type SiteConfig } from "@/lib/api"

type Props = {
  config: SiteConfig
  title: string
  description: React.ReactNode
}

/** Signs this browser in. Once it is, the account context changes and the page shows what was asked for. */
export function SignInForm({ config, title, description }: Props) {
  const { setAccount } = useAccount()
  const [username, setUsername] = useState("")
  const [password, setPassword] = useState("")
  const [remember, setRemember] = useState(true)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  async function withPasskey() {
    setBusy(true)
    setError(null)
    const result = await passkey(remember)
    setBusy(false)
    if (result.ok) setAccount(result.data)
    else setError(result.message)
  }

  async function submit(event: React.FormEvent) {
    event.preventDefault()
    if (busy) return
    setBusy(true)
    setError(null)
    const result = await api<Account>("signin", {
      username,
      password,
      remember,
    })
    setBusy(false)
    if (result.ok) {
      setPassword("")
      setAccount(result.data)
    } else {
      setError(result.message)
    }
  }

  return (
    <form onSubmit={submit} className="grid gap-6" noValidate>
      <div className="grid gap-2">
        <h1 className="font-heading text-2xl font-bold tracking-tight font-wide">
          {title}
        </h1>
        <p className="leading-relaxed text-muted-foreground">{description}</p>
      </div>
      {config.passkeys && supportsPasskeys() && (
        <Button
          type="button"
          variant="outline"
          disabled={busy}
          onClick={withPasskey}
        >
          Sign in with a passkey
        </Button>
      )}
      {error && <ResultAlert ok={false} message={error} />}
      <FieldGroup>
        <Field>
          <FieldLabel htmlFor="signin-username">Minecraft name</FieldLabel>
          <Input
            id="signin-username"
            name="username"
            autoComplete="username"
            value={username}
            onChange={(event) => setUsername(event.target.value)}
            spellCheck={false}
            autoCapitalize="off"
            maxLength={16}
            required
          />
        </Field>
        <PasswordField
          label="Password"
          name="password"
          autoComplete="current-password"
          value={password}
          onChange={setPassword}
        />
        <RememberField
          config={config}
          checked={remember}
          onChange={setRemember}
        />
      </FieldGroup>
      <Button type="submit" size="lg" disabled={busy || !username || !password}>
        {busy ? "Signing in…" : "Sign in"}
      </Button>
      <div className="grid gap-1 border-t pt-4 text-sm leading-relaxed text-muted-foreground">
        <p className="font-medium text-foreground">Forgot your password?</p>
        <p>
          <a
            className="text-primary underline underline-offset-4"
            href="/recover"
          >
            Use a recovery code
          </a>{" "}
          or ask a server administrator for a private password reset link.
        </p>
        <p className="mt-3 font-medium text-foreground">
          Don't have an account?
        </p>
        <p>
          Accounts are created from invite links that an administrator makes.
          Ask one for a link, then open it to choose your Minecraft name and
          password.
        </p>
      </div>
    </form>
  )
}

export function RememberField({
  config,
  checked,
  onChange,
}: {
  config: SiteConfig
  checked: boolean
  onChange: (checked: boolean) => void
}) {
  return (
    <Field orientation="horizontal">
      <Checkbox
        id="signin-remember"
        name="remember"
        checked={checked}
        onCheckedChange={(value) => onChange(value === true)}
      />
      <div className="grid gap-1">
        <FieldLabel htmlFor="signin-remember" className="font-normal">
          Keep me signed in on this browser
        </FieldLabel>
        <FieldDescription>
          For {config.rememberDays} days. Leave it off on a shared computer, and
          you're signed out when the browser closes.
        </FieldDescription>
      </div>
    </Field>
  )
}
