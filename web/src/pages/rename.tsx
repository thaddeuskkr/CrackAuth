import { useState } from "react"

import { PasswordField } from "@/components/password-field"
import { ResultAlert } from "@/components/result-alert"
import { SignInForm } from "@/components/sign-in-form"
import { Button } from "@/components/ui/button"
import { Field, FieldDescription, FieldGroup, FieldLabel } from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import { useAccount } from "@/lib/account"
import { type Account, api, NAME_PATTERN, type SiteConfig } from "@/lib/api"
import { navigate } from "@/lib/router"

export function RenamePage({ config }: { config: SiteConfig }) {
  const { account } = useAccount()
  if (!account) {
    return (
      <SignInForm
        config={config}
        title="Sign in to change your name"
        description="Sign in with the name your account has now."
      />
    )
  }

  return <RenameForm account={account} config={config} />
}

function RenameForm({ account, config }: { account: Account; config: SiteConfig }) {
  const { setAccount } = useAccount()
  const [username, setUsername] = useState("")
  const [password, setPassword] = useState("")
  const [busy, setBusy] = useState(false)
  const [result, setResult] = useState<{ ok: boolean; message: string } | null>(null)

  if (result?.ok) {
    return (
      <div className="grid gap-6">
        <div className="grid gap-2">
          <h1 className="font-heading font-wide text-2xl font-bold tracking-tight">Name changed</h1>
          <p className="leading-relaxed text-muted-foreground">{result.message}</p>
        </div>
        <Button size="lg" onClick={() => navigate("/")}>
          {config.requireWebGrant ? "Authorize a join" : "Done"}
        </Button>
      </div>
    )
  }

  if (!account.canRename) {
    return (
      <div className="grid gap-2">
        <h1 className="font-heading font-wide text-2xl font-bold tracking-tight">Change your name</h1>
        <p className="leading-relaxed text-muted-foreground">
          {config.renames === "never"
            ? "Only an administrator can change your name."
            : "You can change your name if someone renames their Minecraft account to it. Until then, " +
              account.username +
              " stays yours."}
        </p>
      </div>
    )
  }

  const nameValid = NAME_PATTERN.test(username)
  const ready = nameValid && username !== account.username && password.length > 0 && !busy

  async function submit(event: React.FormEvent) {
    event.preventDefault()
    if (!ready) return
    setBusy(true)
    setResult(null)
    const response = await api<Account>("rename", { username, password })
    setBusy(false)
    setResult({ ok: response.ok, message: response.message })
    if (response.ok) {
      setUsername("")
      setPassword("")
      setAccount((current) => current === account ? { ...account, ...response.data } : current)
    }
  }

  return (
    <form onSubmit={submit} className="grid gap-6" noValidate>
      <div className="grid gap-2">
        <h1 className="font-heading font-wide text-2xl font-bold tracking-tight">Change your name</h1>
        <p className="leading-relaxed text-muted-foreground">
          {account.nameTaken ? (
            <>
              A Minecraft account uses the name <strong className="text-foreground">{account.username}</strong> now,
              so you can't join under it. Pick a new name to keep playing.
            </>
          ) : (
            <>
              Your account is called <strong className="text-foreground">{account.username}</strong>.
            </>
          )}{" "}
          You keep your inventory, progress and permissions.
        </p>
      </div>
      {result && <ResultAlert ok={result.ok} message={result.message} />}
      <FieldGroup>
        <Field data-invalid={(username.length > 0 && !nameValid) || undefined}>
          <FieldLabel htmlFor="rename-username">New Minecraft name</FieldLabel>
          <Input
            id="rename-username"
            name="username"
            autoComplete="off"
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
        <PasswordField
          label="Password"
          name="password"
          autoComplete="current-password"
          value={password}
          onChange={setPassword}
        />
      </FieldGroup>
      <Button type="submit" size="lg" disabled={!ready}>
        {busy ? "Changing name…" : "Change name"}
      </Button>
    </form>
  )
}
