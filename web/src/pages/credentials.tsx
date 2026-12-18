import { useEffect, useState } from "react"
import { KeyRound, Download, Trash2 } from "lucide-react"
import { useAccount } from "@/lib/account"
import { api, formatDateTime, type SiteConfig } from "@/lib/api"
import { passkey, supportsPasskeys } from "@/lib/passkeys"
import { PasswordField } from "@/components/password-field"
import { ResultAlert } from "@/components/result-alert"
import { SignInForm } from "@/components/sign-in-form"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"

type Key = { id: string; label: string; created: number; lastUsed?: number }
type Credentials = { keys: Key[]; remaining: number }
type Action =
  "passkey-enroll" | "passkey-remove" | "recovery-generate" | "recovery-disable"

export function CredentialsPage({ config }: { config: SiteConfig }) {
  const { account } = useAccount()
  if (!account)
    return (
      <SignInForm
        config={config}
        title="Sign in to manage account security"
        description="Sign in with a passkey or your password."
      />
    )
  return <Manage key={account.username} config={config} />
}

function Manage({ config }: { config: SiteConfig }) {
  const { setAccount } = useAccount()
  const [data, setData] = useState<Credentials>()
  const [notice, setNotice] = useState<{ ok: boolean; message: string }>()
  const [choice, setChoice] = useState<{
    action: Action
    title: string
    id?: string
  }>()
  const [password, setPassword] = useState("")
  const [label, setLabel] = useState("")
  const [busy, setBusy] = useState(false)
  const [codes, setCodes] = useState<string[]>([])
  const [revision, refresh] = useState(0)
  useEffect(() => {
    let active = true
    api<Credentials>("credentials").then((result) => {
      if (!active) return
      if (result.status === 401) setAccount(null)
      else if (result.ok) setData(result.data)
      else setNotice(result)
    })
    return () => {
      active = false
    }
  }, [revision, setAccount])

  function choose(action: Action, title: string, id?: string) {
    setChoice({ action, title, id })
    setNotice(undefined)
    setPassword("")
    setLabel("")
  }

  async function submit(e: React.FormEvent) {
    e.preventDefault()
    if (!choice || busy || !password) return
    setBusy(true)
    setNotice(undefined)
    const result =
      choice.action === "passkey-enroll"
        ? await passkey(false, { password, label: label.trim() })
        : await api<{ codes?: string[] }>(choice.action, {
            password,
            id: choice.id,
          })
    setPassword("")
    setBusy(false)
    setNotice({ ok: result.ok, message: result.message })
    if (result.ok) {
      setChoice(undefined)
      if ("codes" in result.data) setCodes(result.data.codes ?? [])
      refresh((v) => v + 1)
    }
  }

  function download() {
    const file = new Blob([codes.join("\n") + "\n"], { type: "text/plain" })
    const link = document.createElement("a")
    link.href = URL.createObjectURL(file)
    link.download = "crackauth-recovery-codes.txt"
    link.click()
    setTimeout(() => URL.revokeObjectURL(link.href), 1000)
  }

  return (
    <div className="grid min-w-0 gap-6">
      <h1 className="font-heading text-2xl font-bold tracking-tight font-wide">
        Account security
      </h1>
      {notice && <ResultAlert {...notice} />}
      {codes.length > 0 ? (
        <section className="grid min-w-0 gap-3">
          <p>
            Each code can reset your password once. Keep these private. You
            won't see them again.
          </p>
          <pre className="rounded-lg border bg-muted/40 p-3 text-xs break-all whitespace-pre-wrap select-all">
            {codes.join("\n")}
          </pre>
          <Button onClick={download}>
            <Download />
            Download codes
          </Button>
          <Button variant="outline" onClick={() => setCodes([])}>
            I've saved my codes
          </Button>
        </section>
      ) : choice ? (
        <form className="grid gap-4" onSubmit={submit}>
          <h2 className="text-lg font-semibold break-words">{choice.title}</h2>
          {choice.action === "passkey-enroll" && (
            <label className="grid gap-2 text-sm">
              Passkey name
              <Input
                autoComplete="off"
                placeholder="My phone"
                value={label}
                onChange={(e) => setLabel(e.target.value)}
                maxLength={64}
                required
              />
            </label>
          )}
          {choice.action.startsWith("recovery-") && (
            <p>All previous recovery codes will stop working.</p>
          )}
          <PasswordField
            label="Current password"
            name="current"
            autoComplete="current-password"
            value={password}
            onChange={setPassword}
          />
          <Button
            disabled={
              busy ||
              !password ||
              (choice.action === "passkey-enroll" && !label.trim())
            }
          >
            {busy ? "Working…" : "Confirm"}
          </Button>
          <Button
            type="button"
            variant="outline"
            disabled={busy}
            onClick={() => {
              setPassword("")
              setChoice(undefined)
              setNotice(undefined)
            }}
          >
            Cancel
          </Button>
        </form>
      ) : data ? (
        <>
          <section className="grid gap-3">
            <h2 className="flex items-center gap-2 text-lg font-semibold">
              <KeyRound size={18} />
              Passkeys
            </h2>
            <p className="text-sm text-muted-foreground">
              Sign in to the website with your device's screen lock. Your
              password still works.
            </p>
            {data.keys.map((key) => (
              <div
                key={key.id}
                className="flex items-center justify-between gap-3 border-t pt-3"
              >
                <div className="min-w-0">
                  <strong className="break-all">{key.label}</strong>
                  <p className="text-sm text-muted-foreground">
                    {key.lastUsed
                      ? "Last used " + formatDateTime(key.lastUsed)
                      : "Added " + formatDateTime(key.created)}
                  </p>
                </div>
                <Button
                  variant="outline"
                  size="icon"
                  aria-label={"Remove " + key.label}
                  onClick={() =>
                    choose(
                      "passkey-remove",
                      "Remove " + key.label + "?",
                      key.id
                    )
                  }
                >
                  <Trash2 />
                </Button>
              </div>
            ))}
            {config.passkeys && supportsPasskeys() ? (
              <Button
                disabled={data.keys.length >= 10}
                onClick={() => choose("passkey-enroll", "Add a passkey")}
              >
                Add a passkey
              </Button>
            ) : (
              <p className="text-sm text-muted-foreground">
                Adding passkeys requires a supported browser and the site's
                secure domain.
              </p>
            )}
          </section>
          <section className="grid gap-3 border-t pt-5">
            <h2 className="text-lg font-semibold">Recovery codes</h2>
            <p className="text-sm text-muted-foreground">
              Use a single-use code to reset a forgotten password without an
              administrator. {data.remaining} remaining.
            </p>
            <Button
              variant="outline"
              onClick={() =>
                choose("recovery-generate", "Generate recovery codes?")
              }
            >
              {data.remaining
                ? "Replace recovery codes"
                : "Generate recovery codes"}
            </Button>
            {data.remaining > 0 && (
              <Button
                variant="ghost"
                onClick={() =>
                  choose("recovery-disable", "Disable recovery codes?")
                }
              >
                Disable recovery codes
              </Button>
            )}
          </section>
        </>
      ) : (
        !notice && <p role="status">Loading…</p>
      )}
    </div>
  )
}
