import { useCallback, useEffect, useRef, useState } from "react"
import { CircleAlert, CircleCheck } from "lucide-react"

import { ResultAlert } from "@/components/result-alert"
import { SignInForm } from "@/components/sign-in-form"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Field, FieldDescription, FieldLabel } from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import { useAccount } from "@/lib/account"
import { api, clock, formatTime, type SiteConfig } from "@/lib/api"
import { navigate } from "@/lib/router"

type Waiting = {
  username: string
  address: string
  browserAddress: string
  sameNetwork: boolean
  requireSameNetwork: boolean
  joinedAt: number
  expiresAt: number
}

type State =
  | { kind: "enter" }
  | { kind: "checking" }
  | { kind: "found"; waiting: Waiting }
  | { kind: "done"; approved: boolean; message: string }

/** Formats what was typed as the game shows codes: four letters, a dash, four letters. */
function formatCode(typed: string) {
  const letters = typed.toUpperCase().replace(/[^A-Z]/g, "").slice(0, 8)
  return letters.length > 4 ? `${letters.slice(0, 4)}-${letters.slice(4)}` : letters
}

/** The code arrives in the URL fragment when the player clicks the link in game. */
function readCode() {
  return formatCode(decodeURIComponent(window.location.hash.replace(/^#/, "")))
}

function Countdown({ until }: { until: number }) {
  const [left, setLeft] = useState(() => until - Date.now())
  useEffect(() => {
    const timer = window.setInterval(() => setLeft(until - Date.now()), 1000)
    return () => window.clearInterval(timer)
  }, [until])
  return <span className="tabular-nums">{clock(left)}</span>
}

export function ApprovePage({ config }: { config: SiteConfig }) {
  const { account } = useAccount()
  const [code, setCode] = useState(readCode)
  const [state, setState] = useState<State>({ kind: "enter" })
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const complete = code.length === 9

  const lookUp = useCallback(async (value: string) => {
    setError(null)
    setState({ kind: "checking" })
    const result = await api<Waiting>("approval", { code: value })
    if (result.ok) {
      setState({ kind: "found", waiting: result.data })
    } else {
      setState({ kind: "enter" })
      setError(result.message)
    }
  }, [])

  // Arriving from the game's link with a code: look it up as soon as the browser is signed in.
  const autoChecked = useRef(false)
  useEffect(() => {
    if (account && complete && !autoChecked.current) {
      autoChecked.current = true
      void lookUp(code)
    }
  }, [account, complete, code, lookUp])

  if (!config.loginMethods.includes("browser")) {
    return (
      <div className="grid gap-3">
        <h1 className="font-heading font-wide text-2xl font-bold tracking-tight">Approving in the browser is off</h1>
        <p className="leading-relaxed text-muted-foreground">
          This server doesn't approve connections here. Type <kbd>/login</kbd> with your password in game instead.
        </p>
      </div>
    )
  }

  if (account === null) {
    return (
      <SignInForm
        config={config}
        title="Sign in to approve"
        description={
          complete ? (
            <>
              Sign in to the account that's connecting to approve code{" "}
              <strong className="font-heading font-semi-wide text-foreground">{code}</strong>.
            </>
          ) : (
            "Sign in to the account that's connecting, then enter the code the game shows."
          )
        }
      />
    )
  }

  async function decide(approve: boolean) {
    setBusy(true)
    setError(null)
    const result = await api("approve", { code, approve })
    setBusy(false)
    if (result.ok) {
      // The code is spent; drop it from the address bar and history.
      window.history.replaceState(null, "", "/approve")
      setState({ kind: "done", approved: approve, message: result.message })
    } else {
      setError(result.message)
      if (result.status === 404) setState({ kind: "enter" })
    }
  }

  if (state.kind === "done") {
    return (
      <div className="grid gap-4">
        <div className="flex items-center gap-3">
          {state.approved ? (
            <CircleCheck className="size-7 text-primary" aria-hidden />
          ) : (
            <CircleAlert className="size-7 text-destructive" aria-hidden />
          )}
          <h1 className="font-heading font-wide text-2xl font-bold tracking-tight">
            {state.approved ? "Connection approved" : "Connection denied"}
          </h1>
        </div>
        <p className="leading-relaxed text-muted-foreground">
          {state.approved
            ? "Go back to the game: you can move, chat and play now."
            : "That connection was disconnected. If it wasn't you, change your password and sign out everywhere."}
        </p>
        {!state.approved && (
          <Button variant="outline" onClick={() => navigate("/password")}>
            Change password
          </Button>
        )}
      </div>
    )
  }

  if (state.kind === "found") {
    const waiting = state.waiting
    const blocked = waiting.requireSameNetwork && !waiting.sameNetwork
    return (
      <div className="grid gap-6">
        <div className="grid gap-2">
          <h1 className="font-heading font-wide text-2xl font-bold tracking-tight">Approve this connection?</h1>
          <p className="leading-relaxed text-muted-foreground">
            Only approve it if you just joined and the game is showing{" "}
            <strong className="font-heading font-semi-wide text-foreground">{code}</strong>.
          </p>
        </div>
        <dl className="grid grid-cols-[auto_1fr] gap-x-6 gap-y-3 rounded-xl border bg-muted/40 p-4 text-sm">
          <dt className="text-muted-foreground">Playing as</dt>
          <dd className="font-semibold">{waiting.username}</dd>
          <dt className="text-muted-foreground">Game address</dt>
          <dd className="grid justify-items-start gap-1.5">
            <span className="font-semibold">{waiting.address}</span>
            {waiting.sameNetwork ? (
              <Badge variant="secondary">Same network as this browser</Badge>
            ) : (
              <Badge variant="outline" className="border-destructive/50 text-destructive">
                Not this browser's network ({waiting.browserAddress})
              </Badge>
            )}
          </dd>
          <dt className="text-muted-foreground">Connected at</dt>
          <dd>{formatTime(waiting.joinedAt)}</dd>
          <dt className="text-muted-foreground">Waits for</dt>
          <dd>
            <Countdown until={waiting.expiresAt} />
          </dd>
        </dl>
        {error && <ResultAlert ok={false} message={error} />}
        {blocked && (
          <ResultAlert
            ok={false}
            message="This server only accepts approvals from the network the game connects from. Approve it from a browser on that network."
          />
        )}
        <div className="grid gap-3 sm:grid-cols-2">
          <Button size="lg" onClick={() => decide(true)} disabled={busy || blocked}>
            Approve and play
          </Button>
          <Button size="lg" variant="outline" onClick={() => decide(false)} disabled={busy}>
            Deny and disconnect
          </Button>
        </div>
      </div>
    )
  }

  return (
    <form
      className="grid gap-6"
      noValidate
      onSubmit={(event) => {
        event.preventDefault()
        if (complete) void lookUp(code)
      }}
    >
      <div className="grid gap-2">
        <h1 className="font-heading font-wide text-2xl font-bold tracking-tight">Approve a connection</h1>
        <p className="leading-relaxed text-muted-foreground">
          When you join, the game shows a code. Enter it here, or click the link next to it in the game.
        </p>
      </div>
      {error && <ResultAlert ok={false} message={error} />}
      <Field>
        <FieldLabel htmlFor="approve-code">Code from the game</FieldLabel>
        <Input
          id="approve-code"
          name="code"
          value={code}
          onChange={(event) => setCode(formatCode(event.target.value))}
          placeholder="BCDF-GHJK"
          autoComplete="one-time-code"
          autoCapitalize="characters"
          spellCheck={false}
          inputMode="text"
          className="font-heading font-wide h-14 text-center text-2xl font-bold tracking-[0.2em] placeholder:text-muted-foreground/40 md:text-2xl"
        />
        <FieldDescription>Eight letters. Codes work while the game shows them, for your own account only.</FieldDescription>
      </Field>
      <Button type="submit" size="lg" disabled={!complete || state.kind === "checking"}>
        {state.kind === "checking" ? "Looking it up…" : "Continue"}
      </Button>
    </form>
  )
}
