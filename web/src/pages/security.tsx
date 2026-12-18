import { useEffect, useState } from "react"
import { CircleCheck, CircleX, Gamepad2, Monitor, RefreshCw, Ticket, Wifi } from "lucide-react"

import { ResultAlert } from "@/components/result-alert"
import { SignInForm } from "@/components/sign-in-form"
import { Button } from "@/components/ui/button"
import { useAccount } from "@/lib/account"
import { api, formatDateTime, type SiteConfig } from "@/lib/api"
import { navigate } from "@/lib/router"

type Page = "sessions" | "history"
type Entry = {
  kind: "browser" | "network" | "grant"
  id: string
  address: string | null
  created: number
  expires: number
  lastSeen?: number
  current?: boolean
  persistent?: boolean
  device?: string
}
type Game = {
  id: string
  address: string
  joinedAt: number
  authenticated: boolean
}
type Sessions = { entries: Entry[]; game: Game | null }
type Event = {
  id: string
  time: number
  status: number
  action: string
  address: string
}
type History = { events: Event[]; days: number; more: boolean }

const titles = { sessions: "Sessions", history: "Login history" }
const actions: Record<string, string> = {
  "passkey-add": "Passkey registration",
  "passkey-remove": "Passkey removal",
  "passkey-signin": "Passkey sign-in",
  "recovery-generate": "New recovery codes",
  "recovery-disable": "Recovery codes disabled",
  "recovery-reset": "Password reset with recovery code",
  signin: "Browser sign-in",
  signup: "Account registration",
  signout: "Browser sign-out",
  "signout-all": "Sign out everywhere",
  "game-password": "Game login with password",
  "game-browser": "Game login with browser approval",
  "game-grant": "Game login with join pass",
  "game-remembered": "Game login from a remembered network",
  "join-wrong-case": "Game join with incorrect capitalization",
  "join-banned": "Game join while disabled",
  "join-no-grant": "Game join without a valid pass",
  "join-locked-out": "Game join during lockout",
  "game-timeout": "Game login timed out",
  play: "Join pass request",
  approve: "Game approval",
  deny: "Game connection denial",
  password: "Password change",
  rename: "Name change",
  revoke: "Session removal",
  "revoke-browser": "Browser sign-out",
  "revoke-game": "Game disconnect",
  "revoke-grant": "Join pass cancellation",
  "revoke-network": "Forget network",
  "admin-signout": "Administrator signed you out",
  "admin-rename": "Administrator changed your name",
  "reset-link": "Administrator issued a password reset link",
  "password-reset": "Password reset using a link",
  resetpassword: "Administrator reset your password",
  ban: "Account disabled",
  unban: "Account enabled",
}

export function SecurityPage({ config, page }: { config: SiteConfig; page: Page }) {
  const { account } = useAccount()
  if (!account) {
    return (
      <SignInForm
        description="Use your Minecraft name and CrackAuth password."
        config={config}
        title={"Sign in to view your " + titles[page].toLowerCase()}
      />
    )
  }
  return <Security key={account.username} page={page} />
}

function Security({ page }: { page: Page }) {
  const { setAccount } = useAccount()
  const [sessions, setSessions] = useState<Sessions | null>(null)
  const [history, setHistory] = useState<(History & { cursors: string[] }) | null>(null)
  const [notice, setNotice] = useState<{ ok: boolean; message: string } | null>(null)
  const [confirm, setConfirm] = useState("")
  const [busy, setBusy] = useState(true)
  const [requested, setRequested] = useState<string[]>([])
  // Only advance the visible page when its request succeeds.
  const cursors = history?.cursors ?? []
  const before = cursors.at(-1)
  const next = page === "sessions" ? "history" : "sessions"

  useEffect(() => {
    let active = true
    async function load() {
      const cursor = requested.at(-1)
      const result =
        page === "sessions"
          ? await api<Sessions>("sessions")
          : await api<History>(cursor ? "history?before=" + cursor : "history")
      if (!active) return
      setBusy(false)
      if (result.status === 401) return setAccount(null)
      if (!result.ok) {
        setNotice({ ok: false, message: result.message })
      } else if ("entries" in result.data) setSessions(result.data)
      else setHistory({ ...result.data, cursors: requested })
    }
    void load()
    return () => {
      active = false
    }
  }, [page, requested, setAccount])

  function refresh(position: string[] = []) {
    setBusy(true)
    setNotice(null)
    setConfirm("")
    setRequested(position)
  }

  async function revoke(kind: string, id: string, current?: boolean) {
    setBusy(true)
    setConfirm("")
    const result = await api("revoke", { kind, id })
    if (result.status === 401 || (current && result.ok)) return setAccount(null)
    if (result.ok || result.status === 404) {
      setSessions(null)
      setRequested([])
    } else setBusy(false)
    setNotice({ ok: result.ok, message: result.message })
  }

  function control(kind: string, id: string, label: string, current?: boolean) {
    const key = kind + id
    return confirm === key ? (
      <div className="flex flex-wrap gap-2">
        <Button size="sm" variant="destructive" onClick={() => revoke(kind, id, current)}>
          Confirm {label.toLowerCase()}
        </Button>
        <Button size="sm" variant="outline" onClick={() => setConfirm("")}>
          Cancel
        </Button>
      </div>
    ) : (
      <Button size="sm" disabled={busy} variant="outline" onClick={() => setConfirm(key)}>
        {label}
      </Button>
    )
  }

  const game = sessions?.game
  const last = history?.events.at(-1)
  return (
    <div className="grid min-w-0 gap-5">
      <div className="grid gap-2">
        <div className="flex items-center justify-between gap-2">
          <h1 className="font-heading text-2xl font-bold tracking-tight font-wide">{titles[page]}</h1>
          <Button aria-label="Refresh" variant="ghost" size="icon" disabled={busy} onClick={() => refresh()}>
            <RefreshCw aria-hidden className={busy ? "motion-safe:animate-spin" : ""} />
          </Button>
        </div>
        <p className="text-sm leading-relaxed text-muted-foreground">
          {page === "sessions"
            ? "Review who has access. Sign out everywhere from the account menu if you see something unfamiliar."
            : history &&
              "Sign-ins and account changes from the last " +
                history.days +
                " days. Times are local to this device."}
        </p>
      </div>
      {notice && <ResultAlert {...notice} />}
      {busy && !sessions && !history && <p role="status">Loading…</p>}
      {sessions && (
        <>
          {game && (
            <section className="grid gap-2">
              <h2 className="flex items-center gap-2 font-semibold">
                <Gamepad2 size={17} aria-hidden />
                Minecraft
              </h2>
              <div className="grid justify-items-start gap-2 text-sm">
                <p className="break-all">
                  {game.authenticated ? "Signed in" : "Waiting for login"} · {game.address}
                </p>
                <p className="text-muted-foreground">Connected {formatDateTime(game.joinedAt)}</p>
                {control("game", game.id, "Disconnect")}
              </div>
            </section>
          )}
          {(["browser", "network", "grant"] as const).map((kind) => {
            const rows = sessions.entries
              .filter((e) => e.kind === kind)
              .sort((a, b) => Number(!!b.current) - Number(!!a.current))
            if (!rows.length) return null
            const Icon = { browser: Monitor, network: Wifi, grant: Ticket }[kind]
            return (
              <section key={kind}>
                <h2 className="flex items-center gap-2 font-semibold">
                  <Icon size={17} aria-hidden />
                  {
                    {
                      browser: "Browsers",
                      network: "Remembered networks",
                      grant: "Unused join passes",
                    }[kind]
                  }
                </h2>
                <ul className="divide-y">
                  {rows.map((entry) => (
                    <li key={entry.id} className="grid gap-1 py-3 text-sm last:pb-0">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <strong className="min-w-0 font-medium break-all">
                          {entry.device ?? entry.address}
                          {entry.current && <span className="text-muted-foreground"> · This browser</span>}
                        </strong>
                        {control(
                          kind,
                          entry.id,
                          {
                            browser: "Sign out",
                            network: "Forget",
                            grant: "Cancel pass",
                          }[kind],
                          entry.current
                        )}
                      </div>
                      <div className="grid gap-0.5 text-muted-foreground">
                        {entry.device && <span className="break-all">{entry.address}</span>}
                        <span>Started {formatDateTime(entry.created)}</span>
                        {entry.lastSeen !== undefined && (
                          <span>Last active {formatDateTime(entry.lastSeen)}</span>
                        )}
                        <span>
                          Expires {formatDateTime(entry.expires)}
                          {entry.persistent === false && " or when the browser closes"}
                        </span>
                      </div>
                    </li>
                  ))}
                </ul>
              </section>
            )
          })}
        </>
      )}
      {history && (
        <>
          <ol className="divide-y">
            {history.events.map((event) => {
              const ok = event.status === 200
              const Icon = ok ? CircleCheck : CircleX
              return (
                <li key={event.id} className="flex items-start gap-3 py-3 text-sm first:pt-0">
                  <Icon
                    size={17}
                    aria-hidden
                    className={"mt-0.5 shrink-0 " + (ok ? "text-primary" : "text-destructive")}
                  />
                  <div className="grid min-w-0 gap-1">
                    <strong className="font-medium">{actions[event.action] ?? "Account activity"}</strong>
                    <span className={ok ? "text-muted-foreground" : "text-destructive"}>
                      {ok ? "Successful" : event.status === 429 ? "Locked out" : "Failed"} ·{" "}
                      {formatDateTime(event.time)}
                    </span>
                    {event.address && (
                      <span className="break-all text-muted-foreground">{event.address}</span>
                    )}
                  </div>
                </li>
              )
            })}
          </ol>
          {!last && <p className="text-muted-foreground">No events in this period.</p>}
          {(before || history.more) && (
            <div className="flex justify-between">
              <Button
                variant="outline"
                disabled={busy || !before}
                onClick={() => refresh(cursors.slice(0, -1))}
              >
                Newer
              </Button>
              <Button
                variant="outline"
                disabled={busy || !history.more || !last}
                onClick={() => last && refresh([...cursors, last.id])}
              >
                Older
              </Button>
            </div>
          )}
        </>
      )}
      <Button variant="outline" onClick={() => navigate("/" + next)}>
        {titles[next]}
      </Button>
    </div>
  )
}
