import { useEffect, useState } from "react"

import { AccountMenu } from "@/components/account-menu"
import { ResultAlert } from "@/components/result-alert"
import { Card, CardContent } from "@/components/ui/card"
import { AccountProvider, useAccount } from "@/lib/account"
import { api, type SiteConfig } from "@/lib/api"
import { navigate, type Route, useRoute } from "@/lib/router"
import { cn } from "@/lib/utils"
import { ApprovePage } from "@/pages/approve"
import { InvitePage } from "@/pages/invite"
import { PasswordPage } from "@/pages/password"
import { PlayPage } from "@/pages/play"
import { RenamePage } from "@/pages/rename"

const TITLES: Record<Route, string> = {
  play: "Authorize a join",
  invite: "Create your account",
  password: "Change your password",
  approve: "Approve a connection",
  rename: "Change your name",
  missing: "Not found",
}

function NavLink({ to, route, current, children }: { to: string; route: Route; current: Route; children: string }) {
  const active = route === current
  return (
    <a
      href={to}
      aria-current={active ? "page" : undefined}
      onClick={(event) => {
        event.preventDefault()
        navigate(to)
      }}
      className={cn(
        "rounded-md px-3 py-1.5 text-sm transition-colors focus-visible:ring-3 focus-visible:ring-ring/50 focus-visible:outline-none",
        active ? "bg-accent text-accent-foreground" : "text-muted-foreground hover:text-foreground"
      )}
    >
      {children}
    </a>
  )
}

export function App() {
  return (
    <AccountProvider>
      <Site />
    </AccountProvider>
  )
}

function Site() {
  const route = useRoute()
  const { account } = useAccount()
  const [config, setConfig] = useState<SiteConfig | null>(null)
  const [failed, setFailed] = useState<string | null>(null)
  // A notice belongs to the page it was shown on, so moving to another page drops it.
  const [notice, setNotice] = useState<{ route: Route; ok: boolean; message: string } | null>(null)

  useEffect(() => {
    api<SiteConfig>("config").then((result) => {
      if (result.ok) {
        setConfig(result.data)
        // The admin's colour; the stylesheet derives the rest of the palette from it.
        document.documentElement.style.setProperty("--brand", result.data.accentColor)
      } else {
        setFailed(result.message)
      }
    })
  }, [])

  useEffect(() => {
    document.title = route === "play" && config?.requireWebGrant === false ? "Account" : TITLES[route]
  }, [route, config])

  return (
    <main className="mx-auto grid max-w-lg gap-4 px-5 py-8 sm:py-16">
      {config && account && (
        <header className="flex flex-wrap items-center justify-between gap-2">
          <nav aria-label="Pages" className="flex flex-wrap gap-1">
            <NavLink to="/" route="play" current={route}>
              {config.requireWebGrant ? "Authorize a join" : "Account"}
            </NavLink>
            {config.loginMethods.includes("browser") && (
              <NavLink to="/approve" route="approve" current={route}>
                Approve a connection
              </NavLink>
            )}
          </nav>
          <AccountMenu onNotice={(result) => setNotice({ route, ...result })} />
        </header>
      )}
      {notice?.route === route && <ResultAlert ok={notice.ok} message={notice.message} />}
      <Card>
        <CardContent>
          {failed ? (
            <div className="grid gap-2">
              <h1 className="font-heading font-wide text-2xl font-bold tracking-tight">This site isn't available</h1>
              <p className="leading-relaxed text-muted-foreground">{failed}</p>
            </div>
          ) : !config || account === undefined ? (
            <p className="text-muted-foreground">Loading…</p>
          ) : route === "invite" ? (
            <InvitePage config={config} />
          ) : route === "password" ? (
            <PasswordPage config={config} />
          ) : route === "approve" ? (
            <ApprovePage config={config} />
          ) : route === "rename" ? (
            <RenamePage config={config} />
          ) : route === "play" ? (
            <PlayPage config={config} />
          ) : (
            <div className="grid gap-2">
              <h1 className="font-heading font-wide text-2xl font-bold tracking-tight">There's no page here</h1>
              <p className="leading-relaxed text-muted-foreground">Check the address.</p>
            </div>
          )}
        </CardContent>
      </Card>
    </main>
  )
}

export default App
