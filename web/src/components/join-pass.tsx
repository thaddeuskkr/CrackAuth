import { useEffect, useState } from "react"
import { Check, Copy } from "lucide-react"

import { Button } from "@/components/ui/button"
import { clock, type LoginMethod } from "@/lib/api"
import { cn } from "@/lib/utils"

type Props = {
  username: string
  host: string
  address: string
  expiresAt: number
  issuedAt: number
  loginMethods: LoginMethod[]
  onRenew: () => void
}

function remaining(expiresAt: number) {
  return Math.max(0, expiresAt - Date.now())
}

/**
 * The join pass shown after authorizing: where to connect, as whom, and how long the authorization lasts. The stub
 * drains as the time runs out.
 */
export function JoinPass({ username, host, address, expiresAt, issuedAt, loginMethods, onRenew }: Props) {
  const [left, setLeft] = useState(() => remaining(expiresAt))
  const [copied, setCopied] = useState(false)
  const expired = left === 0
  const total = Math.max(1, expiresAt - issuedAt)

  useEffect(() => {
    if (expired) return
    const timer = window.setInterval(() => setLeft(remaining(expiresAt)), 1000)
    return () => window.clearInterval(timer)
  }, [expiresAt, expired])

  async function copy() {
    try {
      await navigator.clipboard.writeText(host)
      setCopied(true)
      window.setTimeout(() => setCopied(false), 1600)
    } catch {
      setCopied(false)
    }
  }

  return (
    <section
      aria-label="Join pass"
      className={cn(
        "pass-notches animate-in fade-in-0 zoom-in-95 duration-300 grid overflow-hidden rounded-2xl bg-primary text-primary-foreground [--notch-y:calc(100%-4rem)]",
        expired && "bg-muted text-muted-foreground"
      )}
    >
      <div className="grid gap-5 p-6">
        <div className="flex items-start justify-between gap-4">
          <p className="text-sm opacity-80">{expired ? "Expired pass" : "Join pass, works once"}</p>
          <p className="text-sm opacity-80">Play as {username}</p>
        </div>
        <div className="grid gap-1">
          <p className="text-sm opacity-80">Server address</p>
          <div className="flex items-center gap-2">
            <p className="font-heading font-wide min-w-0 text-3xl leading-none font-bold tracking-tight break-all sm:text-4xl">
              {host}
            </p>
            <Button
              type="button"
              size="icon"
              variant="ghost"
              disabled={expired}
              onClick={copy}
              className="shrink-0 text-current hover:bg-current/10 hover:text-current"
              aria-label={copied ? "Address copied" : "Copy the server address"}
            >
              {copied ? <Check /> : <Copy />}
            </Button>
          </div>
        </div>
        {loginMethods.length > 0 && !expired && (
          <p className="text-sm leading-relaxed opacity-90">
            Once you're in, {loginMethods.includes("browser") ? "open the link the game shows to approve the connection" : ""}
            {loginMethods.length === 2 ? ", or " : ""}
            {loginMethods.includes("password") && (
              <>
                type <kbd className="rounded bg-current/10 px-1.5 py-0.5 font-sans">/login</kbd> and your password
              </>
            )}
            .
          </p>
        )}
      </div>
      <div className="relative border-t-2 border-dashed border-current/25 px-6 py-4">
        {expired ? (
          <div className="flex items-center justify-between gap-4">
            <p className="text-sm">This pass ran out before you joined.</p>
            <Button type="button" variant="default" size="sm" onClick={onRenew}>
              Authorize again
            </Button>
          </div>
        ) : (
          <div className="flex items-center justify-between gap-4">
            <p className="text-sm opacity-80">
              Valid from {address}
            </p>
            <p className="font-heading font-semi-wide text-2xl font-semibold tabular-nums" aria-live="off">
              <span className="sr-only">Time left </span>
              {clock(left)}
            </p>
          </div>
        )}
        {!expired && (
          <div
            className="absolute inset-x-0 bottom-0 h-1 origin-left bg-current/40 transition-transform duration-1000 ease-linear"
            style={{ transform: `scaleX(${left / total})` }}
            aria-hidden
          />
        )}
      </div>
    </section>
  )
}
