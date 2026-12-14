import { Check, Circle } from "lucide-react"

import { type SiteConfig, unmetRules } from "@/lib/api"
import { cn } from "@/lib/utils"

/** The password policy as a checklist that ticks off each rule as the password meets it. */
export function PasswordRules({
  id,
  policy,
  username,
  password,
}: {
  id: string
  policy: SiteConfig["policy"]
  username: string
  password: string
}) {
  const unmet = unmetRules(policy, username, password)
  return (
    <ul id={id} className="grid gap-1 text-sm" aria-label="Password requirements">
      {policy.rules.map((rule) => {
        const met = password.length > 0 && !unmet.has(rule.id)
        return (
          <li
            key={rule.id}
            className={cn(
              "flex items-center gap-2 transition-colors",
              met ? "text-accent-foreground" : "text-muted-foreground"
            )}
          >
            {met ? (
              <Check className="size-3.5 shrink-0" aria-hidden />
            ) : (
              <Circle className="size-3 shrink-0 opacity-60" aria-hidden />
            )}
            <span>
              {rule.description}
              <span className="sr-only">{met ? ", met" : ", not met yet"}</span>
            </span>
          </li>
        )
      })}
    </ul>
  )
}
