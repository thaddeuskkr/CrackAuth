import type { SiteConfig } from "@/lib/api"

/** One sentence on what to do once in game, for the login methods this server allows. */
export function LoginHint({ config }: { config: SiteConfig }) {
  const browser = config.loginMethods.includes("browser")
  const password = config.loginMethods.includes("password")
  const command = <kbd className="rounded bg-muted px-1.5 py-0.5 font-sans text-foreground">/login</kbd>
  if (!browser && !password) {
    return <>Join <strong className="text-foreground">{config.host}</strong> in Minecraft and you can play.</>
  }
  return (
    <>
      Join <strong className="text-foreground">{config.host}</strong> in Minecraft. You can't move or chat until you{" "}
      {browser && "approve the connection with the link the game shows"}
      {browser && password && ", or type "}
      {!browser && password && "type "}
      {password && <>{command} with your password</>}.
    </>
  )
}
