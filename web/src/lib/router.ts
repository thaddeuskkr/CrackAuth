import { useEffect, useState } from "react"

export type Route = "play" | "sessions" | "history" | "invite" | "reset" | "password" | "approve" | "rename" | "security" | "recover" | "missing"

function current(): Route {
  const path = window.location.pathname.replace(/\/+$/, "") || "/"
  if (path === "/" || path === "/play") return "play"
  if (path === "/security") return "security"
  if (path === "/recover") return "recover"
  if (path === "/sessions") return "sessions"
  if (path === "/history") return "history"
  if (path === "/invite") return "invite"
  if (path === "/reset") return "reset"
  if (path === "/password") return "password"
  if (path === "/approve") return "approve"
  if (path === "/rename") return "rename"
  return "missing"
}

/** A small router: the path picks the page, and links change it without reloading. */
export function useRoute(): Route {
  const [route, setRoute] = useState(current)
  useEffect(() => {
    const update = () => setRoute(current())
    window.addEventListener("popstate", update)
    return () => window.removeEventListener("popstate", update)
  }, [])
  return route
}

export function navigate(path: string, state?: unknown) {
  window.history.pushState(state ?? null, "", path)
  window.dispatchEvent(new PopStateEvent("popstate"))
  window.scrollTo({ top: 0 })
}
