import { createContext, useCallback, useContext, useEffect, useState } from "react"

import { type Account, api } from "@/lib/api"

type AccountState = {
  /** undefined while checking, null when signed out. */
  account: Account | null | undefined
  setAccount: React.Dispatch<React.SetStateAction<Account | null | undefined>>
  signOut: (everywhere?: boolean) => Promise<{ ok: boolean; message: string }>
}

const AccountContext = createContext<AccountState | null>(null)

export function AccountProvider({ children }: { children: React.ReactNode }) {
  const [account, setAccount] = useState<Account | null | undefined>(undefined)

  useEffect(() => {
    api<Account>("session").then((result) => setAccount(result.ok ? result.data : null))
  }, [])

  const signOut = useCallback(async (everywhere?: boolean) => {
    const result = await api(everywhere ? "signout-all" : "signout", {})
    if (result.ok || result.status === 401) setAccount(null)
    return { ok: result.ok, message: result.message }
  }, [])

  return <AccountContext.Provider value={{ account, setAccount, signOut }}>{children}</AccountContext.Provider>
}

export function useAccount(): AccountState {
  const state = useContext(AccountContext)
  if (!state) throw new Error("useAccount needs an AccountProvider")
  return state
}
