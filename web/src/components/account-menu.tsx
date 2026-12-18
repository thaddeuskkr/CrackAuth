import { ChevronDown, ShieldCheck, History, MonitorSmartphone, KeyRound, LogOut, MonitorX, PencilLine } from "lucide-react"
import { useState } from "react"

import { Button } from "@/components/ui/button"
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu"
import { useAccount } from "@/lib/account"
import { navigate } from "@/lib/router"

/** The signed-in account's name, opening a menu to change the password or sign out. */
export function AccountMenu({ onNotice }: { onNotice: (result: { ok: boolean; message: string }) => void }) {
  const { account, signOut } = useAccount()
  const [open, setOpen] = useState(false)
  if (!account) return null
  return (
    <DropdownMenu open={open} onOpenChange={setOpen} modal={false}>
      <DropdownMenuTrigger asChild>
        <Button variant="outline" size="sm" className="gap-1.5">
          <span className="max-w-[16ch] truncate">{account.username}</span>
          <ChevronDown aria-hidden />
        </Button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end" className="w-60">
        <DropdownMenuLabel className="font-normal text-muted-foreground">
          Signed in as <span className="font-semibold text-foreground">{account.username}</span>
        </DropdownMenuLabel>
        <DropdownMenuSeparator />
        <DropdownMenuItem onSelect={() => navigate("/security")}>
          <ShieldCheck aria-hidden />
          Account security
        </DropdownMenuItem>
        <DropdownMenuItem onSelect={() => navigate("/sessions")}>
          <MonitorSmartphone aria-hidden />
          Sessions
        </DropdownMenuItem>
        <DropdownMenuItem onSelect={() => navigate("/history")}>
          <History aria-hidden />
          Login history
        </DropdownMenuItem>
        <DropdownMenuSeparator />
        {account.canRename && (
          <DropdownMenuItem onSelect={() => navigate("/rename")}>
            <PencilLine aria-hidden />
            Change name
          </DropdownMenuItem>
        )}
        <DropdownMenuItem onSelect={() => navigate("/password")}>
          <KeyRound aria-hidden />
          Change password
        </DropdownMenuItem>
        <DropdownMenuItem onSelect={() => signOut().then(onNotice)}>
          <LogOut aria-hidden />
          Sign out
        </DropdownMenuItem>
        <DropdownMenuItem variant="destructive" onSelect={() => signOut(true).then(onNotice)}>
          <MonitorX aria-hidden />
          Sign out everywhere
        </DropdownMenuItem>
      </DropdownMenuContent>
    </DropdownMenu>
  )
}
