import { CircleAlert, CircleCheck } from "lucide-react"

import { Alert, AlertDescription } from "@/components/ui/alert"

export function ResultAlert({ ok, message }: { ok: boolean; message: string }) {
  return (
    <Alert variant={ok ? "default" : "destructive"} aria-live="polite">
      {ok ? <CircleCheck className="text-primary" /> : <CircleAlert />}
      <AlertDescription className={ok ? "text-foreground" : undefined}>{message}</AlertDescription>
    </Alert>
  )
}
