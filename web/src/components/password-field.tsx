import { useId, useState } from "react"
import { Eye, EyeOff } from "lucide-react"

import { Button } from "@/components/ui/button"
import { Field, FieldDescription, FieldLabel } from "@/components/ui/field"
import { Input } from "@/components/ui/input"

type Props = {
  label: string
  name: string
  value: string
  onChange: (value: string) => void
  autoComplete: "current-password" | "new-password" | "one-time-code"
  description?: React.ReactNode
  invalid?: boolean
  describedBy?: string
}

/** A password input with a button that shows what was typed, for players typing on unfamiliar keyboards. */
export function PasswordField({
  label,
  name,
  value,
  onChange,
  autoComplete,
  description,
  invalid,
  describedBy,
}: Props) {
  const id = useId()
  const [visible, setVisible] = useState(false)
  return (
    <Field data-invalid={invalid || undefined}>
      <FieldLabel htmlFor={id}>{label}</FieldLabel>
      <div className="relative">
        <Input
          id={id}
          name={name}
          type={visible ? "text" : "password"}
          autoComplete={autoComplete}
          value={value}
          onChange={(event) => onChange(event.target.value)}
          aria-invalid={invalid || undefined}
          aria-describedby={describedBy}
          spellCheck={false}
          autoCapitalize="off"
          className="pr-10"
          required
        />
        <Button
          type="button"
          variant="ghost"
          size="icon-sm"
          className="absolute top-1/2 right-1 -translate-y-1/2 text-muted-foreground"
          onClick={() => setVisible((shown) => !shown)}
          aria-label={visible ? "Hide password" : "Show password"}
          aria-pressed={visible}
        >
          {visible ? <EyeOff /> : <Eye />}
        </Button>
      </div>
      {description && <FieldDescription>{description}</FieldDescription>}
    </Field>
  )
}
