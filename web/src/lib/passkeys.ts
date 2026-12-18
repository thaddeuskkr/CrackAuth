import { api, type Account, type ApiResult } from "@/lib/api"

export function supportsPasskeys() {
  return (
    window.isSecureContext &&
    typeof PublicKeyCredential !== "undefined" &&
    typeof PublicKeyCredential.parseCreationOptionsFromJSON === "function" &&
    typeof PublicKeyCredential.parseRequestOptionsFromJSON === "function" &&
    typeof PublicKeyCredential.prototype.toJSON === "function"
  )
}

type Start = { request: string; options: string }

export async function passkey(
  remember: boolean,
  enroll?: { label: string; password: string }
): Promise<ApiResult<Account>> {
  const start = await api<Start>(
    enroll ? "passkey-enroll" : "passkey-begin",
    enroll ?? {}
  )
  const failure = (message: string) => ({
    ok: false,
    status: start.status,
    message,
    data: {} as Account,
  })
  if (!start.ok) return failure(start.message)
  try {
    const { request, options } = start.data
    const { publicKey } = JSON.parse(options)
    const credential = enroll
      ? await navigator.credentials.create({
          publicKey:
            PublicKeyCredential.parseCreationOptionsFromJSON(publicKey),
        })
      : await navigator.credentials.get({
          publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(publicKey),
        })
    if (credential instanceof PublicKeyCredential) {
      return api<Account>(enroll ? "passkey-add" : "passkey-signin", {
        request,
        credential: JSON.stringify(credential.toJSON()),
        remember,
      })
    }
  } catch {
    // Browser cancellation, timeout, or a device without a matching credential.
  }
  return failure(
    "Passkey request cancelled or unavailable. Try another device or use your password."
  )
}
