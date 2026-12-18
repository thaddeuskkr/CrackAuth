import { test, expect } from "@playwright/test"
import { readFile } from "node:fs/promises"

// Run only with a new disposable account on a local instance. This test resets its password.
test("register, sign in, download recovery codes and recover the account", async ({
  page,
  context,
}) => {
  const username = process.env.CRACKAUTH_TEST_USER!
  const password = process.env.CRACKAUTH_TEST_PASSWORD!
  const origin =
    "http://localhost:" + Number(process.env.CRACKAUTH_TEST_WEB_PORT)
  const cdp = await context.newCDPSession(page)
  await cdp.send("WebAuthn.enable")
  await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: {
      protocol: "ctap2",
      transport: "internal",
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
      automaticPresenceSimulation: true,
    },
  })
  const field = (name: string) => page.getByLabel(name, { exact: true })
  const button = (name: string) =>
    page.getByRole("button", { name, exact: true })
  const signIn = async (value: string) => {
    await field("Minecraft name").fill(username)
    await field("Password").fill(value)
    await button("Sign in").click()
    await expect(button(username)).toBeVisible()
  }
  await page.goto(origin + "/security")
  await signIn(password)
  await button("Add a passkey").click()
  await field("Passkey name").fill("Test device")
  await field("Current password").fill(password)
  await button("Confirm").click()
  await expect(button("Remove Test device")).toBeVisible()
  await button(username).click()
  await page.getByRole("menuitem", { name: "Sign out", exact: true }).click()
  const assertion = page.waitForRequest("**/api/passkey-signin")
  await button("Sign in with a passkey").click()
  await expect(button(username)).toBeVisible()
  const replay = await context.request.post(origin + "/api/passkey-signin", {
    data: (await assertion).postDataJSON(),
  })
  expect(replay.status()).toBe(401)
  await button("Generate recovery codes").click()
  await field("Current password").fill(password)
  await button("Confirm").click()
  const download = page.waitForEvent("download")
  await button("Download codes").click()
  const codes = (await readFile(await (await download).path(), "utf8"))
    .trim()
    .split("\n")
  expect(new Set(codes).size).toBe(10)
  const changed = password + "1"
  await page.goto(origin + "/recover")
  await field("Recovery code").fill(codes[0])
  await field("New password").fill(changed)
  await field("Repeat new password").fill(changed)
  await button("Reset password").click()
  await expect(page.getByText(/Password reset\. Sign in again/)).toBeVisible()
  const used = await context.request.post(origin + "/api/recover", {
    data: { code: codes[0], password },
  })
  expect(used.status()).toBe(410)
  await page.goto(origin + "/security")
  await signIn(changed)
  await expect(page.getByText(/9 remaining/)).toBeVisible()
  await expect(button("Remove Test device")).toHaveCount(0)
})
