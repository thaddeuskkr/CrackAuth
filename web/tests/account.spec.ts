import { expect, test, type Page } from "@playwright/test"

async function site(page: Page) {
  const config = {
    accentColor: "#7c3aed",
    host: "cracked.example.net",
    requireWebGrant: true,
    loginMethods: ["browser"],
    grantMinutes: 10,
    rememberDays: 30,
    policy: { minLength: 8, maxLength: 256, rules: [] },
    address: "192.0.2.1",
  }
  const responses: Record<string, unknown> = {
    config,
    pending: {},
    session: { username: "Steve", canRename: true },
    play: { ...config, username: "Steve", expiresAt: Date.now() + 600000 },
    signout: {},
    signin: { username: "Alex", canRename: true },
    approve: {},
  }
  await page.route("**/api/*", async (route) => {
    const path = new URL(route.request().url()).pathname.slice(5)
    if (!(path in responses)) throw new Error("Unexpected request to " + path)
    await route.fulfill({ json: { message: "OK", data: responses[path] } })
  })
}

async function switchAccount(page: Page) {
  await page.getByRole("button", { name: "Steve", exact: true }).click()
  await page.getByRole("menuitem", { name: "Sign out", exact: true }).click()
  await page.getByLabel("Minecraft name", { exact: true }).fill("Alex")
  await page.getByLabel("Password", { exact: true }).fill("test password")
  await page.getByRole("button", { name: "Sign in", exact: true }).click()
  await expect(
    page.getByRole("button", { name: "Alex", exact: true })
  ).toBeVisible()
}

test("signing in as another account clears the previous join pass", async ({
  page,
}) => {
  await site(page)
  await page.goto("/")
  const authorize = page.getByRole("button", { name: "Authorize a join" })
  await authorize.click()
  await expect(page.getByText("Play as Steve")).toBeVisible()
  await switchAccount(page)
  await expect(authorize).toBeVisible()
  await expect(page.getByText("Play as Steve")).toHaveCount(0)
})

const first = "BCDF-GHJK"
const second = "LMNP-QRST"

function waiting(address: string) {
  return {
    username: "Steve",
    address,
    browserAddress: "192.0.2.1",
    joinedAt: Date.now(),
    expiresAt: Date.now() + 120000,
  }
}

test("a late response cannot replace a different connection or approve a different code", async ({
  page,
}) => {
  await site(page)
  const release = Promise.withResolvers<void>()
  const started = Promise.withResolvers<void>()
  await page.route("**/api/approval", async (route) => {
    const old = route.request().postDataJSON().code === first
    if (old) {
      started.resolve()
      await release.promise
    }
    await route.fulfill({
      json: { data: waiting(old ? "192.0.2.11" : "192.0.2.22") },
    })
  })
  await page.goto("/approve")
  const input = page.getByLabel("Code from the game")
  await input.fill(first)
  await started.promise
  await input.fill(second)
  await expect(page.getByText("192.0.2.22")).toBeVisible()
  const late = page.waitForResponse(
    (r) =>
      r.url().endsWith("/api/approval") &&
      r.request().postDataJSON().code === first
  )
  release.resolve()
  await (await late).finished()
  await expect(page.getByText("192.0.2.11")).toHaveCount(0)
  const request = page.waitForRequest("**/api/approve")
  await page.getByRole("button", { name: "Approve and play" }).click()
  expect((await request).postDataJSON()).toEqual({
    code: second,
    approve: true,
  })
  await expect(page.getByText("Connection approved")).toBeVisible()
})

test("replacing a link in the same tab updates the preview and account switching clears it", async ({
  page,
}) => {
  await site(page)
  let signedOut = false
  await page.route("**/api/approval", async (route) => {
    const old = route.request().postDataJSON().code === first
    if (signedOut)
      return route.fulfill({ status: 404, json: { message: "No connection" } })
    await route.fulfill({
      json: { data: waiting(old ? "192.0.2.11" : "192.0.2.22") },
    })
  })
  await page.goto("/approve#" + first)
  await expect(page.getByText("192.0.2.11")).toBeVisible()
  await page.goto("/approve#" + second)
  await expect(page.getByText("192.0.2.22")).toBeVisible()
  signedOut = true
  await switchAccount(page)
  await expect(page.getByText("No connection")).toBeVisible()
  await expect(page.getByText("192.0.2.22")).toHaveCount(0)
})

test("signing out clears the rename form including the previous password", async ({
  page,
}) => {
  await site(page)
  await page.goto("/rename")
  const name = page.getByLabel("New Minecraft name")
  const password = page.getByLabel("Password", { exact: true })
  await name.fill("NewName")
  await password.fill("test password")
  await switchAccount(page)
  await expect(name).toHaveValue("")
  await expect(password).toHaveValue("")
})

test("opening another invite in the same tab loads the new token", async ({
  page,
}) => {
  await site(page)
  await page.route("**/api/invite", async (route) => {
    const usesLeft = route.request().postDataJSON().token === "first" ? 1 : 4
    await route.fulfill({ json: { data: { usesLeft } } })
  })
  await page.goto("/invite#first")
  await expect(page.getByText("Last use of this link")).toBeVisible()
  await page.getByLabel("Minecraft name", { exact: true }).fill("NewName")
  await page.goto("/invite#second")
  await expect(page.getByText("4 uses left")).toBeVisible()
  await expect(page.getByLabel("Minecraft name", { exact: true })).toHaveValue(
    ""
  )
})

test("a non-JSON success response cannot sign a browser in", async ({
  page,
}) => {
  await site(page)
  await page.route("**/api/session", (route) =>
    route.fulfill({ body: "<html>Proxy error</html>" })
  )
  await page.goto("/")
  await expect(
    page.getByRole("heading", { name: "Sign in", exact: true })
  ).toBeVisible()
})

test("live requests show the current code and block approval from a disallowed network", async ({
  page,
}) => {
  await site(page)
  let current: object = {}
  await page.route("**/api/pending", (route) =>
    route.fulfill({ json: { data: current } })
  )
  await page.goto("/")
  const card = page.getByRole("region", { name: "Pending connection" })
  await expect(
    page.getByRole("button", { name: "Authorize a join" })
  ).toBeVisible()
  await expect(card).toHaveCount(0)
  current = {
    ...waiting("192.0.2.77"),
    code: first,
    server: "lobby",
    sameNetwork: false,
    requireSameNetwork: true,
  }
  await expect(card.getByLabel("Code B C D F G H J K")).toBeVisible()
  await expect(card.getByText("lobby")).toBeVisible()
  await expect(
    card.getByRole("button", { name: "Approve and play" })
  ).toBeDisabled()
  const request = page.waitForRequest("**/api/approve")
  current = {}
  await card.getByRole("button", { name: "Deny and disconnect" }).click()
  expect((await request).postDataJSON()).toEqual({
    code: first,
    approve: false,
  })
  await expect(card).toHaveCount(0)
})

test("an expired approval link session returns to sign-in and keeps the link", async ({ page }) => {
  await site(page)
  await page.route("**/api/approval", (route) =>
    route.fulfill({ status: 401, json: { message: "Sign in first." } })
  )
  await page.goto("/approve#" + first)
  await expect(page.getByRole("heading", { name: "Sign in to approve" })).toBeVisible()
  await expect(page.getByText(first)).toBeVisible()
})

test("a refused join pass returns to sign-in even with browser approval off", async ({ page }) => {
  await site(page)
  await page.route("**/api/config", (route) =>
    route.fulfill({ json: { data: { loginMethods: [], requireWebGrant: true } } })
  )
  await page.route("**/api/play", (route) =>
    route.fulfill({ status: 401, json: { message: "Sign in first." } })
  )
  await page.goto("/")
  await page.getByRole("button", { name: "Authorize a join" }).click()
  await expect(page.getByRole("heading", { name: "Sign in", exact: true })).toBeVisible()
})

test("signing out after registration clears the account confirmation", async ({ page }) => {
  await site(page)
  await page.route("**/api/invite", (route) =>
    route.fulfill({ json: { data: { usesLeft: 1, username: "Alex" } } })
  )
  await page.route("**/api/signup", (route) =>
    route.fulfill({ json: { data: { username: "Alex" } } })
  )
  await page.goto("/invite#first")
  await page.getByLabel("Password", { exact: true }).fill("test password")
  await page.getByLabel("Repeat password", { exact: true }).fill("test password")
  await page.getByRole("button", { name: "Create account" }).click()
  await expect(page.getByText("Account created")).toBeVisible()
  await page.getByRole("button", { name: "Alex", exact: true }).click()
  await page.getByRole("menuitem", { name: "Sign out", exact: true }).click()
  await expect(page.getByText("You need an invite link")).toBeVisible()
  await expect(page.getByText(/registered and signed in/)).toHaveCount(0)
})

test("failed history pagination keeps the displayed page and cursor together", async ({ page }) => {
  await site(page)
  await page.route("**/api/history**", (route) => {
    if (route.request().url().includes("?before="))
      return route.fulfill({ status: 503, json: { message: "Try later" } })
    const events = [{ id: "42", time: Date.now(), action: "signin", status: 200 }]
    return route.fulfill({ json: { data: { days: 30, events, more: true } } })
  })
  await page.goto("/history")
  await page.getByRole("button", { name: "Older" }).click()
  await expect(page.getByText("Try later")).toBeVisible()
  await expect(page.getByText("Browser sign-in")).toBeVisible()
  await expect(page.getByRole("button", { name: "Newer" })).toBeDisabled()
})
