import { defineConfig } from "@playwright/test"

const baseURL = "http://127.0.0.1:14763"

export default defineConfig({
  testDir: "./tests",
  testMatch: process.env.CRACKAUTH_TEST_WEB_PORT
    ? "**/*.live.ts"
    : "**/*.spec.ts",
  use: { baseURL },
  webServer: {
    command: "npm run preview -- --host 127.0.0.1 --port 14763 --strictPort",
    url: baseURL,
  },
})
