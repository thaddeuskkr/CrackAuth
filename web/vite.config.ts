import { resolve } from "node:path"
import tailwindcss from "@tailwindcss/vite"
import react from "@vitejs/plugin-react"
import { defineConfig } from "vite"

// https://vite.dev/config/
export default defineConfig({
  plugins: [react(), tailwindcss()],
  build: {
    // Never inline assets as data: URLs, so the strict Content-Security-Policy can stay strict.
    assetsInlineLimit: 0,
    outDir: "dist",
    emptyOutDir: true,
  },
  server: {
    // During development, the API comes from a running CrackAuth.
    proxy: { "/api": "http://127.0.0.1:18765" },
  },
  resolve: {
    alias: {
      "@": resolve(import.meta.dirname, "./src"),
    },
  },
})
