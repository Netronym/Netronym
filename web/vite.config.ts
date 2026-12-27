import { defineConfig } from "vitest/config";
import react from "@vitejs/plugin-react";

// `npm run dev` proxies the API to a netronymd on NETRONYM_API (default http://127.0.0.1:8053).
export default defineConfig({
  plugins: [react()],
  // Relative asset URLs, resolved against the <base href> the server puts in index.html, so the
  // UI works under [http] base_path.
  base: "./",
  server: {
    proxy: {
      "/api": (globalThis as { process?: { env: Record<string, string | undefined> } }).process?.env.NETRONYM_API ?? "http://127.0.0.1:8053",
    },
  },
  build: {
    outDir: "dist",
    emptyOutDir: true,
    chunkSizeWarningLimit: 1500,
  },
  test: {
    globals: true,
    environment: "jsdom",
    setupFiles: ["./src/test/setup.ts"],
    include: ["src/**/*.test.{ts,tsx}"],
  },
});
