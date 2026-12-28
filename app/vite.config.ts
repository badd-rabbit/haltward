import react from "@vitejs/plugin-react";
import { defineConfig } from "vitest/config";

export default defineConfig({
  plugins: [react()],
  clearScreen: false,
  server: { port: 5183, strictPort: true },
  // The window's content policy does not allow data: fonts.
  build: { assetsInlineLimit: 0, target: ["safari17", "chrome120"] },
  test: { css: true, environment: "jsdom", setupFiles: "src/test-setup.ts" },
});
