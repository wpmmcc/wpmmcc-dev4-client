import { defineConfig } from "vitest/config";
import react from "@vitejs/plugin-react";

export default defineConfig({
  plugins: [react()],
  test: {
    environment: "jsdom",
    include: ["tests/interactive/**/*.test.{ts,tsx}", "src/**/*.test.{ts,tsx}"],
    globals: false,
  },
});
