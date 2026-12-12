import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    environment: "node",
    include: ["src/**/*.test.ts"],
    globals: false,
    testTimeout: 45000,
    hookTimeout: 45000,
    fileParallelism: false,
  },
});
