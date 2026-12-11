import { configDefaults, defineConfig } from "vitest/config";

// `pnpm test:live` runs only the real-network smoke file; `pnpm test` excludes it.
const live = process.env.npm_lifecycle_event === "test:live";

export default defineConfig({
  test: {
    include: live ? ["test/live.smoke.test.ts"] : ["test/**/*.test.ts"],
    exclude: live ? configDefaults.exclude : [...configDefaults.exclude, "test/live.smoke.test.ts"],
    testTimeout: live ? 120_000 : 20_000,
  },
});
