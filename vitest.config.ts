import { fileURLToPath } from "node:url";
import { defineConfig } from "vitest/config";

export default defineConfig({
  resolve: {
    alias: {
      "@": fileURLToPath(new URL("./src", import.meta.url)),
    },
  },
  test: {
    environment: "node",
    include: ["src/lib/engine.test.ts", "src/lib/gaps.test.ts", "src/lib/polish.test.ts"],
    coverage: {
      provider: "v8",
      include: [
        "src/lib/cvss31/**",
        "src/lib/cvss40/**",
        "src/lib/severity.ts",
        "src/lib/findings.ts",
        "src/lib/workflow.ts",
        "src/lib/filters.ts",
        "src/lib/charts-data.ts",
        "src/lib/report-md.ts",
        "src/lib/report-json.ts",
        "src/lib/report-csv.ts",
        "src/lib/import-schema.ts",
        "src/lib/storage.ts",
        "src/lib/permalink.ts",
        "src/lib/markdown-safe.ts",
      ],
      exclude: ["src/lib/**/*.test.ts", "src/lib/cvss31/index.ts", "src/lib/cvss40/index.ts"],
      thresholds: {
        lines: 90,
        statements: 90,
        functions: 90,
        branches: 75,
      },
    },
  },
});
