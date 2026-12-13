import { readFileSync, writeFileSync } from "node:fs";

const files = [
  "src/data/findings.ts",
  "src/data/templates.ts",
  "src/components/methodology.tsx",
  "src/components/about.tsx",
];
const urls = new Set();
for (const file of files) {
  const text = readFileSync(file, "utf8");
  for (const match of text.matchAll(/https?:\/\/[^\s"'`)]+/g)) {
    urls.add(match[0].replace(/[.,]+$/, ""));
  }
}
const lines = ["# Link check", "", "Checked once during the build. Not a CI gate.", ""];
let bad = 0;
for (const url of [...urls].sort()) {
  try {
    const response = await fetch(url, { redirect: "follow", signal: AbortSignal.timeout(20000) });
    lines.push(`- ${response.status} ${url}`);
    if (response.status >= 400) bad += 1;
  } catch (error) {
    bad += 1;
    lines.push(`- ERR ${url} (${error instanceof Error ? error.message : "failed"})`);
  }
}
lines.push("", bad ? `${bad} failed.` : "All listed URLs returned below 400.");
writeFileSync("docs/LINKCHECK.md", lines.join("\n") + "\n");
console.log(
  lines.filter((line) => line.startsWith("- ") && !line.startsWith("- 2") && !line.startsWith("- 3")).join("\n") ||
    "all ok",
);
console.log(`checked ${urls.size}`);
