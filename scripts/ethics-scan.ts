import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative, sep } from "node:path";

const root = new URL("..", import.meta.url).pathname;
const allowScript = new Set(["src/lib/engine.test.ts", "src/lib/gaps.test.ts", "src/lib/markdown-safe.ts"]);
const patterns: { name: string; re: RegExp }[] = [
  { name: "sqli-or", re: /'\s*OR\s+1\s*=\s*1/i },
  { name: "union-select", re: /UNION\s+SELECT/i },
  { name: "script-tag", re: /<script\b/i },
  { name: "dev-tcp", re: /\/dev\/tcp\// },
  { name: "nc-e", re: /\bnc\s+-e\b/ },
  { name: "bash-i", re: /\bbash\s+-i\b/ },
];

function walk(dir: string, out: string[]) {
  for (const entry of readdirSync(dir)) {
    const path = join(dir, entry);
    const stat = statSync(path);
    if (stat.isDirectory()) walk(path, out);
    else out.push(path);
  }
}

const files: string[] = [];
for (const dir of ["src/data", "src/components", "docs"]) {
  const path = join(root, dir);
  if (existsSync(path)) walk(path, files);
}
if (existsSync(join(root, "README.md"))) files.push(join(root, "README.md"));

const hits: string[] = [];
for (const file of files) {
  const rel = relative(root, file);
  // Skip only the repo-root docs/prompts/ folder: prompt docs quote the patterns on purpose.
  if (rel.split(sep).join("/").startsWith("docs/prompts/")) continue;
  const text = readFileSync(file, "utf8");
  for (const pattern of patterns) {
    if (pattern.name === "script-tag" && allowScript.has(rel)) continue;
    if (pattern.re.test(text)) hits.push(`${rel}: ${pattern.name}`);
  }
}

const ipRe = /\b(\d{1,3}(?:\.\d{1,3}){3})\b/g;
const bareHost = /"([a-z0-9-]+(?:\.[a-z0-9-]+)+)"/gi;
const dataText = files
  .filter((file) => file.includes(`${join("src", "data")}`))
  .map((file) => readFileSync(file, "utf8"))
  .join("\n");
for (const match of dataText.matchAll(ipRe)) {
  const ip = match[1] ?? "";
  const ok =
    ip.startsWith("192.0.2.") || ip.startsWith("198.51.100.") || ip.startsWith("203.0.113.") || ip === "127.0.0.1";
  if (!ok) hits.push(`non-documentation ip ${ip}`);
}
for (const match of dataText.matchAll(bareHost)) {
  const host = (match[1] ?? "").toLowerCase();
  if (!host.includes(".") || !/[a-z]/.test(host)) continue;
  if (host.endsWith(".example")) continue;
  hits.push(`unexpected host ${host}`);
}

if (hits.length) {
  console.error([...new Set(hits)].join("\n"));
  process.exit(1);
}
console.log("ethics scan clean");
