import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { extname, join, relative } from "node:path";

const root = new URL("..", import.meta.url).pathname;
const denylistPath = join(root, ".privacy-denylist");
const phone = /\b(?:\+?1[-. ]?)?\(?\d{3}\)?[-. ]\d{3}[-. ]\d{4}\b/;
const textExt = new Set([".ts", ".tsx", ".js", ".mjs", ".css", ".md", ".json", ".html", ".svg", ".txt", ".xml"]);
const skipDir = new Set([
  "node_modules",
  "dist",
  ".output",
  ".vercel",
  "coverage",
  "playwright-report",
  "test-results",
  ".git",
]);

function walk(dir: string, out: string[]) {
  if (!existsSync(dir)) return;
  for (const entry of readdirSync(dir)) {
    if (skipDir.has(entry)) continue;
    const path = join(dir, entry);
    const stat = statSync(path);
    if (stat.isDirectory()) walk(path, out);
    else if (stat.isFile() && stat.size < 2_000_000 && textExt.has(extname(path))) out.push(path);
  }
}

const roots = ["src", "public", "docs", "e2e", "README.md", "index.html"].map((item) => join(root, item));
const files: string[] = [];
for (const item of roots) {
  if (!existsSync(item)) continue;
  if (statSync(item).isDirectory()) walk(item, files);
  else files.push(item);
}
if (existsSync(join(root, "dist"))) walk(join(root, "dist"), files);

let terms: string[] = [];
if (existsSync(denylistPath)) {
  terms = readFileSync(denylistPath, "utf8")
    .split(/\r?\n/)
    .filter((line) => line.trim().length > 0 && !line.startsWith("#"));
} else {
  console.warn("warning: .privacy-denylist is missing; running generic checks only");
}

const hits: string[] = [];
for (const file of files) {
  const text = readFileSync(file, "utf8");
  for (const term of terms) {
    if (text.includes(term)) hits.push(`${relative(root, file)}: denylist ${JSON.stringify(term)}`);
  }
  if (phone.test(text)) hits.push(`${relative(root, file)}: phone-like number`);
}

if (existsSync(join(root, ".git"))) {
  console.log("git history exists; review it separately if this scan is clean.");
} else {
  console.log("No git history in this workspace.");
}

if (hits.length) {
  console.error(hits.join("\n"));
  process.exit(1);
}
console.log(`privacy scan clean (${files.length} files)`);
