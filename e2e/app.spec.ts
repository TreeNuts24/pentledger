import { inflateSync } from "node:zlib";
import { expect, test, type Page } from "@playwright/test";

const SAMPLE = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N/E:P/RL:O/RC:R/CR:H/IR:M";
const IDS = Array.from({ length: 13 }, (_, index) => `F-${String(index + 1).padStart(2, "0")}`);

async function open(page: Page, path: string) {
  await page.goto(path);
  await expect(page.locator("html")).toHaveAttribute("data-hydrated", "true");
}

function pdfPageCount(buffer: Buffer): number {
  const raw = buffer.toString("latin1");
  const counts = [...raw.matchAll(/\/Count\s+(\d+)/g)].map((item) => Number(item[1] ?? 0));
  const counted = counts.length ? Math.max(...counts) : 0;
  const typed = raw.match(/\/Type\s*\/Page(?!s)/g)?.length ?? 0;
  return Math.max(counted, typed);
}

function pdfText(buffer: Buffer): string {
  const raw = buffer.toString("latin1");
  const chunks = [raw];
  const pattern = /stream\r?\n([\s\S]*?)\r?\nendstream/g;
  let match: RegExpExecArray | null;
  while ((match = pattern.exec(raw))) {
    try {
      chunks.push(inflateSync(Buffer.from(match[1] ?? "", "latin1")).toString("latin1"));
    } catch {
      /* not a flate stream */
    }
  }
  const blob = chunks.join("\n");
  const map = new Map<string, string>();
  for (const block of blob.matchAll(/\d+\s+beginbfchar([\s\S]*?)endbfchar/g)) {
    for (const line of (block[1] ?? "").matchAll(/<([0-9A-Fa-f]+)>\s*<([0-9A-Fa-f]+)>/g)) {
      const code = (line[1] ?? "").toUpperCase();
      const value = (line[2] ?? "").toUpperCase();
      map.set(code, String.fromCodePoint(Number.parseInt(value, 16)));
    }
  }
  for (const block of blob.matchAll(/\d+\s+beginbfrange([\s\S]*?)endbfrange/g)) {
    for (const line of (block[1] ?? "").matchAll(/<([0-9A-Fa-f]+)>\s*<([0-9A-Fa-f]+)>\s*<([0-9A-Fa-f]+)>/g)) {
      const start = Number.parseInt(line[1] ?? "", 16);
      const end = Number.parseInt(line[2] ?? "", 16);
      const origin = Number.parseInt(line[3] ?? "", 16);
      const width = (line[1] ?? "").length;
      for (let code = start; code <= end; code += 1) {
        map.set(code.toString(16).toUpperCase().padStart(width, "0"), String.fromCodePoint(origin + (code - start)));
      }
    }
  }
  let decoded = "";
  for (const item of blob.matchAll(/<([0-9A-Fa-f\s]{4,})>/g)) {
    const hex = (item[1] ?? "").replace(/\s+/g, "").toUpperCase();
    if (hex.length % 4 !== 0) continue;
    let word = "";
    let known = true;
    for (let index = 0; index < hex.length; index += 4) {
      const glyph = map.get(hex.slice(index, index + 4));
      if (!glyph) {
        known = false;
        break;
      }
      word += glyph;
    }
    if (known) decoded += word;
  }
  return `${blob}\n${decoded}`;
}

test.beforeEach(async ({ page }) => {
  await page.addInitScript(() => {
    window.print = () => {
      document.documentElement.dataset.printed = document.body.dataset.print ?? "";
    };
  });
  await page.addInitScript(() => {
    try {
      localStorage.removeItem("pentledger.v1");
    } catch {
      /* storage may be blocked */
    }
  });
});

test("group resets update the vector field and the URL together", async ({ page }) => {
  await open(page, `/calculator?vector=${encodeURIComponent(SAMPLE)}`);
  const input = page.getByTestId("vector-input");
  await expect(input).toHaveValue(SAMPLE);

  await page.getByRole("button", { name: "Reset Temporal" }).click();
  await expect(input).toHaveValue("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N/CR:H/IR:M");
  await expect(page).toHaveURL(/CR(%3A|:)H/);
  await expect(page).not.toHaveURL(/RC(%3A|:)R/);

  await open(page, `/calculator?vector=${encodeURIComponent(SAMPLE)}`);
  await page.getByRole("button", { name: "Reset Environmental" }).click();
  await expect(input).toHaveValue("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N/E:P/RL:O/RC:R");
  await expect(page).not.toHaveURL(/CR(%3A|:)H/);

  await open(page, `/calculator?vector=${encodeURIComponent(SAMPLE)}`);
  await page.getByRole("button", { name: "Reset Base" }).click();
  await expect(input).toHaveValue("CVSS:3.1/E:P/RL:O/RC:R/CR:H/IR:M");
  await expect(page).not.toHaveURL(/AV(%3A|:)N/);

  await page.getByRole("button", { name: "Reset all" }).click();
  await expect(input).toHaveValue("");
  await expect(page).not.toHaveURL(/vector=/);
});

test("arrow keys move focus onto the selected tab", async ({ page }) => {
  await open(page, "/");
  await page.getByRole("tab", { name: "executive" }).focus();
  await page.keyboard.press("ArrowRight");
  await expect(page.getByRole("tab", { name: "technical" })).toBeFocused();
  await expect(page.getByRole("tab", { name: "technical" })).toHaveAttribute("aria-selected", "true");

  await open(page, "/calculator");
  await page.getByRole("tab", { name: "CVSS 3.1" }).focus();
  await page.keyboard.press("ArrowRight");
  await expect(page.getByRole("tab", { name: "CVSS 4.0" })).toBeFocused();
  await expect(page.getByRole("tab", { name: "CVSS 4.0" })).toHaveAttribute("aria-selected", "true");
});

test("score header toggles descending then ascending", async ({ page }) => {
  await page.setViewportSize({ width: 1280, height: 800 });
  await open(page, "/findings");
  const score = page.getByRole("columnheader", { name: "score" });
  await score.getByRole("button").click();
  await expect(score).toHaveAttribute("aria-sort", "descending");
  await expect(page.getByRole("columnheader", { name: "id" })).toHaveAttribute("aria-sort", "none");
  const descending = await page.locator("table tbody tr").first().innerText();
  expect(descending).toContain("F-01");

  await score.getByRole("button").click();
  await expect(score).toHaveAttribute("aria-sort", "ascending");
  const ascending = await page.locator("table tbody tr").first().innerText();
  expect(ascending).toContain("F-13");
  expect(ascending).not.toContain("F-01");
});

test("finding detail opens in view and restores focus", async ({ page }) => {
  for (const viewport of [
    { width: 320, height: 700 },
    { width: 375, height: 812 },
    { width: 768, height: 900 },
    { width: 1280, height: 800 },
  ]) {
    await page.setViewportSize(viewport);
    await open(page, "/findings");
    const trigger = page.getByRole("button", { name: /^F-05\b/ }).first();
    await trigger.click();
    await expect(page).toHaveURL(/finding=F-05/);
    const heading = page.getByRole("heading", { name: /^F-05\b/ });
    await expect(heading).toBeVisible();
    const box = await heading.boundingBox();
    expect(box).toBeTruthy();
    expect(box!.y).toBeGreaterThanOrEqual(0);
    expect(box!.y).toBeLessThan(viewport.height - 24);
    await page.keyboard.press("Escape");
    await expect(page).not.toHaveURL(/finding=/);
    await expect(trigger).toBeFocused();
  }

  await page.setViewportSize({ width: 1280, height: 800 });
  await open(page, "/findings?finding=F-05&severity=critical");
  await expect(page.getByTestId("finding-dialog")).toBeVisible();
  await expect(page.getByRole("heading", { name: /^F-05\b/ })).toBeVisible();
  await expect(page.getByText("Local edits")).toHaveCount(0);
});

test("full PDF from the executive tab includes every finding", async ({ page }) => {
  await page.setViewportSize({ width: 1280, height: 800 });
  await open(page, "/");
  await expect(page.getByRole("tab", { name: "executive" })).toHaveAttribute("aria-selected", "true");
  await page.getByRole("button", { name: "Save full PDF" }).click();
  await expect(page.locator("html")).toHaveAttribute("data-printed", "full");
  await page.emulateMedia({ media: "print" });
  for (const id of IDS) {
    await expect(page.getByRole("heading", { name: new RegExp(`^${id}\\b`) })).toBeVisible();
  }
  const full = await page.pdf({ format: "A4", printBackground: true });
  expect(pdfPageCount(full)).toBeGreaterThan(1);
  const text = pdfText(full);
  for (const id of IDS) expect(text).toContain(id);

  await page.emulateMedia({ media: "screen" });
  await open(page, "/?view=technical");
  await page.getByRole("button", { name: "Save full PDF" }).click();
  await page.emulateMedia({ media: "print" });
  const again = await page.pdf({ format: "A4", printBackground: true });
  expect(pdfPageCount(again)).toBe(pdfPageCount(full));
  for (const id of IDS) expect(pdfText(again)).toContain(id);
});

const SIZES = [
  { width: 375, height: 812 },
  { width: 768, height: 900 },
  { width: 1280, height: 800 },
];

test("finding drawer keeps focus inside for thirty tabs", async ({ page }) => {
  for (const viewport of SIZES) {
    await page.setViewportSize(viewport);
    await open(page, "/findings");
    await page
      .getByRole("button", { name: /^F-05\b/ })
      .first()
      .click();
    const dialog = page.getByTestId("finding-dialog");
    await expect(dialog).toBeVisible();
    await expect(dialog.getByRole("heading", { level: 2 })).toBeFocused();
    for (let step = 0; step < 30; step += 1) {
      await page.keyboard.press("Tab");
      const inside = await dialog.evaluate((node) => node.contains(document.activeElement));
      expect(inside, `tab ${step + 1} at ${viewport.width}`).toBe(true);
    }
    await page.keyboard.press("Escape");
    await expect(dialog).toHaveCount(0);
  }
});

test("back button follows hash, query, and click opens", async ({ page }) => {
  for (const viewport of SIZES) {
    await page.setViewportSize(viewport);
    await open(page, "/findings");
    await page.evaluate(() => {
      window.location.hash = "#F-05";
    });
    await expect(page.getByTestId("finding-dialog")).toContainText("F-05");
    await page.goBack();
    await expect(page).toHaveURL(/\/findings$/);
    await expect(page.getByTestId("finding-dialog")).toHaveCount(0);

    await page
      .getByRole("button", { name: /^F-05\b/ })
      .first()
      .click();
    await expect(page).toHaveURL(/finding=F-05/);
    await expect(page.getByTestId("finding-dialog")).toBeVisible();
    await page.goBack();
    await expect(page).toHaveURL(/\/findings$/);
    await expect(page.getByTestId("finding-dialog")).toHaveCount(0);

    await open(page, "/findings?finding=F-08");
    await expect(page.getByTestId("finding-dialog")).toContainText("F-08");
    await page.evaluate(() => {
      window.history.pushState(window.history.state, "", "/findings?finding=F-05#F-05");
      window.dispatchEvent(new PopStateEvent("popstate"));
    });
    await expect(page.getByTestId("finding-dialog")).toContainText("F-05");
    await page.goBack();
    await expect(page.getByTestId("finding-dialog")).toContainText("F-08");
  }
});
