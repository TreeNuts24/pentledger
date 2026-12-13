import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";

async function open(page: Page, path: string) {
  await page.goto(path);
  await expect(page.locator("html")).toHaveAttribute("data-hydrated", "true");
}

async function axe(page: Page, label: string) {
  const result = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"]).analyze();
  expect(result.violations, `${label}\n${JSON.stringify(result.violations, null, 2)}`).toEqual([]);
}

async function theme(page: Page, mode: "light" | "dark") {
  const current = await page.evaluate(() => document.documentElement.dataset.theme ?? "light");
  if (current !== mode) await page.getByTestId("theme-toggle").click();
}

test.beforeEach(async ({ page }) => {
  await page.addInitScript(() => {
    try {
      localStorage.removeItem("pentledger.v1");
    } catch {
      /* ignore */
    }
  });
});

const sizes = [
  { width: 320, height: 700 },
  { width: 375, height: 812 },
  { width: 768, height: 900 },
  { width: 1280, height: 800 },
];

test("axe is clean across routes, themes, and the reported states", async ({ page }) => {
  test.setTimeout(240_000);
  for (const size of sizes) {
    await page.setViewportSize(size);
    for (const mode of ["light", "dark"] as const) {
      await open(page, "/");
      await theme(page, mode);
      await axe(page, `home ${mode} ${size.width}`);

      await page.getByRole("tab", { name: "technical" }).click();
      await axe(page, `technical ${mode} ${size.width}`);

      await open(page, "/findings");
      await axe(page, `findings ${mode} ${size.width}`);
      await page
        .getByRole("button", { name: /^F-05\b/ })
        .first()
        .click();
      await axe(page, `finding dialog ${mode} ${size.width}`);
      await page.keyboard.press("Escape");

      await open(page, "/calculator");
      await axe(page, `calculator ${mode} ${size.width}`);
      await open(page, "/tracker");
      await axe(page, `tracker ${mode} ${size.width}`);
      await open(page, "/methodology");
      await axe(page, `methodology ${mode} ${size.width}`);
      await open(page, "/about");
      await axe(page, `about ${mode} ${size.width}`);
      await open(page, "/nope");
      await axe(page, `missing ${mode} ${size.width}`);
    }
  }

  await page.setViewportSize({ width: 375, height: 812 });
  await open(page, "/");
  await page.getByRole("button", { name: "Open menu" }).click();
  await axe(page, "menu open");

  await page.setViewportSize({ width: 1280, height: 800 });
  await open(page, "/findings");
  await page.getByRole("button", { name: "Add finding" }).click();
  await page.getByLabel("Reference URL").fill("javascript:alert(1)");
  await page.getByRole("button", { name: "Add", exact: true }).click();
  await expect(page.getByRole("alert")).toContainText("http(s)");
  await axe(page, "editor reference error");

  await open(page, "/");
  const downloadPromise = page.waitForEvent("download");
  await page.getByRole("button", { name: "Download JSON" }).click();
  const download = await downloadPromise;
  const saved = await download.path();
  await open(page, "/findings");
  await page.getByTestId("import-file").setInputFiles(saved!);
  await expect(page.getByText(/findings, 0 warnings/)).toBeVisible();
  await axe(page, "import prompt");
});
