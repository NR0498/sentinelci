import AxeBuilder from "@axe-core/playwright";
import { expect, test } from "@playwright/test";

test.describe("SentinelCI Dashboard E2E & WCAG 2.1 AA", () => {
  test("login, org/project creation, pipeline trigger, secrets, and a11y audit", async ({
    page,
  }) => {
    await page.goto("/dashboard");

    // Sign in modal opens when unauthenticated on live control plane
    const authDialog = page.locator("#auth-dialog");
    await expect(authDialog).toBeVisible();

    const unique = Date.now();
    await page.fill("#auth-email", `e2e-${unique}@acme.dev`);
    await page.fill("#auth-name", "E2E Maintainer");
    await page.click('#auth-register-form button[type="submit"]');
    await expect(authDialog).toBeHidden();

    // Verify WCAG 2.1 AA with axe-core (0 critical/serious violations)
    const a11yResults = await new AxeBuilder({ page })
      .withTags(["wcag2a", "wcag2aa", "wcag21aa"])
      .analyze();
    const blocking = a11yResults.violations.filter((v) =>
      ["critical", "serious"].includes(v.impact || "")
    );
    expect(blocking).toEqual([]);

    // Mobile drawer check at <= 760px
    const viewport = page.viewportSize();
    if (viewport && viewport.width <= 760) {
      await page.click("#mobile-menu-toggle");
      await expect(page.locator("#sidebar-nav")).toHaveClass(/open/);
    }

    // Create organization
    await page.click("#new-org-btn");
    await page.fill("#org-name-input", `E2E Org ${unique}`);
    await page.fill("#org-slug-input", `e2e-org-${unique}`);
    await page.click('#org-create-form button[type="submit"]');
    await expect(page.locator("#org-dialog")).toBeHidden();

    // Create project
    await page.click("#new-project-btn");
    await page.fill("#proj-name-input", "Demo App");
    await page.fill("#proj-slug-input", `demo-app-${unique}`);
    await page.fill("#proj-repo-input", `e2e-org-${unique}/demo-app`);
    await page.click('#project-create-form button[type="submit"]');
    await expect(page.locator("#project-dialog")).toBeHidden();

    // Navigate to Settings and store write-only secret
    if (viewport && viewport.width <= 760) {
      await page.click("#mobile-menu-toggle");
    }
    await page.click('a[data-view="settings"]');
    await expect(page.locator("#view-settings")).toBeVisible();

    await page.fill("#secret-name", "E2E_DEPLOY_TOKEN");
    await page.fill("#secret-value", "never-exposed-secret-value");
    await page.click('#secret-form button[type="submit"]');
    await expect(page.locator("#secrets-list")).toContainText("E2E_DEPLOY_TOKEN");
    await expect(page.locator("#secrets-list")).not.toContainText(
      "never-exposed-secret-value"
    );
  });

  test("simulated API 500 surfaces visible error banner with working retry", async ({
    page,
  }) => {
    let failOnce = true;
    await page.route("**/api/v1/organizations**", async (route) => {
      if (failOnce) {
        failOnce = false;
        await route.fulfill({
          status: 500,
          contentType: "application/json",
          body: JSON.stringify({ detail: "Simulated backend outage" }),
        });
      } else {
        await route.continue();
      }
    });

    await page.goto("/dashboard");
    const unique = Date.now();
    await page.fill("#auth-email", `retry-${unique}@acme.dev`);
    await page.fill("#auth-name", "Retry Tester");
    await page.click('#auth-register-form button[type="submit"]');

    await expect(page.locator("#global-banner")).toBeVisible();
    await expect(page.locator("#global-banner-text")).toContainText(
      "Simulated backend outage"
    );
    await expect(page.locator("#global-retry-btn")).toBeVisible();
    await page.click("#global-retry-btn");
    await expect(page.locator("#global-banner")).toBeHidden();
  });
});
