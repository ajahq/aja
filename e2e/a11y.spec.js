"use strict";
const path = require("node:path");
const { test, expect, agentApi, assistantToken, sshPublicKey } = require("./helpers");

const axePath = path.join(__dirname, "vendor", "axe.min.js");

// serious returns the serious and critical axe violations on the page as
// short, readable lines.
// The page's Content Security Policy allows scripts from its own origin
// only, so the vendored script is served from the page's origin by a route
// instead of being injected inline; the policy itself stays in force.
async function serious(page) {
  await page.route("**/e2e-axe.js", (route) =>
    route.fulfill({ path: axePath, contentType: "application/javascript" }),
  );
  await page.addScriptTag({ url: "/e2e-axe.js" });
  const violations = await page.evaluate(async () => {
    const result = await window.axe.run(document, { resultTypes: ["violations"] });
    return result.violations
      .filter((v) => v.impact === "serious" || v.impact === "critical")
      .map(
        (v) =>
          v.impact +
          " " +
          v.id +
          ": " +
          v.help +
          " [" +
          v.nodes.map((n) => n.target.join(" ")).join(" | ") +
          "]",
      );
  });
  return violations;
}

const schemes = ["light", "dark"];

for (const scheme of schemes) {
  test.describe(scheme + " theme", () => {
    test.beforeEach(async ({ signedIn: page }) => {
      await page.emulateMedia({ colorScheme: scheme });
    });

    test("inbox has no serious accessibility issues", async ({ signedIn: page, request }) => {
      // A pending request, so the table is not empty.
      const res = await agentApi(request, assistantToken).post("/api/requests", {
        host: "web1",
        login: "deploy",
        public_key: sshPublicKey(),
        ttl_seconds: 600,
        command: "echo a11y-inbox-" + scheme,
        reason: "accessibility check",
      });
      expect(res.status).toBe(201);
      await page.goto("/");
      await expect(page.getByRole("row", { name: "echo a11y-inbox-" + scheme })).toBeVisible();
      expect(await serious(page)).toEqual([]);
      for (const tab of ["Waiting", "Active", "Recent"]) {
        await page.getByRole("tab", { name: tab }).click();
        await expect(page.getByRole("tab", { name: tab, selected: true })).toBeVisible();
        expect(await serious(page)).toEqual([]);
      }
    });

    test("request page has no serious accessibility issues", async ({
      signedIn: page,
      request,
    }) => {
      const res = await agentApi(request, assistantToken).post("/api/requests", {
        host: "web1",
        login: "deploy",
        public_key: sshPublicKey(),
        ttl_seconds: 600,
        command: "echo a11y-page-" + scheme,
        reason: "accessibility check",
      });
      expect(res.status).toBe(201);
      await page.goto("/r/" + res.body.id);
      await expect(page.getByRole("button", { name: "Approve" })).toBeVisible();
      await expect(
        page.getByRole("heading", { level: 1, name: /wants to run one command/ }),
      ).toBeVisible();
      expect(await serious(page)).toEqual([]);
    });

    test("rules page has no serious accessibility issues", async ({ signedIn: page }) => {
      await page.goto("/rules");
      await expect(page.getByRole("row", { name: /web-restarts/ })).toBeVisible();
      expect(await serious(page)).toEqual([]);
      await page.getByRole("tab", { name: "Policy text" }).click();
      await expect(page.getByRole("textbox", { name: "Policy text" })).toBeVisible();
      expect(await serious(page)).toEqual([]);
      await page.getByRole("tab", { name: "Changes" }).click();
      await expect(page.getByRole("heading", { name: "Policy history" })).toBeVisible();
      expect(await serious(page)).toEqual([]);
      await page.getByRole("tab", { name: "Rules" }).click();
      await page.getByRole("button", { name: "New rule" }).click();
      await expect(page.getByRole("heading", { name: "New rule" })).toBeVisible();
      expect(await serious(page)).toEqual([]);
    });

    test("settings page has no serious accessibility issues", async ({ signedIn: page }) => {
      await page.goto("/settings");
      await expect(page.getByRole("row", { name: /e2e laptop/ })).toBeVisible();
      expect(await serious(page)).toEqual([]);
      for (const tab of ["Notifications", "Appearance"]) {
        await page.getByRole("tab", { name: tab }).click();
        await expect(page.getByRole("tab", { name: tab, selected: true })).toBeVisible();
        expect(await serious(page)).toEqual([]);
      }
    });

    test("people, targets and history pages have no serious accessibility issues", async ({
      signedIn: page,
    }) => {
      await page.goto("/people");
      await expect(page.getByRole("heading", { name: "People", level: 1 })).toBeVisible();
      expect(await serious(page)).toEqual([]);
      for (const tab of ["Teams", "People text", "Changes"]) {
        await page.getByRole("tab", { name: tab }).click();
        await expect(page.getByRole("tab", { name: tab, selected: true })).toBeVisible();
        expect(await serious(page)).toEqual([]);
      }
      await page.goto("/targets");
      await expect(page.getByRole("heading", { name: "Targets", level: 1 })).toBeVisible();
      expect(await serious(page)).toEqual([]);
      for (const tab of ["Targets text", "Changes"]) {
        await page.getByRole("tab", { name: tab }).click();
        await expect(page.getByRole("tab", { name: tab, selected: true })).toBeVisible();
        expect(await serious(page)).toEqual([]);
      }
      await page.goto("/history");
      await expect(page.getByRole("heading", { name: "History", level: 1 })).toBeVisible();
      expect(await serious(page)).toEqual([]);
    });

    test("agents and site settings pages have no serious accessibility issues", async ({
          signedIn: page,
        }) => {
      await page.goto("/agents");
      await expect(page.getByRole("heading", { name: "Agents", level: 1 })).toBeVisible();
      await expect(page.locator("#tab-agents").getByRole("row", { name: /assistant/ })).toBeVisible();
      expect(await serious(page)).toEqual([]);
      await page.getByRole("radio", { name: "Inactive" }).click();
      await expect(page.getByRole("radio", { name: "Inactive", checked: true })).toBeVisible();
      expect(await serious(page)).toEqual([]);
      await page.getByRole("tab", { name: "Waiting to join" }).click();
      await expect(page.getByText("No agent is waiting to join.")).toBeVisible();
      expect(await serious(page)).toEqual([]);
      await page.goto("/site");
      await expect(page.getByRole("heading", { name: "Site settings", level: 1 })).toBeVisible();
      expect(await serious(page)).toEqual([]);
    });
  });
}

test("the sign-in page has no serious accessibility issues", async ({ browser }) => {
  const context = await browser.newContext();
  const page = await context.newPage();
  await page.goto("/signin");
  await expect(page.getByRole("button", { name: "Sign in with a passkey" })).toBeVisible();
  expect(await serious(page)).toEqual([]);
  await context.close();
});
