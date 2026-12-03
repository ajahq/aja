"use strict";
const http = require("node:http");
const path = require("node:path");
const { test, expect } = require("./helpers");

const axePath = path.join(__dirname, "vendor", "axe.min.js");
const secret = "E2E-SECRET-PATH-7c1d";

// startReceiver listens on 127.0.0.1 (a host the e2e config allows for
// webhooks set in Site settings) and records the bodies it gets.
function startReceiver() {
  const bodies = [];
  const server = http.createServer((req, res) => {
    let data = "";
    req.on("data", (c) => (data += c));
    req.on("end", () => {
      bodies.push(data);
      res.statusCode = 200;
      res.end("ok");
    });
  });
  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      resolve({
        bodies,
        url: "http://127.0.0.1:" + server.address().port + "/hook/" + secret,
        close: () => server.close(),
      });
    });
  });
}

async function seriousViolations(page) {
  await page.route("**/e2e-axe.js", (route) =>
    route.fulfill({ path: axePath, contentType: "application/javascript" }),
  );
  await page.addScriptTag({ url: "/e2e-axe.js" });
  return page.evaluate(async () => {
    const result = await window.axe.run(document, { resultTypes: ["violations"] });
    return result.violations
      .filter((v) => v.impact === "serious" || v.impact === "critical")
      .map((v) => v.impact + " " + v.id + ": " + v.help);
  });
}

test("an admin adds, tests, turns off and removes a Slack webhook with the passkey", async ({
  signedIn: page,
}) => {
  const receiver = await startReceiver();
  try {
    await page.goto("/site");
    const section = page.locator("#site-slack");
    await expect(section.getByRole("heading", { name: "Slack", exact: true })).toBeVisible();
    await expect(page.locator("#site-hooks").getByRole("heading", { name: "Webhooks" })).toBeVisible();

    // Add Slack: the form is for a Slack incoming-webhook URL.
    await section.getByRole("button", { name: "Add a Slack webhook (simple)" }).click();
    await expect(section.getByLabel("Slack incoming webhook URL")).toBeVisible();
    await section.getByLabel("Name").fill("e2e-slack");
    await section.getByLabel("Slack incoming webhook URL").fill(receiver.url);
    await section.getByRole("button", { name: "Save" }).click();

    const row = section.getByRole("row", { name: /e2e-slack/ });
    await expect(row).toBeVisible();
    await expect(row).toContainText("Slack");
    // The URL is a secret: only a hint is shown, never the secret part.
    await expect(row).toContainText("…7c1d");
    expect(await page.content()).not.toContain(secret);
    expect(await section.innerText()).not.toContain(secret);

    // Test sends a marked message through the same path as a real one.
    await row.getByRole("button", { name: "Test" }).click();
    await expect(section.getByText("Test message sent to e2e-slack.")).toBeVisible();
    expect(receiver.bodies.join("\n")).toContain("Test message, no action needed");
    await expect(row.getByText("Delivering")).toBeVisible();

    // Turn off and on.
    await row.getByRole("button", { name: "Turn off" }).click();
    await expect(row.getByText("Off", { exact: true })).toBeVisible();
    await row.getByRole("button", { name: "Turn on" }).click();
    await expect(row.getByRole("button", { name: "Turn off" })).toBeVisible();

    // Remove asks first; No keeps the webhook, Yes removes it.
    await row.getByRole("button", { name: "Remove" }).click();
    await row.getByRole("button", { name: "No" }).click();
    await expect(row).toBeVisible();
    await row.getByRole("button", { name: "Remove" }).click();
    await row.getByRole("button", { name: "Yes" }).click();
    await expect(section.getByText("Removed e2e-slack.")).toBeVisible();
    await expect(section.getByRole("row", { name: /e2e-slack/ })).toHaveCount(0);
  } finally {
    receiver.close();
  }
});

test("the form shows a clear error for each refused URL and the page stays within 375px", async ({
  signedIn: page,
}) => {
  await page.setViewportSize({ width: 375, height: 800 });
  await page.goto("/site");
  const section = page.locator("#site-hooks");
  await section.getByRole("button", { name: "Add webhook" }).click();
  await section.getByLabel("Name").fill("e2e-refused");
  const urlField = section.getByLabel("URL", { exact: true });

  await urlField.fill("http://example.com/hook");
  await section.getByRole("button", { name: "Save" }).click();
  await expect(section.locator("#sh-error")).toContainText("must start with https://");

  await urlField.fill("https://10.0.0.5/hook");
  await section.getByRole("button", { name: "Save" }).click();
  await expect(section.locator("#sh-error")).toContainText("inside the network");

  await urlField.fill("https://169.254.169.254/latest");
  await section.getByRole("button", { name: "Save" }).click();
  await expect(section.locator("#sh-error")).toContainText("inside the network");

  await urlField.fill("");
  await section.getByRole("button", { name: "Save" }).click();
  await expect(section.locator("#sh-error")).toContainText("Enter the URL.");

  // Nothing was stored.
  await section.getByRole("button", { name: "Cancel" }).click();
  await expect(section.getByRole("row", { name: /e2e-refused/ })).toHaveCount(0);

  const overflow = await page.evaluate(
    () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
  );
  expect(overflow).toBeLessThanOrEqual(0);
});

for (const scheme of ["light", "dark"]) {
  test(
    "Site settings has no serious accessibility issues in the " + scheme + " theme",
    async ({ signedIn: page }) => {
      await page.emulateMedia({ colorScheme: scheme });
      await page.goto("/site");
      const section = page.locator("#site-slack");
      await expect(section).toBeVisible();
      await section.getByRole("button", { name: "Add a Slack webhook (simple)" }).click();
      await expect(section.getByLabel("Name")).toBeVisible();
      expect(await seriousViolations(page)).toEqual([]);
    },
  );
}
