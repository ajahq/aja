"use strict";
const { test, expect } = require("./helpers");

test("a rule proposed in the policy text is listed under Changes and applies when approved", async ({
  signedIn: page,
}) => {
  await page.goto("/rules");
  await page.getByRole("tab", { name: "Policy text" }).click();
  const text = page.getByRole("textbox", { name: "Policy text" });
  const current = await text.inputValue();
  await text.fill(
    current +
      [
        "",
        'rule "e2e-uptime" {',
        '  agents = ["assistant"]',
        "  ssh {",
        '    hosts    = ["web1"]',
        '    logins   = ["readonly"]',
        '    commands = ["uptime"]',
        "  }",
        '  max_ttl   = "30m"',
        '  approvers = ["ops"]',
        "}",
        "",
      ].join("\n"),
  );

  // Check says the text is valid; Review explains the change in words.
  const panel = page.getByRole("tabpanel", { name: "Policy text" });
  await panel.getByRole("button", { name: "Check" }).click();
  await expect(panel.getByText("OK — valid policy.")).toBeVisible();
  await panel.getByRole("button", { name: "Review" }).click();
  await expect(page.getByText('Adds the rule "e2e-uptime"')).toBeVisible();

  await page.getByLabel("One-line summary of the change").fill("Allow uptime on web1");
  await page.getByRole("button", { name: "Send for approval" }).click();

  // Sending it goes on to the proposal page, where approving it with the
  // passkey applies the policy.
  await expect(page.getByRole("heading", { name: "Proposal", level: 1 })).toBeVisible();
  await expect(page.getByText("Allow uptime on web1").first()).toBeVisible();
  await page.getByRole("button", { name: "Approve" }).click();
  await expect(page.getByText("Approved.", { exact: true })).toBeVisible();
  await expect(page.getByText("applied", { exact: true })).toBeVisible();

  // The Rules table now has the new rule, and the history has a new version.
  await page.goto("/rules");
  const row = page.getByRole("row", { name: /e2e-uptime/ });
  await expect(row).toBeVisible();
  await expect(row).toContainText("assistant");
  await expect(row).toContainText("SSH web1 · readonly");
  await page.getByRole("tab", { name: "Changes" }).click();
  await expect(
    page.locator("#tab-changes").getByText("Allow uptime on web1").first(),
  ).toBeVisible();
});

test("the policy text is checked before it can be proposed", async ({ signedIn: page }) => {
  await page.goto("/rules");
  await page.getByRole("tab", { name: "Policy text" }).click();
  const panel = page.getByRole("tabpanel", { name: "Policy text" });
  await page.getByRole("textbox", { name: "Policy text" }).fill('rule "broken" {');
  await panel.getByRole("button", { name: "Check" }).click();
  await expect(panel.locator(".err-line").filter({ hasText: "expected" }).first()).toBeVisible();
  await expect(panel.getByText("OK — valid policy.")).toBeHidden();

  await panel.getByRole("button", { name: "Review" }).click();
  await expect(page.getByText("Fix the errors before proposing.")).toBeVisible();
  await expect(page.getByRole("button", { name: "Send for approval" })).toBeDisabled();
});

test("unsaved edits can be discarded after a No / Yes confirmation", async ({ signedIn: page }) => {
  await page.goto("/rules");
  await page.getByRole("button", { name: "New rule" }).click();
  await page.getByRole("textbox", { name: "Name", exact: true }).fill("e2e-discarded");
  await page.getByRole("radio", { name: "Never allow" }).check();
  await expect(page.getByText("1 unsaved change")).toBeVisible();

  // No keeps the draft.
  await page.getByRole("button", { name: "Discard changes" }).click();
  await expect(page.getByText("Discard changes?")).toBeVisible();
  await page.getByRole("button", { name: "No" }).click();
  await expect(page.getByText("1 unsaved change")).toBeVisible();

  // Yes drops it.
  await page.getByRole("button", { name: "Discard changes" }).click();
  await page.getByRole("button", { name: "Yes" }).click();
  await expect(page.getByText("1 unsaved change")).toBeHidden();
  await expect(page.getByRole("row", { name: /e2e-discarded/ })).toBeHidden();
});

test("a rule built in the form is reviewed, proposed and approved", async ({ signedIn: page }) => {
  await page.goto("/rules");
  await page.getByRole("button", { name: "New rule" }).click();
  await page.getByRole("textbox", { name: "Name", exact: true }).fill("e2e-form-rule");
  await page.getByRole("textbox", { name: "Description" }).fill("Made in the form");
  await page.getByRole("radio", { name: "Never allow" }).check();
  await page.getByRole("checkbox", { name: "web1" }).check();
  await page.getByRole("checkbox", { name: "readonly" }).check();
  await expect(page.getByText("1 unsaved change")).toBeVisible();

  // The banner's Review button opens the plain-English review.
  await page.getByRole("button", { name: "Review", exact: true }).click();
  await expect(page.getByText('Adds the rule "e2e-form-rule"')).toBeVisible();
  await page.getByLabel("One-line summary of the change").fill("Add the form rule");
  await page.getByRole("button", { name: "Send for approval" }).click();

  // Approval is its own step, on the proposal page.
  await expect(page.getByRole("heading", { name: "Proposal", level: 1 })).toBeVisible();
  await page.getByRole("button", { name: "Approve" }).click();
  await expect(page.getByText("Approved.", { exact: true })).toBeVisible();

  await page.goto("/rules");
  const row = page.getByRole("row", { name: /e2e-form-rule/ });
  await expect(row).toBeVisible();
  await expect(row).toContainText("deny");
});

test("All hosts ticks every host, and patterns keep the wildcard", async ({ signedIn: page }) => {
  await page.goto("/rules");
  await page.getByRole("button", { name: "New rule" }).click();
  await page.getByRole("textbox", { name: "Name", exact: true }).fill("e2e-all-hosts");
  await page.getByRole("checkbox", { name: "All hosts" }).check();
  await page.getByRole("checkbox", { name: "Any login" }).check();

  // Every host is covered by "*": shown ticked, and not separately clickable.
  const web1 = page.getByRole("checkbox", { name: "web1" });
  await expect(web1).toBeChecked();
  await expect(web1).toBeDisabled();
  await expect(page.locator("#ssh-scope-summary")).toHaveText("Any login on any host.");

  // Adding a host pattern keeps "All hosts".
  await page.getByText("More options (patterns)").click();
  const hostPattern = page.getByPlaceholder("web*");
  await hostPattern.fill("db*");
  await hostPattern.locator("xpath=following-sibling::button").click();
  await expect(page.getByRole("checkbox", { name: "All hosts" })).toBeChecked();
  await expect(page.locator("#ssh-scope-summary")).toHaveText("Any login on any host or db*.");

  // Removing it takes the chip away and still keeps "All hosts".
  await page.getByRole("button", { name: "Remove db*" }).click();
  await expect(page.getByRole("button", { name: "Remove db*" })).toHaveCount(0);
  await expect(page.locator("#ssh-scope-summary")).toHaveText("Any login on any host.");
});
