"use strict";
const { test, expect } = require("./helpers");

test("a change to the People text is proposed in the browser, needs an owner and applies when approved", async ({
  signedIn: page,
}) => {
  await page.goto("/people");
  await expect(page.getByRole("heading", { name: "People", level: 1 })).toBeVisible();
  await page.getByRole("tab", { name: "Teams" }).click();
  await expect(page.locator("#teams-list")).toContainText("ops");

  await page.getByRole("tab", { name: "People text" }).click();
  const text = page.getByRole("textbox", { name: "People text" });
  const current = await text.inputValue();
  await text.fill(
    current +
      [
        "",
        'team "e2e-team" {',
        '  description = "Added by the browser test"',
        '  members     = ["gracie"]',
        "}",
        "",
      ].join("\n"),
  );
  const panel = page.getByRole("tabpanel", { name: "People text" });
  await panel.getByRole("button", { name: "Check" }).click();
  await expect(panel.getByText("OK — the People text is valid.")).toBeVisible();

  // Review says why an owner must sign: a change to the People text always does.
  await panel.getByRole("button", { name: "Review" }).click();
  await expect(page.getByRole("heading", { name: "Why an owner must sign" })).toBeVisible();
  await expect(page.getByText("A change to the People text always needs an owner.")).toBeVisible();
  await page.getByLabel("One-line summary of the change").fill("Add the e2e team");
  await page.getByRole("button", { name: "Send for approval" }).click();

  // The proposal page names the text, the model version and the reason.
  await expect(page.getByRole("heading", { name: "Proposal", level: 1 })).toBeVisible();
  await expect(
    page.getByText("gracie proposes a change to the People text: Add the e2e team"),
  ).toBeVisible();
  await expect(page.getByText(/People text, checked against model v\d+/)).toBeVisible();
  await expect(page.getByText("A change to the People text always needs an owner.")).toBeVisible();
  await page.getByRole("button", { name: "Approve" }).click();
  await expect(page.getByText("Approved.", { exact: true })).toBeVisible();
  await expect(page.getByText("applied", { exact: true })).toBeVisible();

  await page.goto("/people");
  await page.getByRole("tab", { name: "Teams" }).click();
  await expect(page.locator("#teams-list")).toContainText("e2e-team");
});

test("a change to the Targets text lists what it makes easier and applies without a restart", async ({
  signedIn: page,
}) => {
  await page.goto("/targets");
  await expect(page.getByRole("heading", { name: "Targets", level: 1 })).toBeVisible();
  await expect(page.locator("#targets-list")).toContainText("web1");

  await page.getByRole("tab", { name: "Targets text" }).click();
  const text = page.getByRole("textbox", { name: "Targets text" });
  const current = await text.inputValue();
  await text.fill('limits {\n  ssh_max_ttl = "2h"\n}\n\n' + current);
  const panel = page.getByRole("tabpanel", { name: "Targets text" });
  await panel.getByRole("button", { name: "Check" }).click();
  await expect(panel.getByText("OK — the Targets text is valid.")).toBeVisible();

  // A longer TTL limit makes access easier: the page says so in words.
  await panel.getByRole("button", { name: "Review" }).click();
  await expect(page.getByRole("heading", { name: "Why an owner must sign" })).toBeVisible();
  await expect(page.getByText("The TTL limit for ssh grows from 1h to 2h.")).toBeVisible();
  await page.getByLabel("One-line summary of the change").fill("Allow ssh grants of 2 hours");
  await page.getByRole("button", { name: "Send for approval" }).click();

  await expect(page.getByRole("heading", { name: "Proposal", level: 1 })).toBeVisible();
  await expect(page.getByText(/Targets text, checked against model v\d+/)).toBeVisible();
  await expect(page.getByText("The TTL limit for ssh grows from 1h to 2h.")).toBeVisible();
  await page.getByRole("button", { name: "Approve" }).click();
  await expect(page.getByText("Approved.", { exact: true })).toBeVisible();
  await expect(page.getByText("applied", { exact: true })).toBeVisible();

  // The new limit is in force at once, and the history lists the version.
  await page.goto("/targets");
  await expect(page.locator("#targets-list")).toContainText("ssh 2 h");
  await page.getByRole("tab", { name: "Changes" }).click();
  await expect(
    page.locator("#tab-changes").getByText("Allow ssh grants of 2 hours").first(),
  ).toBeVisible();
});
