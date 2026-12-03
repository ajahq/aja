"use strict";
const crypto = require("node:crypto");
const { test, expect, agentApi } = require("./helpers");

// An agent asks to join; the owner approves it on the Waiting to join tab.
async function enrolled(page, request, prefix) {
  const name = prefix + "-" + crypto.randomBytes(3).toString("hex");
  const token = crypto.randomBytes(24).toString("hex");
  const asked = await agentApi(request).post("/api/agents/enroll", {
    name,
    description: "agent for the Agents page spec",
    token,
    token_sha256: crypto.createHash("sha256").update(token).digest("hex"),
  });
  expect(asked.status).toBe(202);
  await page.goto("/agents#waiting");
  const waiting = page.locator("#tab-waiting").getByRole("listitem").filter({ hasText: name });
  await waiting.getByRole("button", { name: "Approve" }).click();
  await expect(waiting).toBeHidden();
  return name;
}

test("the menu has Agents, People and Targets, and Agents shows what waits for the owner", async ({
  signedIn: page,
  request,
}) => {
  const name = "menu-" + crypto.randomBytes(3).toString("hex");
  const waitToken = crypto.randomBytes(16).toString("hex");
  const asked = await agentApi(request).post("/api/agents/enroll", {
    name,
    description: "agent that waits",
    token: waitToken,
    token_sha256: crypto.createHash("sha256").update(waitToken).digest("hex"),
  });
  expect(asked.status).toBe(202);

  await page.goto("/");
  const sidebar = page.locator("#sidebar");
  for (const item of ["Inbox", "Agents", "People", "Targets", "Rules", "History", "Docs"]) {
    await expect(sidebar.getByRole("link", { name: new RegExp("^" + item) })).toBeVisible();
  }
  // The wordmark says what aja is for.
  await expect(sidebar.getByText("agent just-in-time access")).toBeVisible();
  // The item that has something waiting says so in its name.
  await expect(sidebar.getByRole("link", { name: /^Agents, \d+ needs? attention$/ })).toBeVisible();

  // The Agents page marks the tab that holds the work.
  await sidebar.getByRole("link", { name: /^Agents/ }).click();
  await expect(page).toHaveURL(/\/agents(#agents)?$/);
  await expect(page.getByRole("tab", { name: /^Waiting to join, \d+ needs? attention$/ })).toBeVisible();

  // Deny it, so the next spec starts clean: the count goes away without a reload.
  await page.getByRole("tab", { name: /^Waiting to join/ }).click();
  const waiting = page.locator("#tab-waiting").getByRole("listitem").filter({ hasText: name });
  await waiting.getByRole("button", { name: "Deny" }).click();
  await expect(waiting).toBeHidden();
  await expect(sidebar.getByRole("link", { name: /^Agents, \d+ needs? attention$/ })).toBeHidden();
});

test("a removed agent stays in the Agents page under Inactive", async ({
  signedIn: page,
  request,
}) => {
  const name = await enrolled(page, request, "removed");

  // The Agents tab lists it as active; the filter is in the query string.
  await page.goto("/agents");
  const row = page.locator("#tab-agents").getByRole("row", { name: new RegExp(name) });
  await expect(row).toContainText("Active");
  await page.getByRole("radio", { name: "Inactive" }).click();
  await expect(page).toHaveURL(/\/agents\?show=inactive(#agents)?$/);
  await expect(row).toBeHidden();

  // Remove it on its page, with the passkey.
  await page.goto("/agents");
  await row.getByRole("link", { name }).click();
  await page.getByRole("button", { name: "Remove" }).click();
  await page.getByRole("button", { name: "Yes, remove" }).click();

  // It is under Inactive now, with who removed it; not under Active.
  await expect(page).toHaveURL(/\/agents\?show=inactive(#agents)?$/);
  await expect(page.getByRole("radio", { name: "Inactive", checked: true })).toBeVisible();
  const gone = page.locator("#tab-agents").getByRole("row", { name: new RegExp(name) });
  await expect(gone).toContainText("Removed");
  await expect(gone).toContainText("Removed by");

  // The filter survives a reload.
  await page.reload();
  await expect(page.getByRole("radio", { name: "Inactive", checked: true })).toBeVisible();
  await expect(gone).toBeVisible();
  await page.getByRole("radio", { name: "Active", exact: true }).click();
  await expect(page).toHaveURL(/\/agents(#agents)?$/);
  await expect(gone).toBeHidden();
  await page.getByRole("radio", { name: "All" }).click();
  await expect(gone).toBeVisible();

  // The page of the removed agent is a read-only record.
  await gone.getByRole("link", { name }).click();
  await expect(page.getByText("This agent was removed")).toBeVisible();
  await expect(page.getByRole("button", { name: "Remove" })).toBeHidden();
  await expect(page.getByRole("button", { name: "Suspend" })).toBeHidden();
  await expect(page.getByRole("link", { name: "History of this agent" })).toBeVisible();
});

test("the old agent links and Site settings work", async ({ signedIn: page }) => {
  await page.goto("/teams/agents/assistant");
  await expect(page).toHaveURL(/\/agents\/assistant$/);
  await expect(page.getByRole("heading", { name: "assistant", level: 1 })).toBeVisible();

  await page.goto("/site");
  await expect(page.getByRole("heading", { name: "Site settings", level: 1 })).toBeVisible();
  await expect(page.locator("#site-notifications-slot")).toBeAttached();
  await expect(page.locator("#site-config")).toContainText("Public URL");
  await page.goto("/settings");
  await expect(page.getByRole("heading", { name: "Your settings", level: 1 })).toBeVisible();
});
