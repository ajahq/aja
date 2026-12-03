"use strict";
// Agent labels. This file sorts after the others on purpose: it joins an agent,
// and a join is limited to 5 a minute per address.
const crypto = require("node:crypto");
const { test, expect, agentApi } = require("./helpers");

test("an agent asks to join with labels; the owner sees them, filters by them and changes them", async ({
  signedIn: page,
  request,
}) => {
  const name = "labelled-" + crypto.randomBytes(3).toString("hex");
  const mine = "team-" + crypto.randomBytes(3).toString("hex");
  const token = crypto.randomBytes(24).toString("hex");
  // A join is limited to 5 a minute per address and the other specs join too:
  // wait out the limit rather than make them fail.
  let asked;
  for (let i = 0; i < 20; i++) {
    asked = await agentApi(request).post("/api/agents/enroll", {
      name,
      description: "agent that asks for labels",
      token,
      token_sha256: crypto.createHash("sha256").update(token).digest("hex"),
      labels: [mine, "deploy"],
    });
    if (asked.status !== 429) {
      break;
    }
    await new Promise((resolve) => setTimeout(resolve, 5000));
  }
  expect(asked.status).toBe(202);

  // Waiting to join shows the labels it asks for.
  await page.goto("/agents#waiting");
  const waiting = page.locator("#tab-waiting").getByRole("listitem").filter({ hasText: name });
  await expect(waiting).toContainText("Asks for the labels");
  // The server sorts the labels.
  await expect(waiting.locator(".label-chip")).toHaveText(["deploy", mine]);
  await waiting.getByRole("button", { name: "Approve" }).click();
  await expect(waiting).toBeHidden();

  // The list shows them as chips and filters by them (the filter is in the URL).
  await page.goto("/agents");
  const row = page.locator("#tab-agents").getByRole("row", { name: new RegExp(name) });
  await expect(row.locator(".label-chip")).toHaveText(["deploy", mine]);
  await row.getByRole("button", { name: mine }).click();
  await expect(page).toHaveURL(new RegExp("label=" + mine));
  await expect(row).toBeVisible();
  await page.goto("/agents?label=no-agent-has-this");
  await expect(row).toBeHidden();
  await expect(page.locator("#agents-list")).toContainText("have the label no-agent-has-this");
  await page.goto("/agents?label=" + mine);
  await expect(row).toBeVisible();

  // The agent page: an owner changes the labels with the passkey.
  await row.getByRole("link", { name }).click();
  const labels = page.locator("#agent-labels");
  await expect(labels.locator(".label-chip")).toHaveText(["deploy", mine]);
  await expect(labels).toContainText("Approved by an owner when the agent joined");
  await labels.getByRole("button", { name: "Edit labels" }).click();
  await labels.getByLabel("Labels, separated by spaces or commas").fill("Bad Label");
  await labels.getByRole("button", { name: "Save labels" }).click();
  await expect(page.locator("#agent-result")).toContainText("is not a label");
  await labels.getByLabel("Labels, separated by spaces or commas").fill(mine + " web");
  await labels.getByRole("button", { name: "Save labels" }).click();
  await expect(page.locator("#agent-result")).toContainText("Labels changed.");
  await expect(labels.locator(".label-chip")).toHaveText([mine, "web"]);
  await expect(labels).toContainText("Changed by an owner with a passkey");

  // Clean up: remove the agent.
  await page.getByRole("button", { name: "Remove" }).click();
  await page.getByRole("button", { name: "Yes, remove" }).click();
  await expect(page).toHaveURL(/\/agents\?show=inactive/);
});
