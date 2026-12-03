"use strict";
const { test, expect, addAuthenticator, saveSession, setupUrl } = require("./helpers");

test("first-run setup creates a passkey and the person becomes the owner", async ({ page }) => {
  const { cdp, authenticatorId } = await addAuthenticator(page);
  const link = setupUrl();

  await page.goto(link);
  await page.getByLabel("Name for this device").fill("e2e laptop");
  await page.getByRole("button", { name: "Create passkey" }).click();

  // The server signs the new person in and opens the Inbox. The People text
  // has no roles block yet, so the page offers to make them the owner.
  await expect(page.getByRole("heading", { name: "Inbox", level: 1 })).toBeVisible();
  await expect(page.getByRole("button", { name: "gracie" })).toBeVisible();
  await expect(
    page.getByRole("heading", { name: "Finish setup: make yourself the owner" }),
  ).toBeVisible();

  // The button creates a proposal for the People text; the passkey approves it.
  await page.getByRole("button", { name: "Make yourself the owner" }).click();
  await expect(page.getByRole("heading", { name: "Proposal", level: 1 })).toBeVisible();
  await expect(
    page.getByText("gracie proposes a change to the People text: Make myself the owner"),
  ).toBeVisible();
  await page.getByRole("button", { name: "Approve" }).click();
  await expect(page.getByText("Approved.", { exact: true })).toBeVisible();
  await expect(page.getByText("applied", { exact: true })).toBeVisible();

  // The People text now names the owner, and the finish-setup card is gone.
  await page.goto("/");
  await expect(page.getByRole("heading", { name: "Inbox", level: 1 })).toBeVisible();
  await expect(
    page.getByRole("heading", { name: "Finish setup: make yourself the owner" }),
  ).toBeHidden();
  const people = await page.request.get("/api/policy?text=people");
  expect(await people.text()).toContain("owners");
  const policy = await page.request.get("/api/policy");
  expect(await policy.text()).toContain("web-restarts");

  // The setup link is spent.
  await page.goto(link);
  await expect(page.getByText("This server is already set up.")).toBeVisible();

  await saveSession(page, cdp, authenticatorId);
});
