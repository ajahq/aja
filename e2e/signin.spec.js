"use strict";
const { test, expect, addAuthenticator, restoreCredentials } = require("./helpers");

test("a person signs in with the passkey and signs out again", async ({ browser }) => {
  // A fresh browser context: no cookie, only the passkey on the device.
  const context = await browser.newContext();
  const page = await context.newPage();
  const { cdp, authenticatorId } = await addAuthenticator(page);
  await restoreCredentials(cdp, authenticatorId);

  // A page that needs a session sends the visitor to sign in and brings
  // them back afterwards.
  await page.goto("/rules");
  await expect(page.getByRole("heading", { name: "Sign in", level: 2 })).toBeVisible();
  await page.getByRole("button", { name: "Sign in with a passkey" }).click();
  await expect(page.getByRole("heading", { name: "Rules", level: 1 })).toBeVisible();

  await page.getByRole("button", { name: "gracie" }).click();
  await expect(page.getByRole("link", { name: "Your settings" })).toBeVisible();
  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(page.getByRole("heading", { name: "Sign in", level: 2 })).toBeVisible();

  // The session is gone: a protected API now refuses.
  const res = await page.request.get("/api/inbox");
  expect(res.status()).toBe(401);
  await context.close();
});
