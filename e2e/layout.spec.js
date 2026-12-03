"use strict";
const { test, expect, agentApi, assistantToken, sshPublicKey } = require("./helpers");

// The "Access in use now" table on the Active tab sits beside the side column.
// Every column, Time left included, must be visible without a sideways scroll
// of the table at 1280 px and at 1024 px.
test("the access-in-use table fits at 1280 and 1024 px", async ({ signedIn: page, request }) => {
  const agent = agentApi(request, assistantToken);
  const res = await agent.post("/api/requests", {
    host: "web1",
    login: "deploy",
    public_key: sshPublicKey(),
    ttl_seconds: 600,
    command: "echo layout-check-with-a-fairly-long-command-line-argument-and-another-one-and-more",
    reason: "layout test",
  });
  expect(res.status, JSON.stringify(res.body)).toBe(201);
  await page.goto("/r/" + res.body.id);
  await page.getByRole("button", { name: "Approve" }).click();
  await expect(page.getByText(/^Approved by gracie/).first()).toBeVisible();

  for (const width of [1280, 1024]) {
    await page.setViewportSize({ width, height: 800 });
    await page.goto("/");
    await page.getByRole("tab", { name: "Active" }).click();
    const wrap = page.locator("#active-use-list .data-table-wrap");
    await expect(wrap.getByText("left").first()).toBeVisible();
    const sizes = await wrap.evaluate((el) => ({ scroll: el.scrollWidth, client: el.clientWidth }));
    expect(sizes.scroll, `table scroll width at ${width}px`).toBeLessThanOrEqual(sizes.client);
  }
});
