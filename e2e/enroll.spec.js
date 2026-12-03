"use strict";
const crypto = require("node:crypto");
const { test, expect, agentApi } = require("./helpers");

test("an agent asks to join and an owner approves it", async ({ signedIn: page, request }) => {
  const name = "joiner-" + crypto.randomBytes(3).toString("hex");
  const token = crypto.randomBytes(24).toString("hex");
  const anonymous = agentApi(request);

  // The agent sends its token (over TLS, to prove it holds it); aja keeps only the hash.
  const asked = await anonymous.post("/api/agents/enroll", {
    name,
    description: "browser test agent",
    token,
    token_sha256: crypto.createHash("sha256").update(token).digest("hex"),
  });
  expect(asked.status).toBe(202);
  expect(asked.body.status).toBe("pending");
  const enrollment = "/api/agents/enroll/" + asked.body.id;

  // Until the owner decides, the agent's poll says pending.
  const agent = agentApi(request, token);
  expect((await agent.get(enrollment)).body.status).toBe("pending");

  // The Inbox lists the agent as someone waiting to join.
  await page.goto("/");
  const row = page.getByRole("row", { name: new RegExp(name + ".*join as agent") });
  await expect(row).toBeVisible();
  await row.getByRole("link", { name: "Review" }).click();

  // The Waiting to join tab of the Agents page holds the approval.
  await expect(page).toHaveURL(/\/agents#waiting$/);
  await expect(page.getByRole("tab", { name: "Waiting to join", selected: true })).toBeVisible();
  const waiting = page.locator("#tab-waiting").getByRole("listitem").filter({ hasText: name });
  await expect(waiting).toContainText("browser test agent");
  await waiting.getByRole("button", { name: "Approve" }).click();

  // The agent is enrolled and active, and the agent's poll says approved.
  await expect(waiting).toBeHidden();
  await page.getByRole("tab", { name: "Agents", exact: true }).click();
  const enrolled = page
    .locator("#tab-agents")
    .getByRole("row", { name: new RegExp(name + ".*enrolled") });
  await expect(enrolled).toContainText("Active");
  await expect.poll(async () => (await agent.get(enrollment)).body.status).toBe("approved");
});

test("an owner denies an agent that asks to join", async ({ signedIn: page, request }) => {
  const name = "refused-" + crypto.randomBytes(3).toString("hex");
  const token = crypto.randomBytes(24).toString("hex");
  const asked = await agentApi(request).post("/api/agents/enroll", {
    name,
    description: "agent to refuse",
    token,
    token_sha256: crypto.createHash("sha256").update(token).digest("hex"),
  });
  expect(asked.status).toBe(202);

  // The old link to the Agents tab of the Teams page goes to the Agents page.
  await page.goto("/teams#agents");
  await expect(page).toHaveURL(/\/agents(#agents)?$/);
  await page.getByRole("tab", { name: "Waiting to join" }).click();
  const waiting = page.locator("#tab-waiting").getByRole("listitem").filter({ hasText: name });
  await expect(waiting).toBeVisible();
  await waiting.getByRole("button", { name: "Deny" }).click();
  await expect(waiting).toBeHidden();

  const poll = await agentApi(request, token).get("/api/agents/enroll/" + asked.body.id);
  expect(poll.body.status).toBe("denied");
});
