"use strict";
const { test, expect, agentApi, assistantToken, sshPublicKey } = require("./helpers");

// createSshRequest has the agent ask for one command on web1, the way the
// aja command line does.
async function createSshRequest(request, command, reason) {
  const agent = agentApi(request, assistantToken);
  const res = await agent.post("/api/requests", {
    host: "web1",
    login: "deploy",
    public_key: sshPublicKey(),
    ttl_seconds: 600,
    command,
    reason,
  });
  expect(res.status).toBe(201);
  expect(res.body.state).toBe("pending");
  return { agent, id: res.body.id };
}

test("a person approves an agent's SSH request with a passkey", async ({
  signedIn: page,
  request,
}) => {
  const { agent, id } = await createSshRequest(request, "echo approve-me", "approve test");

  // The request shows in the Inbox under "Needs you".
  await page.goto("/");
  const row = page.getByRole("row", { name: /echo approve-me/ });
  await expect(row).toBeVisible();
  await row.getByRole("link", { name: "Review" }).click();

  // The request page says exactly what would be allowed, and tags the agent
  // with its incarnation ("assistant · 3f9k").
  await expect(
    page.getByRole("heading", {
      level: 1,
      name: /^assistant · [0-9a-f]{4} wants to run one command on web1 as deploy$/,
    }),
  ).toBeVisible();
  await expect(page.getByText("echo approve-me").first()).toBeVisible();
  await expect(page.getByText("approve test")).toBeVisible();

  await page.getByRole("button", { name: "Approve" }).click();
  await expect(page.getByText(/^Approved by gracie/).first()).toBeVisible();

  // The agent sees the decision through the API.
  await expect
    .poll(async () => (await agent.get("/api/requests/" + id)).body.state)
    .toBe("approved");

  // The decision is not in "Needs you" any more (scoped: the row also exists in other, hidden tabs).
  await page.goto("/");
  await expect(
    page.locator("#tab-needs").getByRole("row", { name: /echo approve-me/ }),
  ).toHaveCount(0);

  // Approved and still valid, it is listed under "Access in use now" on the Active tab.
  await page.getByRole("tab", { name: "Active" }).click();
  const inUse = page.locator("#tab-active");
  await expect(inUse.getByRole("heading", { name: "Access in use now" })).toBeVisible();
  await expect(inUse.getByText("echo approve-me").first()).toBeVisible();

  // The decision is also in the Inbox's recent list.
  await page.getByRole("tab", { name: "Recent" }).click();
  await expect(page.locator("#tab-recent").getByText("echo approve-me").first()).toBeVisible();
});

test("a person denies an agent's SSH request", async ({ signedIn: page, request }) => {
  const { agent, id } = await createSshRequest(request, "echo deny-me", "deny test");

  await page.goto("/r/" + id);
  await expect(page.getByRole("button", { name: "Deny" })).toBeVisible();
  await page.getByRole("button", { name: "Deny" }).click();
  await expect(page.getByText(/^Denied by gracie/)).toBeVisible();

  await expect.poll(async () => (await agent.get("/api/requests/" + id)).body.state).toBe("denied");
});

test("the agent token is required to ask", async ({ request }) => {
  const res = await agentApi(request, "not-a-token").post("/api/requests", {});
  expect(res.status).toBe(401);
});
