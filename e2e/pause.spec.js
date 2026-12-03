"use strict";
const crypto = require("node:crypto");
const path = require("node:path");
const {
  test,
  expect,
  agentApi,
  assistantToken,
  sshPublicKey,
  addAuthenticator,
  restoreCredentials,
} = require("./helpers");

const storageFile = path.join(__dirname, ".auth", "state.json");

const pausedMessage =
  "aja is paused by a person. No new requests are accepted. Do not retry until a person resumes it.";

// The pause is site-wide and the specs share one server, so every test lifts
// it again, even when it fails half way.
async function resumeIfPaused(page) {
  await page.goto("/teams#agents");
  const resume = page.getByRole("button", { name: "Resume", exact: true });
  if (await resume.isVisible().catch(() => false)) {
    await resume.click();
    await expect(page.locator("#pause-open")).toBeVisible();
  }
}

test("a person pauses all new requests and an admin resumes them", async ({
  signedIn: page,
  request,
}) => {
  try {
    const agent = agentApi(request, assistantToken);
    const waiting = await agent.post("/api/requests", {
      host: "web1",
      login: "deploy",
      public_key: sshPublicKey(),
      ttl_seconds: 600,
      command: "echo waiting-for-pause",
      reason: "pause test",
    });
    expect(waiting.status).toBe(201);

    // The button is on the Agents tab and says what it does.
    await page.goto("/teams#agents");
    const open = page.locator("#pause-open");
    await expect(open).toHaveText("Pause all new requests");
    await expect(page.locator("#pause-slot")).toContainText(
      "Access already given keeps working until it ends. Suspend an agent to cut its access.",
    );

    // A reason is needed, then the passkey.
    await open.click();
    await page.locator("#pause-confirm").click();
    await expect(page.locator("#pause-error")).toContainText("Say why");
    await page.locator("#pause-reason").fill("suspect token leak");
    await page.locator("#pause-confirm").click();

    // Every page says it, with who, since when and why.
    const banner = page.locator("#pause-banner");
    await expect(banner).toContainText(/Paused since \d\d:\d\d by gracie: suspect token leak/);
    await expect(banner).toContainText("No new requests are accepted.");
    await expect(page.locator("#pause-status")).toContainText("suspect token leak");
    await page.goto("/history");
    await expect(page.locator("#pause-banner")).toContainText("suspect token leak");

    // A phone shows it without sideways scrolling.
    await page.setViewportSize({ width: 375, height: 800 });
    await page.goto("/teams#agents");
    await expect(page.locator("#pause-banner")).toContainText("suspect token leak");
    const overflow = await page.evaluate(
      () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
    );
    expect(overflow).toBeLessThanOrEqual(0);
    await page.setViewportSize({ width: 1280, height: 720 });

    // The agent is refused, with the words it must follow.
    const refused = await agent.post("/api/requests", {
      host: "web1",
      login: "deploy",
      public_key: sshPublicKey(),
      ttl_seconds: 600,
      command: "echo refused",
      reason: "pause test",
    });
    expect(refused.status).toBe(409);
    expect(refused.body.error).toBe("paused");
    expect(refused.body.message).toBe(pausedMessage);
    const pausedToken = crypto.randomBytes(16).toString("hex");
    const join = await agentApi(request).post("/api/agents/enroll", {
      name: "paused-" + crypto.randomBytes(3).toString("hex"),
      description: "asks while paused",
      token: pausedToken,
      token_sha256: crypto.createHash("sha256").update(pausedToken).digest("hex"),
    });
    expect(join.status).toBe(409);
    expect(join.body.error).toBe("paused");

    // The waiting request cannot be approved: the button is off and says why.
    await page.goto("/r/" + waiting.body.id);
    const approve = page.locator("#approve");
    await expect(approve).toBeDisabled();
    await expect(page.locator(".pause-approve-note")).toContainText("suspect token leak");
    await expect(page.getByRole("button", { name: "Deny" })).toBeEnabled();

    // Resume: the banner goes, the approve button is back.
    await page.goto("/teams#agents");
    await page.getByRole("button", { name: "Resume", exact: true }).click();
    await expect(page.locator("#pause-open")).toBeVisible();
    await expect(page.locator("#pause-banner")).toBeEmpty();
    await page.goto("/r/" + waiting.body.id);
    await expect(page.locator("#approve")).toBeEnabled();
    const again = await agent.post("/api/requests", {
      host: "web1",
      login: "deploy",
      public_key: sshPublicKey(),
      ttl_seconds: 600,
      command: "echo allowed-again",
      reason: "pause test",
    });
    expect(again.status).toBe(201);
  } finally {
    await resumeIfPaused(page);
  }
});

test("a pause made elsewhere shows on an open page within the poll interval", async ({
  signedIn: page,
  browser,
}) => {
  let second = null;
  try {
    await page.goto("/history");
    await expect(page.locator("#pause-banner")).toBeEmpty();

    // The same person pauses in a second window; the first one is not reloaded.
    const context = await browser.newContext({ storageState: storageFile });
    second = await context.newPage();
    const { cdp, authenticatorId } = await addAuthenticator(second);
    await restoreCredentials(cdp, authenticatorId);
    await second.goto("/teams#agents");
    await second.locator("#pause-open").click();
    await second.locator("#pause-reason").fill("paused in another window");
    await second.locator("#pause-confirm").click();
    await expect(second.locator("#pause-banner")).toContainText("paused in another window");

    await expect(page.locator("#pause-banner")).toContainText("paused in another window", {
      timeout: 30_000,
    });

    await second.getByRole("button", { name: "Resume", exact: true }).click();
    await expect(page.locator("#pause-banner")).toBeEmpty({ timeout: 30_000 });
    await context.close();
  } finally {
    await resumeIfPaused(page);
  }
});
