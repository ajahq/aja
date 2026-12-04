const { chromium } = require("@playwright/test");
(async () => {
  const b = await chromium.launch();
  for (const f of process.argv.slice(2)) {
    const p = await b.newPage({ viewport: { width: 1280, height: 800 } });
    await p.goto("file:///r/" + f + ".html");
    await p.waitForTimeout(300);
    const h = await p.evaluate(() => Math.ceil(document.querySelector(".win").getBoundingClientRect().bottom) + 28);
    await p.setViewportSize({ width: 1280, height: h });
    await p.screenshot({ path: "/out/" + f + ".png", clip: { x: 0, y: 0, width: 1280, height: h } });
    console.log(f);
  }
  await b.close();
})();
