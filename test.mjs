import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { readFile, writeFile } from "node:fs/promises";
const { chromium } = createRequire(import.meta.url)(process.env.PLAYWRIGHT);
const browser = await chromium.launch({
  executablePath: process.env.CHROMIUM,
  headless: true,
});
try {
  const page = await browser.newPage();
  page.setDefaultTimeout(7500);
  const cdp = await page.context().newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: {
      protocol: "ctap2",
      transport: "usb",
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
      automaticPresenceSimulation: true,
    },
  });
  const requests = [];
  const errors = [];
  page.on("pageerror", (error) => {
    errors.push(error);
    console.error(error.message);
  });
  page.on("console", (msg) => {
    if (msg.type() === "error") console.error(msg.text().slice(0, 200));
  });
  page.on("request", (r) => requests.push([r.url(), r.postData()]));
  const response = await page.goto(process.argv[2]);
  assert.match(
    response.headers()["permissions-policy"],
    /display-capture=\(\)/,
  );
  assert.match(await page.title(), /^Private · Do not share/);
  const theme = page.getByLabel("Theme");
  const paper = () =>
    page.locator("html").evaluate((el) => getComputedStyle(el).backgroundColor);
  await page.emulateMedia({ colorScheme: "dark" });
  const dark = await paper();
  await theme.selectOption("light");
  assert.notEqual(await paper(), dark);
  await page.emulateMedia({ colorScheme: "light" });
  await theme.selectOption("dark");
  assert.equal(await paper(), dark);
  await theme.selectOption("system");
  assert.notEqual(await paper(), dark);
  const button = (name) => page.getByRole("button", { name, exact: true });
  await button("help").click();
  await page.getByRole("heading", { name: "vault help" }).waitFor();
  await button("login").click();
  await button("add a passkey").click();
  await page.locator("#site").fill("fixture-site-password");
  await button("Register passkey").click();
  await page.getByText("Passkey added.", { exact: false }).waitFor();
  // Recreate the Flask record before the first assertion.
  const keys = JSON.parse(await readFile(process.argv[3], "utf8"));
  for (const key of Object.values(keys)) delete key.eligible;
  await writeFile(process.argv[3], JSON.stringify(keys));
  await button("Log in with a passkey").click();
  await page.locator("#master").fill("wrong");
  await button("Unlock database").click();
  await page.getByText("Cannot unlock.", { exact: false }).waitFor();
  await page.locator("#master").fill("fixture-master");
  await button("Unlock database").click();
  await page.getByText("City hotel").waitFor();
  const search = page.getByRole("searchbox");
  await page.setViewportSize({ width: 1600, height: 900 });
  const tree = page.getByRole("complementary", { name: "Groups" });
  await tree.getByRole("button", { name: "Travel", exact: true }).click();
  await button("Collapse All groups").click();
  assert.equal(await tree.getByText("Travel").isVisible(), false);
  await button("Expand All groups").click();
  await button("All groups").click();
  await button("Close groups").click();
  assert.ok((await page.locator(".rows").boundingBox()).width > 1440);
  await button("Toggle groups").click();
  const marks = page.locator(".rows mark");
  await search.fill("HÔT tel VIS");
  await marks.filter({ hasText: "hotel" }).waitFor();
  assert.deepEqual(await marks.allTextContents(), ["hotel", "Vis"]);
  await search.fill("city hotel");
  await marks.filter({ hasText: "City" }).waitFor();
  assert.deepEqual(await marks.allTextContents(), ["City", "hotel"]);
  await search.clear();
  await marks.first().waitFor({ state: "detached" });
  await page.getByText("City hotel").click();
  await page.getByRole("heading", { name: "City hotel" }).waitFor();
  assert.equal(await page.locator('.row[aria-current="true"]').count(), 1);
  for (const width of [1440, 1024, 768, 390, 320]) {
    await page.setViewportSize({ width, height: 800 });
    await search.waitFor({ state: width >= 768 ? "visible" : "hidden" });
    await page.locator("article").waitFor();
    assert.ok(
      await page.evaluate(
        () => document.documentElement.scrollWidth <= innerWidth,
      ),
    );
  }
  await page.setViewportSize({ width: 390, height: 844 });
  await button("← All results").click();
  await page.getByRole("searchbox").fill("weekend");
  await button("Toggle groups").click();
  await tree.getByRole("button", { name: "Travel", exact: true }).click();
  assert.equal(await tree.isVisible(), false);
  assert.equal(await search.inputValue(), "weekend");
  await page.locator(".rows mark").filter({ hasText: "Weekend" }).waitFor();
  await page.getByText("City hotel").click();
  await button("← All results").click();
  assert.equal(await page.getByRole("searchbox").inputValue(), "weekend");
  await page.getByText("City hotel").click();
  await page
    .locator(".field")
    .filter({ hasText: "Password" })
    .getByText("Show")
    .click();
  await page.getByText("fixture-password").waitFor();
  await page
    .locator(".field")
    .filter({ hasText: "One-time code" })
    .getByText("Show")
    .click();
  await page.getByText(/^\d{6}$/).waitFor();
  const download = page.waitForEvent("download");
  await page.getByText("Download · receipt.txt").click();
  assert.equal(
    await readFile(await (await download).path(), "utf8"),
    "example",
  );
  await button("Lock").click();
  await page.locator("#site").waitFor();
  assert.equal(await page.getByText("fixture-password").count(), 0);
  await page.locator("#site").fill("fixture-site-password");
  await button("Log in with password").click();
  await page.locator("#master").waitFor();
  assert.ok(
    requests.every(
      ([url, body]) =>
        url.startsWith(process.argv[2] + "/") &&
        !/fixture-master|fixture-password/.test(body),
    ),
  );
  assert.deepEqual(errors, []);
} finally {
  await browser.close();
}
