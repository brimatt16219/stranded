// Scans every page of the built docs site with axe, against WCAG 2.2 AA, at
// phone and desktop width, in light and dark. It also fails if a page scrolls
// sideways on a phone, or if the keyboard cannot reach the content.
//
//   node tools/a11y/scan.js docs/_site
import { createServer } from "node:http";
import { readFile, readdir } from "node:fs/promises";
import { extname, join, normalize } from "node:path";
import { AxeBuilder } from "@axe-core/playwright";
import { chromium } from "playwright";

const root = process.argv[2] ?? "docs/_site";
const types = { ".html": "text/html", ".css": "text/css", ".js": "text/javascript", ".svg": "image/svg+xml" };
const server = createServer(async (request, response) => {
  let name = normalize(decodeURIComponent(new URL(request.url, "http://localhost").pathname));
  if (/[\\/]$/.test(name)) name = join(name, "index.html");
  try {
    const data = await readFile(join(root, name));
    response.writeHead(200, { "Content-Type": types[extname(name)] ?? "application/octet-stream" });
    response.end(data);
  } catch {
    response.writeHead(404).end();
  }
});
await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
const base = `http://127.0.0.1:${server.address().port}/`;

const pages = (await readdir(root, { recursive: true }))
  .map((name) => name.replaceAll("\\", "/"))
  .filter((name) => name.endsWith("index.html"))
  .sort();
const views = [
  { name: "phone, light", viewport: { width: 320, height: 640 }, colorScheme: "light" },
  { name: "phone, dark", viewport: { width: 320, height: 640 }, colorScheme: "dark" },
  { name: "desktop, light", viewport: { width: 1280, height: 900 }, colorScheme: "light" },
  { name: "desktop, dark", viewport: { width: 1280, height: 900 }, colorScheme: "dark" },
];

// SSC_CHANNEL uses an installed browser, such as chrome or msedge.
const browser = await chromium.launch({ channel: process.env.SSC_CHANNEL || undefined });
const problems = [];
let scans = 0;
for (const { name: view, ...options } of views) {
  const context = await browser.newContext({ ...options, reducedMotion: "reduce" });
  const page = await context.newPage();
  page.on("pageerror", (error) => problems.push(`${page.url()} (${view}): script error: ${error.message}`));
  page.on("response", (r) => r.ok() || problems.push(`${page.url()} (${view}): ${r.url()} answered ${r.status()}`));
  const scan = async (path, state = "") => {
    scans++;
    const result = await new AxeBuilder({ page })
      .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa", "best-practice"])
      .analyze();
    for (const v of result.violations) {
      for (const node of v.nodes) problems.push(`${path}${state} (${view}): ${v.id}: ${v.help}: ${node.target.join(" ")}`);
    }
  };
  for (const path of pages) {
    await page.goto(base + path);
    await scan(path);
    const extra = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
    if (extra > 0) problems.push(`${path} (${view}): the page is ${extra}px too wide`);
    await page.keyboard.press("Tab");
    await page.keyboard.press("Enter");
    const reached = await page.evaluate(() => document.activeElement?.id);
    if (reached !== "main") problems.push(`${path} (${view}): the skip link leads to ${reached || "nothing"}`);
    if (path === "index.html") {
      await page.getByRole("button", { name: "Outage in us-east-1" }).click();
      if (await page.locator(".dark").first().isVisible()) problems.push(`${path} (${view}): the outage switch does nothing`);
      await scan(path, " with the outage off");
    }
    if (path === "kb/index.html") {
      await page.getByRole("searchbox").fill("route53 nothing-matches-this");
      if (await page.locator("tbody tr:visible").count()) problems.push(`${path} (${view}): the filter does nothing`);
      await page.getByRole("searchbox").fill("us-west-2");
      await scan(path, " with a filter");
    }
  }
  await context.close();
}
await browser.close();
server.close();
if (problems.length > 0) {
  console.error([...new Set(problems)].join("\n"));
  process.exit(1);
}
console.log(`${pages.length} pages, ${scans} scans, no problems`);
