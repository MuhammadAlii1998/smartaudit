import { expect, test, type Page, type Request } from "@playwright/test";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

/**
 * End-to-end flows of the web app. The analysis and contribution services are replaced by
 * Playwright routes that return real reports recorded by the golden run
 * (benchmarks/golden/reports), and the chat model by a scripted engine (E2E builds only).
 */
const HERE = dirname(fileURLToPath(import.meta.url));
const GOLDEN = resolve(HERE, "../../../benchmarks/golden/reports");
const before = JSON.parse(readFileSync(`${GOLDEN}/slither_lab__Reentrancy.sol.json`, "utf8"));
const after = JSON.parse(readFileSync(`${GOLDEN}/slither_lab__FixedVault.sol.json`, "utf8"));
const CANARY = "CANARY_e2e_7731";
const CONTRACT = readFileSync(resolve(HERE, "../../../benchmarks/contracts/slither_lab/Reentrancy.sol"), "utf8").replace(
  "contract ReentrancyVault",
  `// ${CANARY}\ncontract ReentrancyVault`,
);
const FIXED = CONTRACT.replace(
  /\(bool ok, \) = msg\.sender\.call\{value: amount\}\(""\);\n\s*require\(ok, "transfer failed"\);\n\s*balances\[msg\.sender\] = 0;/,
  'balances[msg.sender] = 0;\n        (bool ok, ) = msg.sender.call{value: amount}("");\n        require(ok, "transfer failed");',
);

interface Seen {
  hosts: Set<string>;
  bodies: { method: string; url: string; body: string }[];
}

async function mockServices(page: Page, opts: { contribStatus?: number; progressive?: boolean } = {}): Promise<Seen> {
  const seen: Seen = { hosts: new Set(), bodies: [] };
  page.on("request", (r: Request) => {
    const u = new URL(r.url());
    if (u.hostname !== "localhost") seen.hosts.add(u.hostname);
    if (r.method() !== "GET") seen.bodies.push({ method: r.method(), url: r.url(), body: r.postData() ?? "" });
  });
  let audits = 0;
  const reports: Record<string, unknown> = {};
  const polls: Record<string, number> = {};
  await page.route("http://api.test/api/info", (r) => r.fulfill({ json: { mode: "web", privacy_notice: "Your contract is sent to the SmartAudit server only to run the tools. No network, deleted after the run, no contract text in logs." } }));
  await page.route("http://api.test/api/audits", async (r) => {
    const body = r.request().postDataJSON();
    const id = `job${++audits}`;
    const content: string = body.files[0].content;
    reports[id] = content.includes("balances[msg.sender] = 0;\n        (bool ok") ? after : before;
    await r.fulfill({ status: 202, json: { id, status: "queued", position: 1, tools: {}, report: null, error: null } });
  });
  await page.route(/http:\/\/api\.test\/api\/audits\/job\d+$/, async (r) => {
    if (r.request().method() === "DELETE") return r.fulfill({ status: 204, body: "" });
    const id = r.request().url().split("/").pop()!;
    const rep = reports[id] as { tools: Record<string, unknown>; merged: { tools: string[] }[] };
    polls[id] = (polls[id] ?? 0) + 1;
    if (opts.progressive && polls[id] <= 3) {
      // Slither has finished; Mythril and Echidna are still running.
      const tools = { slither: rep.tools.slither, mythril: { tool: "mythril", status: "running", duration_s: 0, command: [], raw_output: "", message: "", findings: [] } };
      const merged = rep.merged.filter((m) => m.tools.includes("slither")).map((m) => ({ ...m, tools: ["slither"] }));
      return r.fulfill({ json: { id, status: "running", position: 0, tools, merged, report: null, error: null } });
    }
    await r.fulfill({ json: { id, status: "done", position: 0, tools: rep.tools, merged: [], report: rep, error: null } });
  });
  await page.route("http://api.test/api/compile", (r) =>
    r.fulfill({ json: { ok: true, solc_version: "0.8.39", errors: [], warnings: [], contracts: ["Reentrancy.sol:ReentrancyVault"], deployable: [] } }),
  );
  await page.route("http://contrib.test/v1/contributions", (r) =>
    r.fulfill({ status: opts.contribStatus ?? 201, json: { package_id: r.request().postDataJSON().package.package_id, withdraw_token: "tok", status: "pending" } }),
  );
  await page.route(/http:\/\/contrib\.test\/v1\/contributions\/.+/, (r) => r.fulfill({ status: 204, body: "" }));
  return seen;
}

const REVIEW_REPLY = [
  "ISSUE | reentrancy | ReentrancyVault.withdraw | 17 | high | Sends ETH before clearing the balance, so a contract can re-enter withdraw.",
  "ISSUE | access_control | ReentrancyVault.sweep | - | medium | Invented by the model: there is no sweep function.",
].join("\n");

async function injectEngine(page: Page, replies: string[], review = REVIEW_REPLY) {
  await page.addInitScript(([rs, rv]: [string[], string]) => {
    const queue = [...rs];
    (window as unknown as Record<string, unknown>).__SMARTAUDIT_TEST_ENGINE__ = {
      id: "scripted",
      label: "Scripted test model",
      external: false,
      contractBudget: 40000,
      load: async () => undefined,
      // AI review requests get their own answer, so they never consume the chat script.
      complete: async (m: { content: string }[]) => (m[0]?.content.includes("ISSUE | <class>") ? rv : (queue.shift() ?? "Nothing more to add [F1].")),
    };
  }, [replies, review] as [string[], string]);
}

async function runAudit(page: Page) {
  await page.goto("/");
  await expect(page.getByTestId("privacy-notice")).toContainText("no contract text in logs");
  await fillAndRun(page);
}

async function fillAndRun(page: Page) {
  await page.getByLabel("File name for the pasted contract").fill("Reentrancy.sol");
  await page.locator("#paste").fill(CONTRACT);
  await page.getByRole("button", { name: "Run audit" }).click();
  await expect(page.getByTestId("merged-report")).toBeVisible();
}

test("audit shows three tool tabs and a ranked merged report", async ({ page }) => {
  await mockServices(page);
  await injectEngine(page, []);
  await runAudit(page);
  const report = page.getByTestId("merged-report");
  await expect(report.locator("tbody tr").first()).toContainText("Reentrancy");
  await expect(report.locator("tbody tr").first()).toContainText("withdraw");
  for (const tool of ["Slither", "Mythril", "Echidna"]) {
    await page.getByRole("tab", { name: new RegExp(tool) }).click();
    await expect(page.getByTestId(`tool-${tool.toLowerCase()}`)).toContainText("Finished");
  }
  await expect(page.getByTestId("tool-echidna")).toContainText("echidna_reentrancy_ReentrancyVault");
  // keyboard navigation between tabs
  await page.getByRole("tab", { name: /Echidna/ }).focus();
  await page.keyboard.press("ArrowRight");
  await expect(page.getByRole("tab", { name: /AI review/ })).toHaveAttribute("aria-selected", "true");
});

test("quick audit is the default; full audit is one click away", async ({ page }) => {
  const seen = await mockServices(page);
  await injectEngine(page, []);
  await runAudit(page);
  await page.getByRole("button", { name: "New audit" }).click();
  await page.getByLabel(/Full audit/).check();
  await fillAndRun(page);
  const depths = seen.bodies.filter((b) => b.url === "http://api.test/api/audits").map((b) => JSON.parse(b.body).depth);
  expect(depths).toEqual(["quick", "full"]);
});

test("the ranking shows Slither's findings while Mythril and Echidna still run", async ({ page }) => {
  await mockServices(page, { progressive: true });
  await injectEngine(page, []);
  await runAudit(page);
  await expect(page.getByTestId("provisional")).toContainText("Mythril and Echidna are still running");
  await expect(page.getByTestId("merged-report").locator("tbody tr").first()).toContainText("Reentrancy");
  await expect(page.getByTestId("provisional")).toHaveCount(0, { timeout: 10_000 });
  await expect(page.getByTestId("merged-report").locator("tbody tr").first()).toContainText("echidna, mythril, slither");
});

test("the AI review is labelled unverified and only tool-backed items count as confirmed", async ({ page }) => {
  await mockServices(page);
  await injectEngine(page, []);
  await runAudit(page);
  await page.getByRole("tab", { name: /AI review/ }).click();
  const tab = page.getByTestId("ai-review");
  await expect(tab).toContainText("Load the model");
  await page.getByRole("button", { name: "Load the model" }).click();
  await expect(tab).toContainText("AI opinion, not verified");
  const items = tab.getByTestId("ai-issue");
  await expect(items).toHaveCount(2);
  await expect(items.first()).toContainText(/Confirmed by .*Slither/);
  await expect(items.nth(1)).toContainText("Location not found in the code");
  await page.getByRole("tab", { name: "Merged report" }).click();
  await expect(page.getByTestId("merged-report").locator("tbody tr").first()).toContainText("AI review agrees");
});

test("auditing the same files again reuses the result", async ({ page }) => {
  const seen = await mockServices(page);
  await injectEngine(page, []);
  await runAudit(page);
  await page.getByRole("button", { name: "New audit" }).click();
  await fillAndRun(page);
  await expect(page.getByText("result reused")).toBeVisible();
  expect(seen.bodies.filter((b) => b.url === "http://api.test/api/audits")).toHaveLength(1);
  await page.getByRole("button", { name: "Run again" }).click();
  await expect(page.getByText("result reused")).toHaveCount(0);
  await expect(page.getByTestId("merged-report")).toBeVisible();
  expect(seen.bodies.filter((b) => b.url === "http://api.test/api/audits")).toHaveLength(2);
});

test("chat explains with citations, proposes a fix, and the re-run is compared", async ({ page }) => {
  await mockServices(page);
  await injectEngine(page, [
    '```tool\n{"name": "normalize", "args": {}}\n```',
    "withdraw sends ETH before it clears the balance, so a contract can re-enter and withdraw again [F1] [T:slither].",
    "```tool\n" + JSON.stringify({ name: "propose_fix", args: { path: "Reentrancy.sol", content: FIXED, fixes: ["F1"] } }) + "\n```",
    "I moved the balance update before the external call (checks-effects-interactions) [F1] [KB-RE-01].",
  ]);
  await runAudit(page);
  await page.getByRole("button", { name: "Load the model" }).click();
  const input = page.getByLabel("Message");
  await input.fill("What is wrong?");
  await page.getByRole("button", { name: "Send" }).click();
  await expect(page.locator(".msg.assistant").first()).toContainText("re-enter");
  await expect(page.locator(".msg.assistant").first().locator(".warn")).toHaveCount(0);

  await input.fill("Fix F1");
  await page.getByRole("button", { name: "Send" }).click();
  await expect(page.locator(".msg.note")).toContainText("compiles");
  await page.getByRole("tab", { name: "Fix and compare" }).click();
  await expect(page.getByTestId("diff-view")).toContainText("balances[msg.sender] = 0;");
  await page.getByRole("button", { name: /Re-run the three tools/ }).click();
  const cmp = page.getByTestId("comparison");
  await expect(cmp).toContainText("Fixed (");
  await expect(cmp.locator("section").first()).toContainText("Reentrancy");
});

test("an answer without citations is marked unverified", async ({ page }) => {
  await mockServices(page);
  await injectEngine(page, ["This contract is also exposed to flash-loan oracle manipulation in every function, which is critical."]);
  await runAudit(page);
  await page.getByRole("button", { name: "Load the model" }).click();
  await page.getByLabel("Message").fill("Anything else?");
  await page.getByRole("button", { name: "Send" }).click();
  await expect(page.locator(".msg.assistant .warn")).toContainText("unverified");
});

test("sharing is off by default and the package carries no contract text", async ({ page }) => {
  const seen = await mockServices(page);
  await injectEngine(page, []);
  await runAudit(page);
  const panel = page.getByTestId("consent-panel");
  await expect(page.getByTestId("consent-toggle")).not.toBeChecked();
  await expect(panel.getByTestId("package-preview")).toHaveCount(0);
  await page.getByTestId("consent-toggle").check();
  const preview = await panel.getByTestId("package-preview").textContent();
  expect(preview).toContain('"vuln_class": "reentrancy"');
  for (const leak of [CANARY, "ReentrancyVault", "withdraw", "msg.sender", ".sol"]) expect(preview).not.toContain(leak);
  await page.getByTestId("consent-send").click();
  await expect(panel).toContainText("withdraw this contribution until it enters a training run");
  await panel.getByRole("button", { name: "Withdraw this contribution" }).click();
  await expect(panel).toContainText("Withdrawn");
  const contrib = seen.bodies.filter((b) => b.method === "POST" && b.url.startsWith("http://contrib.test"));
  expect(contrib.length).toBe(1);
  expect(contrib[0].body).not.toContain(CANARY);
  expect(contrib[0].body).not.toContain("ReentrancyVault");
});

test("the contract goes only to the analysis service, and chat text goes nowhere", async ({ page }) => {
  const seen = await mockServices(page);
  await injectEngine(page, [`Reentrancy in withdraw [F1]. Secret chat marker ${CANARY}-chat.`]);
  await runAudit(page);
  await page.getByRole("button", { name: "Load the model" }).click();
  await page.getByLabel("Message").fill(`My question mentions ${CANARY}-question`);
  await page.getByRole("button", { name: "Send" }).click();
  await expect(page.locator(".msg.assistant")).toContainText("Secret chat marker");
  expect([...seen.hosts].sort()).toEqual(["api.test"]);
  for (const b of seen.bodies) {
    expect(b.body).not.toContain(`${CANARY}-question`);
    expect(b.body).not.toContain(`${CANARY}-chat`);
    if (b.body.includes(CANARY)) expect(b.url).toMatch(/^http:\/\/api\.test\/api\/(audits|compile)$/);
  }
});

test("without WebGPU the chat explains why and the audit still works", async ({ page }) => {
  await mockServices(page);
  await page.addInitScript(() => Object.defineProperty(navigator, "gpu", { value: undefined, configurable: true }));
  await runAudit(page);
  await expect(page.locator(".chat")).toContainText("no WebGPU");
});

test("download page links straight to every installer of the latest release", async ({ page }) => {
  await mockServices(page);
  await page.goto("/#/download");
  const direct = /\/releases\/latest\/download\/SmartAudit-[A-Za-z0-9_-]+\.(dmg|exe|msi|AppImage|deb|rpm)$/;
  for (const id of ["mac-arm", "mac-intel", "windows", "windows-msi", "linux", "linux-deb", "linux-rpm"]) {
    await expect(page.getByTestId(`download-${id}`)).toHaveAttribute("href", direct);
  }
});

for (const [os, ua, platform, file] of [
  ["Windows", "Mozilla/5.0 (Windows NT 10.0; Win64; x64)", "Windows", "SmartAudit-Windows-x64-setup.exe"],
  ["Apple Silicon Mac", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)", "macOS", "SmartAudit-macOS-AppleSilicon.dmg"],
  ["Linux", "Mozilla/5.0 (X11; Linux x86_64)", "Linux", "SmartAudit-Linux-x86_64.AppImage"],
] as const) {
  test(`download page offers the ${os} installer first`, async ({ page }) => {
    await page.addInitScript(
      ([ua, platform]) => {
        Object.defineProperty(navigator, "userAgent", { value: ua, configurable: true });
        Object.defineProperty(navigator, "userAgentData", {
          value: { platform, getHighEntropyValues: async () => ({ architecture: "arm" }) },
          configurable: true,
        });
      },
      [ua, platform],
    );
    await mockServices(page);
    await page.goto("/#/download");
    await expect(page.getByTestId("download-primary")).toHaveAttribute("href", new RegExp(`/releases/latest/download/${file}$`));
  });
}
