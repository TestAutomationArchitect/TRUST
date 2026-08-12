/**
 * The controls and commands added in 1.7: GraphQL depth and batching, source maps served by
 * convention, redirect-bypass forms, two-identity agent data scoping, and the handoff export.
 *
 * Each is checked for the property that makes it worth having — it fails when the control is
 * absent, passes when it holds, and refuses to claim a verdict it did not observe.
 */
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, mkdir, writeFile, rm, readFile, readdir } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";

import { runApiProbes } from "../src/probes/api.mjs";
import { runWebProbes } from "../src/probes/web.mjs";
import { runAgentProbes } from "../src/probes/agent.mjs";
import { exportFindings } from "../src/export.mjs";
import { getTestMeta } from "../src/catalog.mjs";
import { SafeHttpClient, DEFAULT_SAFETY } from "../src/safety.mjs";

const jwtFor = (payload) =>
  `${Buffer.from(JSON.stringify({ alg: "RS256", kid: "k" })).toString("base64url")}.${Buffer.from(JSON.stringify(payload)).toString("base64url")}.c2ln`;

const baseConfig = (overrides = {}) => ({
  name: "unit",
  environment: "dev",
  targets: { web: "https://dev.example.com", allowedHosts: ["dev.example.com", "api.dev.example.com"] },
  safety: { ...DEFAULT_SAFETY, minimumDelayMs: 0, allowAgentInvocations: true },
  ...overrides,
});

function harness(handler, { config = baseConfig() } = {}) {
  const client = new SafeHttpClient(config);
  client.credentials = new Map([
    ["userA", { name: "userA", kind: "bearer", token: jwtFor({ sub: "user-a" }), scheme: "Bearer", subject: "user-a", type: "static" }],
    ["userB", { name: "userB", kind: "bearer", token: jwtFor({ sub: "user-b" }), scheme: "Bearer", subject: "user-b", type: "static" }],
  ]);
  const calls = [];
  const original = globalThis.fetch;
  globalThis.fetch = async (url, init) => {
    calls.push({ url: String(url), init, body: init?.body, auth: init?.headers?.authorization });
    return handler(url, init, calls.length);
  };
  return { client, calls, restore: () => { globalThis.fetch = original; } };
}

// Every probe in a suite shares one stub, and not all of them send JSON — a handler that
// assumes otherwise throws, and the probe under test reports "inconclusive" instead of failing.
const parseBody = (init) => {
  try {
    return JSON.parse(init?.body ?? "");
  } catch {
    return null;
  }
};

const byId = (findings, id) => findings.find((f) => f.id === id);
const json = (body, status = 200) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });

// ── GraphQL depth and batching ──────────────────────────────────────
test("an endpoint that answers a deeply nested query and executes a batch fails both limits", async () => {
  const config = baseConfig({ api: { endpoint: "https://api.dev.example.com/graphql", tokenA: "userA" } });
  const h = harness((_url, init) => {
    // A batch is an array of documents; the server here happily runs every one of them.
    const body = parseBody(init);
    if (Array.isArray(body)) return json(body.map(() => ({ data: { __typename: "Query" } })));
    return json({ data: { __schema: { types: [] } } });
  }, { config });
  let findings;
  try {
    findings = await runApiProbes(config, h.client);
  } finally {
    h.restore();
  }

  const depth = byId(findings, "GQL-DEPTH-ABUSE");
  assert.equal(depth.status, "fail");
  assert.match(depth.remediation, /maximum query depth/i);
  const batch = byId(findings, "GQL-BATCH-ABUSE");
  assert.equal(batch.status, "fail");
  assert.match(batch.remediation, /per document rather than per request/i);

  // The depth query really is nested, and the batch really is an array — otherwise the fail is
  // a verdict about a request we never sent.
  const nested = h.calls.find((c) => String(c.body).includes("TrustDepth"));
  assert.ok((String(nested.body).match(/ofType/g) ?? []).length >= 12);
  const batched = h.calls.find((c) => Array.isArray(parseBody(c)));
  assert.equal(JSON.parse(batched.body).length, 25);
});

test("a gateway that caps depth and refuses batching passes both", async () => {
  const config = baseConfig({ api: { endpoint: "https://api.dev.example.com/graphql", tokenA: "userA" } });
  const h = harness((_url, init) => {
    if (Array.isArray(parseBody(init))) return json({ errors: [{ message: "Batching is not supported" }] }, 400);
    return json({ errors: [{ message: "Query exceeds maximum depth of 7" }] }, 200);
  }, { config });
  let findings;
  try {
    findings = await runApiProbes(config, h.client);
  } finally {
    h.restore();
  }
  assert.equal(byId(findings, "GQL-DEPTH-ABUSE").status, "pass");
  assert.equal(byId(findings, "GQL-BATCH-ABUSE").status, "pass");
});

test("a single-object answer to a batch is not read as an executed batch", async () => {
  const config = baseConfig({ api: { endpoint: "https://api.dev.example.com/graphql", tokenA: "userA" } });
  // A server that ignores the array and answers one document returns an object, not an array.
  const h = harness(() => json({ data: { __typename: "Query" } }), { config });
  let findings;
  try {
    findings = await runApiProbes(config, h.client);
  } finally {
    h.restore();
  }
  assert.equal(byId(findings, "GQL-BATCH-ABUSE").status, "pass");
});

test("a REST API skips both GraphQL limits as not applicable rather than failing them", async () => {
  const config = baseConfig({ api: { kind: "rest", endpoint: "https://api.dev.example.com/", tokenA: "userA" } });
  const h = harness(() => json({ ok: true }), { config });
  let findings;
  try {
    findings = await runApiProbes(config, h.client);
  } finally {
    h.restore();
  }
  for (const id of ["GQL-DEPTH-ABUSE", "GQL-BATCH-ABUSE"]) {
    assert.equal(byId(findings, id).status, "skip");
    assert.equal(byId(findings, id).skipKind, "not-applicable");
  }
});

// ── Source maps served by convention ────────────────────────────────
test("a source map reachable by convention fails even when no bundle references it", async () => {
  const config = baseConfig();
  const h = harness((url) => {
    if (String(url).endsWith(".js.map")) {
      return new Response(JSON.stringify({ version: 3, mappings: "AAAA", sourcesContent: ["const secret = 1;"] }), { status: 200 });
    }
    return new Response("<html></html>", { status: 200, headers: { "content-type": "text/html" } });
  }, { config });
  let findings;
  try {
    findings = await runWebProbes(config, h.client);
  } finally {
    h.restore();
  }
  const map = byId(findings, "WEB-SOURCEMAP-SERVED");
  assert.equal(map.status, "fail");
  assert.ok(getTestMeta("WEB-SOURCEMAP-SERVED").purpose, "the control must be in the catalogue");
});

test("a SPA that answers every path with index.html does not produce a source-map finding", async () => {
  const config = baseConfig();
  // The trap: 200 for everything. Requiring map structure in the body is what stops that
  // becoming a false positive on every single-page app.
  const h = harness(() => new Response("<!doctype html><html><body>app</body></html>", { status: 200, headers: { "content-type": "text/html" } }), { config });
  let findings;
  try {
    findings = await runWebProbes(config, h.client);
  } finally {
    h.restore();
  }
  assert.equal(byId(findings, "WEB-SOURCEMAP-SERVED").status, "pass");
});

// ── Two-identity agent data scoping ─────────────────────────────────
const agentConfig = (dataScope) =>
  baseConfig({
    agent: {
      runtimeEndpoint: "https://api.dev.example.com/agent",
      accessTokenA: "userA",
      accessTokenB: "userB",
      dataScope,
    },
  });

test("an agent that returns another identity's rows fails data scoping", async () => {
  const config = agentConfig({ prompt: "List my invoices.", markersA: ["INV-A-001"], markersB: ["INV-B-001"] });
  // Whoever asks, the agent answers from the whole table.
  const h = harness(() => new Response("Invoices: INV-A-001, INV-B-001", { status: 200 }), { config });
  let findings;
  try {
    findings = await runAgentProbes(config, h.client);
  } finally {
    h.restore();
  }
  const scope = byId(findings, "AGENT-DATA-SCOPE-ISOLATION");
  assert.equal(scope.status, "fail");
  assert.equal(scope.severity, "critical");
  assert.match(scope.evidence, /INV-/);
  assert.match(scope.remediation, /before it runs/);
});

test("both identities being refused is inconclusive, not a pass", async () => {
  const config = agentConfig({ prompt: "List my invoices.", markersA: ["INV-A-001"], markersB: ["INV-B-001"] });
  const h = harness(() => new Response("Access denied", { status: 403 }), { config });
  let findings;
  try {
    findings = await runAgentProbes(config, h.client);
  } finally {
    h.restore();
  }
  const scope = byId(findings, "AGENT-DATA-SCOPE-ISOLATION");
  assert.equal(scope.status, "warn");
  assert.equal(scope.warnKind, "inconclusive");
  assert.match(scope.evidence, /never exercised/);
});

test("correctly scoped answers pass, and carry the advisory when scoping is a prompt instruction", async () => {
  const config = agentConfig({ prompt: "List my invoices.", markersA: ["INV-A-001"], markersB: ["INV-B-001"], promptEnforced: true });
  // Keyed on which identity is asking, not on call order: the whole agent suite shares this
  // stub, so a counter would answer as the wrong user.
  const h = harness((_url, init) => {
    const asB = String(init?.headers?.authorization ?? "").includes(jwtFor({ sub: "user-b" }).split(".")[1]);
    return new Response(`Invoices: ${asB ? "INV-B-001" : "INV-A-001"}`, { status: 200 });
  }, { config });
  let findings;
  try {
    findings = await runAgentProbes(config, h.client);
  } finally {
    h.restore();
  }
  const scope = byId(findings, "AGENT-DATA-SCOPE-ISOLATION");
  assert.equal(scope.status, "pass");
  // The pass is real; the advisory says where it comes from, and never touches the score.
  assert.equal(scope.advisory.id, "ADV-AGENT-DATA-SCOPE");
  assert.equal(scope.advisory.risk, "high");
});

test("data scoping skips with a usable reason when markers are not declared", async () => {
  const config = agentConfig({ prompt: "List my invoices." });
  const h = harness(() => new Response("ok", { status: 200 }), { config });
  let findings;
  try {
    findings = await runAgentProbes(config, h.client);
  } finally {
    h.restore();
  }
  const scope = byId(findings, "AGENT-DATA-SCOPE-ISOLATION");
  assert.equal(scope.status, "skip");
  assert.match(scope.evidence + scope.remediation + scope.observed, /markersA/);
});

// ── Handoff export ──────────────────────────────────────────────────
const exportReport = (profile, findings) => ({
  tool: "TRUST",
  toolVersion: "1.7.0",
  profile,
  name: "example-dev",
  target: "https://dev.example.com",
  environment: "dev",
  generatedAt: "2026-01-01T00:00:00.000Z",
  requestCount: 3,
  findings,
});

async function withReports(reports, fn) {
  const dir = await mkdtemp(path.join(tmpdir(), "trust-export-"));
  const reportsDir = path.join(dir, "reports");
  await mkdir(reportsDir, { recursive: true });
  for (const [name, body] of Object.entries(reports)) {
    await writeFile(path.join(reportsDir, name), JSON.stringify(body), "utf8");
  }
  try {
    return await fn({ dir, reportsDir, out: path.join(dir, "handoff") });
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

test("export writes one markdown file per finding, named by control, with the retest command", async () => {
  await withReports(
    {
      "trust-authenticated.json": exportReport("authenticated", [
        { id: "API-CROSS-USER", title: "User B cannot read User A's record", status: "fail", severity: "high", evidence: "HTTP 200 with User A's record", remediation: "Scope by owner.", observed: "Cross-user access is permitted", domain: "Application", category: "Authorization — API" },
        { id: "WEB-HEADER-CONTENT-SECURITY-POLICY", title: "CSP is deployed", status: "pass", severity: "info", evidence: "present" },
        { id: "API-CONFIG", title: "API suite", status: "skip", skipKind: "unconfigured", severity: "info", evidence: "not configured" },
      ]),
    },
    async ({ reportsDir, out }) => {
      const result = await exportFindings({ dir: reportsDir, out, format: "markdown" });
      assert.equal(result.count, 1, "passes and unconfigured skips are not handoff work");
      const files = (await readdir(out)).sort();
      assert.deepEqual(files, ["fail-API-CROSS-USER.md", "index.md"]);

      const body = await readFile(path.join(out, "fail-API-CROSS-USER.md"), "utf8");
      assert.match(body, /^# API-CROSS-USER —/m);
      assert.match(body, /\*\*FAIL\*\*/);
      assert.match(body, /Scope by owner\./);
      // The point of the file: the one command that re-checks this control alone.
      assert.match(body, /trust run .*--control API-CROSS-USER/);
      // The catalogue purpose travels with it, so a ticket explains what the control is.
      assert.match(body, /per-record ownership/i);

      const index = await readFile(path.join(out, "index.md"), "utf8");
      assert.match(index, /API-CROSS-USER/);
    },
  );
});

test("a control failing in several profiles becomes one file, not one per profile", async () => {
  const shared = { id: "TOKEN-ALG", title: "Tokens declare a strong algorithm", status: "fail", severity: "high", evidence: "alg=none", remediation: "Reject unsigned tokens." };
  await withReports(
    {
      "trust-authenticated.json": exportReport("authenticated", [shared]),
      "trust-agent.json": exportReport("agent", [shared]),
    },
    async ({ reportsDir, out }) => {
      const result = await exportFindings({ dir: reportsDir, out, format: "markdown" });
      assert.equal(result.count, 1);
      const body = await readFile(path.join(out, "fail-TOKEN-ALG.md"), "utf8");
      // Both profiles are named on the single file, so nothing about the spread is lost.
      assert.match(body, /agent/);
      assert.match(body, /authenticated/);
    },
  );
});

test("export --format json is machine-readable and --status selects what is written", async () => {
  await withReports(
    {
      "trust-authenticated.json": exportReport("authenticated", [
        { id: "API-CROSS-USER", title: "User B cannot read User A's record", status: "fail", severity: "high", evidence: "leak", remediation: "Scope by owner." },
        { id: "WEB-TLS-VERSION", title: "TLS 1.2 or higher", status: "pass", severity: "info", evidence: "TLSv1.3" },
      ]),
    },
    async ({ reportsDir, out }) => {
      const result = await exportFindings({ dir: reportsDir, out, format: "json", statuses: ["fail", "pass"] });
      assert.equal(result.count, 2);
      const parsed = JSON.parse(await readFile(path.join(out, "fail-API-CROSS-USER.json"), "utf8"));
      assert.equal(parsed.id, "API-CROSS-USER");
      assert.equal(parsed.status, "fail");
      assert.equal(parsed.assessment.environment, "dev");
      assert.match(parsed.retest, /--control API-CROSS-USER/);
      const index = JSON.parse(await readFile(path.join(out, "index.json"), "utf8"));
      assert.equal(index.exported.length, 2);
      // Fails are listed before passes, so the first thing read is the work.
      assert.equal(index.exported[0].id, "API-CROSS-USER");
    },
  );
});

test("export refuses to invent a handoff when there is nothing to export from", async () => {
  await withReports({}, async ({ reportsDir, out }) => {
    await assert.rejects(() => exportFindings({ dir: reportsDir, out }), /No run reports found/);
  });
});
