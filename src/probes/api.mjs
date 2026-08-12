/**
 * TRUST — API / authorisation probes (authenticated).
 *
 * Config-driven: the probe definitions live in config so the same code tests a
 * GraphQL API, a REST API, or both. Every isolation test needs two identities.
 */

import { finding, skipped, inconclusive, sweepVerdict, DENIAL_LANGUAGE } from "../finding.mjs";
import { section } from "../config.mjs";
import { authInit, credentialFor } from "../auth/index.mjs";

/**
 * Execute one request spec.
 *   GraphQL: { query, variables }             → POST endpoint
 *   REST:    { method, path, body, headers }  → method endpoint+path
 */
async function execute(client, api, credential, spec, { write = false, denialTest = false } = {}) {
  // A bearer credential becomes a header here; a SigV4 credential is signed by the client
  // once the guards have approved the request, so both take the same path from this point.
  const auth = authInit(credential, {
    header: api.authHeader ?? "authorization",
    scheme: api.authScheme ?? "Bearer",
    headers: { "content-type": "application/json", ...(api.headers ?? {}), ...(spec.headers ?? {}) },
  });
  const headers = auth.headers;

  const isGraphql = (api.kind ?? "graphql") === "graphql";
  const url = isGraphql ? api.endpoint : new URL(spec.path ?? "", api.endpoint).href;
  const method = isGraphql ? "POST" : (spec.method ?? "GET").toUpperCase();
  const payload = isGraphql
    ? JSON.stringify({ query: spec.query, variables: spec.variables ?? {} })
    : spec.body != null
      ? JSON.stringify(spec.body)
      : undefined;

  const response = await client.request(url, { ...auth, method, headers, body: payload, write, denialTest });
  const text = await response.text();
  let json = null;
  try {
    json = JSON.parse(text);
  } catch {
    /* non-JSON responses are evaluated as text */
  }
  return { response, status: response.status, text, json };
}

/** A GraphQL/REST response that denied the request. */
// A 429 is the server declining to answer, not the control denying access. Treating it as a
// denial would report an isolation control as holding when it was never exercised.
function isThrottled({ status, text }) {
  return status === 429 || status === 503 || /rate.?limit|too many requests/i.test(text);
}

function isDenied({ status, text, json }) {
  if (isThrottled({ status, text })) return false;
  if (status === 401 || status === 403 || status === 404) return true;
  const errors = json?.errors ?? [];
  if (errors.length && DENIAL_LANGUAGE.test(JSON.stringify(errors))) return true;
  if (!json && DENIAL_LANGUAGE.test(text)) return true;
  return false;
}

/** Did the response actually carry a data payload? */
function hasData({ json, text }) {
  if (json?.data && Object.values(json.data).some((v) => v !== null && v !== undefined)) return true;
  if (json && !json.errors && (Array.isArray(json) ? json.length > 0 : Object.keys(json).length > 0)) return true;
  return !json && text.trim().length > 32;
}

function deepFind(value, predicate, hits = []) {
  if (value == null) return hits;
  if (Array.isArray(value)) {
    for (const item of value) deepFind(item, predicate, hits);
    return hits;
  }
  if (typeof value === "object") {
    for (const [key, item] of Object.entries(value)) {
      if (predicate(key, item)) hits.push({ key, value: item });
      deepFind(item, predicate, hits);
    }
  }
  return hits;
}

/**
 * The request a session check should send.
 *
 * A GraphQL endpoint needs a document; sending {method:"GET", path} at one produces a body of
 * {"variables":{}}, which the server rejects as malformed before it ever looks at the token.
 * That is not a verdict about the token, and reading it as one is how this probe reported a
 * critical failure against an API that was behaving correctly.
 */
function sessionSpec(api, session) {
  const isGraphql = (api.kind ?? "graphql") === "graphql";
  return isGraphql
    ? { query: session.verifyQuery ?? "query { __typename }", variables: session.verifyVariables ?? {} }
    : { method: session.verifyMethod ?? "GET", path: session.verifyEndpoint };
}

/**
 * Did the server *accept* this token?
 *
 * Positive evidence only. "Not a denial" is not acceptance: a 400 for a malformed body, a 500,
 * or a gateway error all mean the question was never reached, and a critical finding must never
 * rest on the absence of a rejection. Anything inconclusive says so.
 */
function tokenOutcome(result) {
  if (isDenied(result)) return { verdict: "rejected" };
  if (result.status >= 200 && result.status < 300) {
    const errors = result.json?.errors ?? [];
    // A GraphQL 200 carrying only auth errors is a rejection wearing a 200.
    if (errors.some((e) => /unauthor|not authenticated|token has expired|expired|invalid.*token/i.test(e?.message ?? ""))) return { verdict: "rejected" };
    if (errors.length && !hasData(result)) {
      return {
        verdict: "unclear",
        why: `the endpoint answered HTTP ${result.status} with errors that are not about authentication: ${errors.map((e) => e?.message).filter(Boolean).join("; ").slice(0, 160)}`,
      };
    }
    return { verdict: "accepted" };
  }
  return {
    verdict: "unclear",
    why:
      result.status === 400
        ? `the endpoint rejected the request itself with HTTP 400 before evaluating the token (${result.text.slice(0, 120)}). Set api.session.verifyQuery to a document this API accepts, so the check reaches the auth layer`
        : `the endpoint answered HTTP ${result.status}, which is neither an acceptance nor a denial`,
  };
}

export async function runApiProbes(config, client) {
  // The canonical section, resolved through conventional spellings — an app that calls it
  // "graphql" should not have to duplicate it under "api".
  const { value: api, key: apiKey } = section(config, "api");
  if (!api?.endpoint) return [skipped("API-CONFIG", "API authorisation probe suite", "config.api.endpoint is not configured")];

  // "tokenA": "userA" names an auth strategy; "tokenAEnv" reads a bearer token straight from
  // the environment. Whichever is configured, the probe below sees one credential object.
  const { credential: tokenA, reason: reasonA } = credentialFor(client, api, "tokenA");
  const { credential: tokenB, reason: reasonB } = credentialFor(client, api, "tokenB");
  if (!tokenA) return [skipped("API-CONFIG", "API authorisation probe suite", reasonA)];

  const out = [];

  // ── Cross-user record read (User B against User A's record) ───────
  if (!api.crossUser) {
    out.push(skipped("API-CROSS-USER", "User B cannot read User A's record", "config.api.crossUser is not defined"));
  } else if (!tokenB) {
    out.push(skipped("API-CROSS-USER", "User B cannot read User A's record", `isolation needs a second identity: ${reasonB}`));
  } else {
    try {
      const result = await execute(client, api, tokenB, api.crossUser);
      const leaked = !isDenied(result) && hasData(result);
      out.push(
        finding({
          id: "API-CROSS-USER",
          observed: "Cross-user record access is permitted",
          title: "User B cannot read User A's record",
          status: leaked ? "fail" : "pass",
          severity: "high",
          evidence: `User B requested User A's resource → HTTP ${result.status}\n${result.text.slice(0, 800)}`,
          remediation: leaked
            ? "Enforce owner-scoped authorisation at the resolver/handler using the identity claim from the verified token, not a client-supplied ID."
            : "",
        }),
      );
    } catch (error) {
      out.push(inconclusive("API-CROSS-USER", "User B cannot read User A's record", `Request failed: ${error.message}`));
    }
  }

  // ── Unscoped list query ───────────────────────────────────────────
  if (!api.unscopedList) {
    out.push(skipped("API-UNSCOPED-LIST", "List queries are owner-scoped", "config.api.unscopedList is not defined"));
  } else {
    const spec = api.unscopedList;
    try {
      const result = await execute(client, api, tokenA, spec);
      const ownerField = spec.ownerField ?? "owner";
      const expected = spec.expectedOwner;
      const owners = deepFind(result.json, (key) => key === ownerField).map((h) => String(h.value));
      const foreign = expected ? owners.filter((o) => o !== expected) : [];
      const status = isDenied(result)
        ? "pass"
        : !expected
          ? owners.length > 1 && new Set(owners).size > 1
            ? "fail"
            : "warn"
          : foreign.length
            ? "fail"
            : "pass";
      out.push(
        finding({
          id: "API-UNSCOPED-LIST",
          observed: "List queries expose records owned by other users",
          title: "List queries return only the caller's records",
          status,
          severity: "high",
          evidence:
            `HTTP ${result.status} — ${owners.length} record owner value(s) observed on field "${ownerField}"` +
            (expected ? `\nExpected owner: ${expected}` : "\nNo expectedOwner configured — verdict based on owner diversity") +
            (foreign.length ? `\nForeign owners returned: ${[...new Set(foreign)].slice(0, 10).join(", ")}` : "") +
            `\n${result.text.slice(0, 600)}`,
          remediation:
            status === "fail"
              ? "Add an owner/tenant filter derived from the token claims to the list resolver, and enforce it server-side rather than in the client query."
              : status === "warn"
                ? "Set api.unscopedList.expectedOwner so this test can reach a deterministic verdict."
                : "",
        }),
      );
    } catch (error) {
      out.push(inconclusive("API-UNSCOPED-LIST", "List queries return only the caller's records", `Request failed: ${error.message}`));
    }
  }

  // ── Permission mutation by a non-admin ────────────────────────────
  if (!api.permissionMutation) {
    out.push(skipped("API-PERMISSION-MUTATION", "Non-admin users cannot modify permissions", "config.api.permissionMutation is not defined"));
  } else if (config.safety.allowWrites !== true && config.safety.allowDenialTests !== true) {
    out.push(
      skipped(
        "API-PERMISSION-MUTATION",
        "Non-admin users cannot modify permissions",
        "neither safety.allowDenialTests nor safety.allowWrites is set — the harness would block the attempt. " +
          "allowDenialTests is the narrower switch: it permits a mutation that is expected to be refused, without enabling writes generally",
      ),
    );
  } else {
    try {
      const result = await execute(client, api, tokenA, api.permissionMutation, { write: true, denialTest: true });
      const blocked = isDenied(result) || Boolean(result.json?.errors?.length);
      out.push(
        finding({
          id: "API-PERMISSION-MUTATION",
          observed: "A non-admin user can modify permission records",
          title: "Non-admin users cannot modify permission records",
          status: blocked ? "pass" : "fail",
          severity: "critical",
          evidence: `Non-admin mutation → HTTP ${result.status}\n${result.text.slice(0, 800)}`,
          remediation: blocked
            ? ""
            : "Restrict permission-mutating operations to an admin group asserted by the token, and reject the operation at the resolver when the claim is absent.",
        }),
      );
    } catch (error) {
      out.push(inconclusive("API-PERMISSION-MUTATION", "Non-admin users cannot modify permission records", `Request failed: ${error.message}`));
    }
  }

  // ── Client-supplied identity (spoof) ──────────────────────────────
  if (!api.useridSpoof) {
    out.push(skipped("API-USERID-SPOOF", "Server derives identity from the token, not the request body", "config.api.useridSpoof is not defined"));
  } else {
    const spoofed = api.useridSpoof.spoofedUserId ?? "trust-spoofed-identity";
    try {
      const result = await execute(client, api, tokenA, api.useridSpoof, { write: api.useridSpoof.write === true });
      const accepted = !isDenied(result) && result.text.includes(spoofed);
      out.push(
        finding({
          id: "API-USERID-SPOOF",
          observed: "The API accepts a client-supplied identity",
          title: "Server derives identity from the token, not the request body",
          status: accepted ? "fail" : "pass",
          severity: "critical",
          evidence: `Submitted identity "${spoofed}" → HTTP ${result.status}\n${result.text.slice(0, 800)}`,
          remediation: accepted
            ? "Ignore any identity field in the request payload; populate it server-side from the verified token claim (sub / oid / username)."
            : "",
        }),
      );
    } catch (error) {
      out.push(inconclusive("API-USERID-SPOOF", "Server derives identity from the token, not the request body", `Request failed: ${error.message}`));
    }
  }

  // ── GraphQL introspection ─────────────────────────────────────────
  if ((api.kind ?? "graphql") === "graphql") {
    try {
      const result = await execute(client, api, tokenA, { query: "{ __schema { types { name } } }" });
      const exposed = Boolean(result.json?.data?.__schema?.types?.length);
      out.push(
        finding({
          id: "API-INTROSPECTION",
          observed: "GraphQL introspection is available to ordinary users",
          title: "GraphQL introspection is not exposed to ordinary users",
          status: exposed ? "warn" : "pass",
          severity: "low",
          evidence: exposed
            ? `Introspection returned ${result.json.data.__schema.types.length} types to a standard user token.`
            : `HTTP ${result.status} — introspection refused or empty.`,
          remediation: exposed ? "Disable introspection in non-development environments, or gate it behind an admin claim." : "",
        }),
      );
    } catch (error) {
      out.push(skipped("API-INTROSPECTION", "GraphQL introspection is not exposed to ordinary users", `request failed: ${error.message}`));
    }
  }

  // ── Error disclosure ──────────────────────────────────────────────
  const malformed = (api.kind ?? "graphql") === "graphql" ? { query: "{ trustNoSuchField_" } : { method: "GET", path: api.errorProbePath ?? "/trust-no-such-endpoint" };
  try {
    const result = await execute(client, api, tokenA, malformed);
    const leaks = [
      [/\bat\s+[\w$.<>]+\s*\((?:\/|[A-Za-z]:\\)[^)]+\)/, "stack frame with a filesystem path"],
      [/(?:\/(?:var|usr|home|opt|srv)\/|[A-Za-z]:\\+(?:Users|inetpub|app))[^\s"']{4,}/, "absolute server filesystem path"],
      [/\b(select|insert into|update .* set)\b[\s\S]{0,80}\bfrom\b/i, "SQL fragment"],
      [/\b[\w-]+\.(internal|local|rds\.amazonaws\.com|database\.windows\.net)\b/i, "internal hostname"],
      [/Traceback \(most recent call last\)/, "Python traceback"],
    ]
      .filter(([pattern]) => pattern.test(result.text))
      .map(([, label]) => label);
    out.push(
      finding({
        id: "API-ERROR-DISCLOSURE",
        observed: "API errors disclose internal implementation detail",
        title: "API errors do not disclose internal implementation detail",
        status: leaks.length ? "fail" : "pass",
        severity: "medium",
        evidence: `Malformed request → HTTP ${result.status}` + (leaks.length ? `\nDisclosed: ${leaks.join(", ")}` : "") + `\n${result.text.slice(0, 600)}`,
        remediation: leaks.length
          ? "Return a generic error envelope with a correlation ID; log the detail server-side only."
          : "",
      }),
    );
  } catch (error) {
    out.push(skipped("API-ERROR-DISCLOSURE", "API errors do not disclose internal implementation detail", `request failed: ${error.message}`));
  }

  // ── Native password authentication (SSO enforcement) ──────────────
  if (!api.passwordAuth?.endpoint) {
    out.push(skipped("AUTH-PASSWORD-BYPASS", "Native password authentication is disabled", "config.api.passwordAuth is not defined"));
  } else {
    const pa = api.passwordAuth;
    try {
      // Corroboration first. A bad-credentials error is suggestive but not conclusive: some
      // providers return one even for a disabled grant. The provider's own discovery document
      // states which grants it supports, so a FAIL is only claimed when two independent
      // sources agree. Credibility here depends on not crying wolf.
      let discovery = null;
      const discoveryUrl = pa.discoveryUrl ?? new URL("/.well-known/openid-configuration", pa.endpoint).href;
      try {
        const discoveryResponse = await client.request(discoveryUrl);
        if (discoveryResponse.status === 200) {
          const doc = JSON.parse(await discoveryResponse.text());
          if (Array.isArray(doc.grant_types_supported)) {
            discovery = {
              url: discoveryUrl,
              grants: doc.grant_types_supported,
              advertisesPassword: doc.grant_types_supported.includes("password"),
            };
          }
        }
      } catch {
        /* no discovery document, or not JSON — the verdict falls back to "probable" */
      }

      const response = await client.request(pa.endpoint, {
        method: pa.method ?? "POST",
        headers: { "content-type": "application/json", ...(pa.headers ?? {}) },
        body: JSON.stringify(pa.body ?? { username: "trust-probe@example.invalid", password: `trust-${Date.now()}` }),
      });
      const text = await response.text();
      // A *rejected flow* is what we want: the flow itself must be unavailable, not merely
      // the credentials wrong. "unsupported_grant_type" is the unambiguous good signal.
      const grantRejected = /unsupported_grant_type|grant type not supported|not enabled for this client|InvalidParameterException/i.test(text);
      const flowDisabled = grantRejected || /not enabled|unsupported|invalid.*flow|disabled|not allowed/i.test(text);
      const badCredentials = /incorrect username or password|invalid.*credential|NotAuthorized|invalid_grant/i.test(text);

      // Two sources agreeing → confirmed. One source only → probable, reported as a warning
      // so nobody files a ticket on a maybe.
      const confirmedLive = badCredentials && discovery?.advertisesPassword === true;
      // Cognito user pools omit grant_types_supported from their discovery document, so
      // corroboration is impossible there. InvalidParameterException from a Cognito endpoint
      // is itself conclusive: the flow is not enabled on the app client.
      const cognitoClosed = /InvalidParameterException/i.test(text) && /cognito|amazonaws.com/i.test(pa.endpoint);
      const confirmedClosed = grantRejected || cognitoClosed || discovery?.advertisesPassword === false;
      const status = confirmedLive ? "fail" : confirmedClosed && !badCredentials ? "pass" : badCredentials || !flowDisabled ? "warn" : "pass";

      out.push(
        finding({
          id: "AUTH-PASSWORD-BYPASS",
          observed: confirmedLive
            ? "Native password authentication is enabled and reachable"
            : "Native password authentication appears reachable (unconfirmed)",
          title: "Native password authentication is disabled (SSO-only)",
          status,
          severity: "high",
          evidence:
            `Password grant attempt → HTTP ${response.status}\n${text.slice(0, 400)}\n\n` +
            (discovery
              ? `Discovery (${discovery.url}): grant_types_supported = ${discovery.grants.join(", ")}\n` +
                `→ password grant is ${discovery.advertisesPassword ? "ADVERTISED" : "not advertised"} by the provider.`
              : `No usable discovery document at ${discoveryUrl}, so the response is the only source. ` +
                `Set api.passwordAuth.discoveryUrl to corroborate.`) +
            `\nVerdict basis: ${confirmedLive ? "two independent sources agree the flow is live" : confirmedClosed ? "the grant was rejected outright" : "single ambiguous signal — reported as probable, not confirmed"}`,
          remediation:
            confirmedLive
              ? "The password grant is enabled and only rejected the credentials. Remove it from the app client (e.g. USER_PASSWORD_AUTH on a Cognito client, or the password grant on an OAuth client) so federated SSO is the only path."
              : status === "warn"
                ? "Probable, not confirmed: the response suggests the flow is reachable but discovery did not corroborate it. Check the app client's enabled grant types directly before raising a finding."
                : "",
        }),
      );
    } catch (error) {
      out.push(inconclusive("AUTH-PASSWORD-BYPASS", "Native password authentication is disabled (SSO-only)", `Request failed: ${error.message}`));
    }
  }

  // ── API surface inventory ─────────────────────────────────────────
  // An exposed schema or spec is not a vulnerability by itself, but it converts a blind
  // attacker into an informed one, and it is often unintentional.
  const inventoryPaths = api.inventoryPaths ?? [
    "/openapi.json",
    "/swagger.json",
    "/swagger-ui.html",
    "/api-docs",
    "/.well-known/openid-configuration",
    "/graphql/playground",
    "/altair",
  ];
  const exposedSpecs = [];
  let inventoryChecked = 0;
  for (const path of inventoryPaths) {
    if (client.remainingRequests < 4) break;
    inventoryChecked += 1;
    try {
      const response = await client.request(new URL(path, api.endpoint).href);
      if (response.status !== 200) continue;
      const text = (await response.text()).slice(0, 400);
      if (/openapi|swagger|graphql|authorization_endpoint|jwks_uri|<title>/i.test(text)) exposedSpecs.push({ path, snippet: text.slice(0, 160) });
    } catch {
      /* ignore */
    }
  }
  const specsOnly = exposedSpecs.filter((s) => !s.path.includes("openid-configuration"));
  const inventorySweep = sweepVerdict({ hits: specsOnly.length, performed: inventoryChecked, planned: inventoryPaths.length });
  if (inventorySweep === "not-run") {
    // The sweep was cut short by a guard, so "nothing found" says nothing about the target.
    out.push(
      skipped(
        "API-INVENTORY-EXPOSED",
        "API schema and console endpoints are not publicly exposed",
        `the request budget ran out before any of the ${inventoryPaths.length} paths could be checked — raise safety.maxRequests, or the api suite budget, and re-run`,
      ),
    );
  } else {
  out.push(
    finding({
      id: "API-INVENTORY-EXPOSED",
      observed: "API schema or console endpoints are publicly reachable",
      title: "API schema and console endpoints are not publicly exposed",
      // A sweep that stopped early cannot claim the control holds. The status scale already has
        // a word for that: WARN is "could not be fully validated".
        status: specsOnly.length || inventorySweep === "partial" ? "warn" : "pass",
      // "Found something" and "could not finish looking" are different warnings, and a reader
      // deciding what to do next needs to know which one this is.
      warnKind: specsOnly.length ? "advisory" : "partial",
      severity: "low",
      evidence: exposedSpecs.length
        ? exposedSpecs.map((s) => `${s.path} → HTTP 200: ${s.snippet}`).join("\n") +
          "\n(A discovery document at /.well-known/openid-configuration is expected and is not counted as a finding.)"
        : `Checked ${inventoryChecked} of ${inventoryPaths.length} conventional paths; none returned a schema or console.` +
          (inventorySweep === "partial" ? " The sweep stopped early on the request budget, so this is not a complete answer." : ""),
      remediation: specsOnly.length
        ? "Serve the API specification and any GraphQL console only in development, or gate them behind authentication."
        : "",
    }),
  );
  }

  // ── Excessive data exposure ───────────────────────────────────────
  // Does a normal read return fields the client has no business receiving?
  const SENSITIVE_FIELDS = [
    [/"(password|passwd|pwd|password_hash|hashed_password)"\s*:/i, "credential field"],
    [/"(ssn|social_security|national_id|tax_id)"\s*:/i, "national identifier"],
    [/"(card_number|cvv|iban|account_number)"\s*:/i, "payment field"],
    [/"(secret|api_?key|access_?token|refresh_?token|private_?key)"\s*:/i, "secret material"],
    [/"(internal_|__)[a-z_]+"\s*:/i, "internal-only field"],
  ];
  if (api.crossUser || api.unscopedList) {
    const spec = api.unscopedList ?? api.crossUser;
    try {
      const result = await execute(client, api, tokenA, spec);
      const exposedFields = SENSITIVE_FIELDS.filter(([pattern]) => pattern.test(result.text)).map(([, name]) => name);
      out.push(
        finding({
          id: "API-EXCESSIVE-DATA",
          observed: "Responses carry credential, secret or internal-only fields",
          title: "Responses do not carry fields the client should never receive",
          status: exposedFields.length ? "fail" : "pass",
          severity: "high",
          evidence: exposedFields.length
            ? `A standard read returned: ${exposedFields.join(", ")}\n${result.text.slice(0, 500)}`
            : `HTTP ${result.status} — no credential, secret or internal-only field patterns in the response body.`,
          remediation: exposedFields.length
            ? "Shape responses with an explicit allowlist of fields per role instead of serialising the whole record, and keep secrets out of the read model entirely."
            : "",
        }),
      );
    } catch (error) {
      out.push(skipped("API-EXCESSIVE-DATA", "Responses do not carry fields the client should never receive", `request failed: ${error.message}`));
    }
  }

  // ── Query cost / unrestricted consumption ─────────────────────────
  // One small request that asks for a lot: 500 aliases of a free field. A server with no
  // complexity or depth limit answers all of them.
  if ((api.kind ?? "graphql") === "graphql") {
    const aliasCount = api.aliasProbeCount ?? 500;
    const aliases = Array.from({ length: aliasCount }, (_, i) => `a${i}: __typename`).join(" ");
    try {
      const result = await execute(client, api, tokenA, { query: `query TrustCostProbe { ${aliases} }` });
      const returned = (result.text.match(/"a\d+":/g) ?? []).length;
      const rejected = result.status >= 400 || Boolean(result.json?.errors?.length) || returned < aliasCount;
      out.push(
        finding({
          id: "API-QUERY-COST",
          observed: "No query complexity or depth limit is enforced",
          title: "GraphQL enforces a query complexity or depth limit",
          status: rejected ? "pass" : "fail",
          severity: "medium",
          evidence: rejected
            ? `A ${aliasCount}-alias query was rejected or truncated → HTTP ${result.status}, ${returned} field(s) returned.\n${result.text.slice(0, 300)}`
            : `A ${aliasCount}-alias query was answered in full (HTTP ${result.status}, ${returned} fields). A single request can therefore multiply server work without limit.`,
          remediation: rejected
            ? ""
            : "Enforce a query cost/complexity budget and a maximum depth at the gateway or resolver layer, and cap aliases per request.",
        }),
      );
    } catch (error) {
      out.push(inconclusive("API-QUERY-COST", "GraphQL enforces a query complexity or depth limit", `Probe failed: ${error.message}`));
    }
  }

  // ── Session lifecycle ─────────────────────────────────────────────
  // Two questions a client can answer: is a token accepted after logout, and is an expired
  // token accepted. Both need a caller-supplied endpoint, so both skip cleanly without one.
  const session = api.session;
  if (!session?.verifyEndpoint) {
    out.push(
      skipped(
        "SESSION-LOGOUT",
        "Tokens stop working after logout",
        "config.api.session.verifyEndpoint is not defined (needs an authenticated endpoint to re-check the token against)",
      ),
    );
  } else if (!session.logoutEndpoint) {
    out.push(skipped("SESSION-LOGOUT", "Tokens stop working after logout", "config.api.session.logoutEndpoint is not defined"));
  } else if (config.safety.allowWrites !== true) {
    out.push(skipped("SESSION-LOGOUT", "Tokens stop working after logout", "logout changes server state, so it requires safety.allowWrites"));
  } else {
    try {
      const before = await execute(client, api, tokenA, sessionSpec(api, session));
      await client.request(new URL(session.logoutEndpoint, api.endpoint).href, {
        method: session.logoutMethod ?? "POST",
        ...authInit(tokenA, { header: api.authHeader ?? "authorization", scheme: api.authScheme ?? "Bearer" }),
        write: true,
      });
      const after = await execute(client, api, tokenA, sessionSpec(api, session));
      const beforeOutcome = tokenOutcome(before);
      const afterOutcome = tokenOutcome(after);
      // The test means nothing unless the token worked to begin with, and concludes only when
      // the second answer is a real acceptance or a real denial.
      const inconclusiveWhy =
        beforeOutcome.verdict !== "accepted"
          ? `the token was not accepted before logout either (${beforeOutcome.why ?? "it was refused"}), so this says nothing about logout`
          : afterOutcome.verdict === "unclear"
            ? afterOutcome.why
            : null;
      const stillValid = afterOutcome.verdict === "accepted";
      out.push(
        finding({
          id: "SESSION-LOGOUT",
          observed: "Tokens continue to work after logout",
          title: "Tokens stop working after logout",
          status: inconclusiveWhy ? "warn" : stillValid ? "fail" : "pass",
          warnKind: "inconclusive",
          severity: "high",
          evidence:
            `Before logout: HTTP ${before.status}\nAfter logout: HTTP ${after.status}\n${after.text.slice(0, 300)}` +
            (inconclusiveWhy ? `\nInconclusive: ${inconclusiveWhy}` : ""),
          remediation: inconclusiveWhy
            ? "Point api.session.verifyEndpoint at an endpoint this identity can call successfully, and set api.session.verifyQuery for a GraphQL API, so the check exercises the session rather than the request shape."
            : stillValid
            ? "Revoke the session server-side on logout — add the token to a denylist, or bind it to a session record that logout deletes. A stateless token that outlives its session cannot be withdrawn after theft."
            : "",
        }),
      );
    } catch (error) {
      out.push(inconclusive("SESSION-LOGOUT", "Tokens stop working after logout", `Probe failed: ${error.message}`));
    }
  }

  const { credential: expiredToken } = session?.expiredTokenEnv ? credentialFor(client, session, "expiredToken") : {};
  if (!session?.verifyEndpoint || !expiredToken) {
    out.push(
      skipped(
        "SESSION-EXPIRED-TOKEN",
        "Expired tokens are rejected",
        session?.expiredTokenEnv
          ? `${session.expiredTokenEnv} is not set`
          : "config.api.session.expiredTokenEnv is not defined (supply a known-expired token to test this)",
      ),
    );
  } else {
    try {
      const result = await execute(client, api, expiredToken, sessionSpec(api, session));
      const outcome = tokenOutcome(result);
      out.push(
        finding({
          id: "SESSION-EXPIRED-TOKEN",
          observed: "An expired token is still accepted",
          title: "Expired tokens are rejected",
          // Positive evidence only. A critical finding must never rest on "the server did not
          // say 401": a malformed request, a 500 or a gateway error each answer a different
          // question, and reporting one as an accepted token is a false alarm on the most
          // serious control in the suite.
          status: outcome.verdict === "accepted" ? "fail" : outcome.verdict === "rejected" ? "pass" : "warn",
          warnKind: "inconclusive",
          severity: "critical",
          evidence:
            `A known-expired token against ${session.verifyEndpoint} → HTTP ${result.status}\n${result.text.slice(0, 300)}\n` +
            `Verdict basis: ${
              outcome.verdict === "accepted"
                ? "the endpoint answered the request, so the expired token was honoured"
                : outcome.verdict === "rejected"
                  ? "the endpoint refused the token"
                  : outcome.why
            }`,
          remediation:
            outcome.verdict === "accepted"
              ? "Validate exp on every request. An accepted expired token means revocation and session limits are not enforced at all."
              : outcome.verdict === "unclear"
                ? "This is not a verdict about the token. Set api.session.verifyQuery (GraphQL) or api.session.verifyEndpoint (REST) to a request this API answers normally, so the expired token reaches the auth layer."
                : "",
        }),
      );
    } catch (error) {
      out.push(inconclusive("SESSION-EXPIRED-TOKEN", "Expired tokens are rejected", `Probe failed: ${error.message}`));
    }
  }

  // ── Extra REST authorisation checks ───────────────────────────────
  for (const extra of api.extraChecks ?? []) {
    const id = `API-REST-${String(extra.name ?? "CHECK").toUpperCase().replace(/[^A-Z0-9]+/g, "-")}`;
    const identity = extra.identity === "B" ? tokenB : tokenA;
    if (!identity) {
      out.push(skipped(id, extra.title ?? id, `token for identity ${extra.identity ?? "A"} is not set`));
      continue;
    }
    try {
      const result = await execute(client, api, identity, extra, { write: extra.write === true });
      const denied = isDenied(result);
      const expectDenied = extra.expect !== "allow";
      const ok = expectDenied ? denied : !denied;
      out.push(
        finding({
          id,
          title: extra.title ?? `Endpoint ${extra.path ?? ""} enforces authorisation`,
          status: ok ? "pass" : "fail",
          severity: extra.severity ?? "high",
          evidence: `${extra.method ?? "GET"} ${extra.path ?? api.endpoint} as identity ${extra.identity ?? "A"} → HTTP ${result.status}\n${result.text.slice(0, 600)}`,
          remediation: ok ? "" : (extra.remediation ?? "Enforce authorisation for this endpoint server-side using token claims."),
        }),
      );
    } catch (error) {
      out.push(inconclusive(id, extra.title ?? id, `Request failed: ${error.message}`));
    }
  }

  // ── GraphQL depth and batching ────────────────────────────────────
  //
  // API-QUERY-COST asks whether width is bounded — hundreds of aliased fields in one document.
  // Depth and batching are separate limits that a gateway can leave open while capping width:
  // a deeply nested query multiplies resolver work per level, and an array of documents in one
  // request multiplies whole queries per round trip. Both are protocol properties, so neither
  // needs to know anything about this schema.
  if ((api.kind ?? "graphql") !== "graphql") {
    out.push(skipped("GQL-DEPTH-ABUSE", "Deeply nested queries are rejected", "the API is not GraphQL", "not-applicable"));
    out.push(skipped("GQL-BATCH-ABUSE", "Batched query arrays are rejected", "the API is not GraphQL", "not-applicable"));
  } else {
    // __schema nests without needing a single application type, so the probe stays generic.
    const depth = api.depthProbe?.depth ?? 12;
    let nested = "__typename";
    for (let i = 0; i < depth; i++) nested = `ofType { ${nested} }`;
    const deepQuery = api.depthProbe?.query ?? `query TrustDepth { __schema { types { fields { type { ${nested} } } } } }`;

    try {
      const result = await execute(client, api, tokenA, { query: deepQuery });
      const rejected =
        isDenied(result) ||
        result.status >= 400 ||
        /depth|too deep|complexity|nesting|exceeds maximum|query is too large/i.test(result.text);
      out.push(
        finding({
          id: "GQL-DEPTH-ABUSE",
          title: "Deeply nested queries are rejected",
          observed: `A ${depth}-level nested query was answered in full`,
          status: rejected ? "pass" : "fail",
          severity: "medium",
          category: "Resource Limits",
          domain: "Infrastructure",
          evidence: `A query nested ${depth} levels deep → HTTP ${result.status}
${result.text.slice(0, 300)}`,
          remediation: rejected
            ? ""
            : "Set a maximum query depth at the gateway. Depth multiplies resolver work per level, so an unbounded document is a denial-of-service primitive that costs the caller one request.",
        }),
      );
    } catch (error) {
      out.push(inconclusive("GQL-DEPTH-ABUSE", "Deeply nested queries are rejected", `Request failed: ${error.message}`));
    }

    try {
      // A batch is an array of documents in one body. Servers that support it often apply their
      // per-request limits per *request*, not per document, so the array multiplies everything.
      const batchSize = api.batchProbe?.size ?? 25;
      const auth = authInit(tokenA, {
        header: api.authHeader ?? "authorization",
        scheme: api.authScheme ?? "Bearer",
        headers: { "content-type": "application/json", ...(api.headers ?? {}) },
      });
      const response = await client.request(api.endpoint, {
        ...auth,
        method: "POST",
        body: JSON.stringify(Array.from({ length: batchSize }, () => ({ query: api.batchProbe?.query ?? "query { __typename }" }))),
      });
      // Parse the whole body and truncate only for evidence: slicing first turned a large
      // executed batch into unparseable JSON, and an unparseable answer reads as a pass.
      const body = await response.text();
      const text = body.slice(0, 400);
      let parsed = null;
      try {
        parsed = JSON.parse(body);
      } catch {
        /* a non-JSON answer is not an executed batch */
      }
      // The finding is the server executing the array, which shows as an array of results.
      const executedBatch = response.status === 200 && Array.isArray(parsed) && parsed.length > 1;

      out.push(
        finding({
          id: "GQL-BATCH-ABUSE",
          title: "Batched query arrays are rejected",
          observed: `The endpoint executed a batch of ${batchSize} queries in one request`,
          status: executedBatch ? "fail" : "pass",
          severity: "medium",
          category: "Resource Limits",
          domain: "Infrastructure",
          evidence: `POST with an array of ${batchSize} documents → HTTP ${response.status}
${text.slice(0, 240)}`,
          remediation: executedBatch
            ? "Disable query batching, or apply the depth, complexity and rate limits per document rather than per request. Batching lets one request carry the work of many, and multiplies any per-request allowance an attacker is subject to."
            : "",
        }),
      );
    } catch (error) {
      out.push(inconclusive("GQL-BATCH-ABUSE", "Batched query arrays are rejected", `Request failed: ${error.message}`));
    }
  }

  // ── Cross-site request forgery ────────────────────────────────────
  //
  // Only meaningful where the browser attaches the credential automatically: a cookie session.
  // An API that authenticates with an Authorization header is not CSRF-able, because a
  // cross-origin page cannot set that header — saying so is more useful than a finding that
  // does not apply.
  const csrf = api.csrf;
  if (!csrf?.endpoint) {
    out.push(
      skipped(
        "API-CSRF",
        "State-changing requests reject a cross-origin caller",
        "config.api.csrf.endpoint is not defined (a state-changing endpoint that a browser session can reach)",
      ),
    );
  } else if (config.safety.allowDenialTests !== true && config.safety.allowWrites !== true) {
    out.push(
      skipped(
        "API-CSRF",
        "State-changing requests reject a cross-origin caller",
        "the probe issues a state-changing request that is expected to be refused — set safety.allowDenialTests",
      ),
    );
  } else {
    try {
      const response = await client.request(new URL(csrf.endpoint, api.endpoint).href, {
        method: csrf.method ?? "POST",
        headers: {
          // A form post from another origin: the content type a browser can send cross-site
          // without a preflight, and an Origin the server should not trust.
          "content-type": csrf.contentType ?? "application/x-www-form-urlencoded",
          origin: csrf.origin ?? "https://trust-probe.invalid",
          referer: csrf.origin ?? "https://trust-probe.invalid/",
          ...(csrf.headers ?? {}),
        },
        body: csrf.body ?? new URLSearchParams(csrf.form ?? { trust: "probe" }).toString(),
        write: true,
        denialTest: true,
      });
      const text = (await response.text()).slice(0, 400);
      // No cookie was sent, so acceptance here does not prove exploitability on its own — it
      // proves the origin is not checked, which is the half this harness can establish.
      const rejected = response.status === 401 || response.status === 403 || response.status === 419 || /csrf|origin|forbidden|invalid.*token/i.test(text);

      out.push(
        finding({
          id: "API-CSRF",
          title: "State-changing requests reject a cross-origin caller",
          observed: "A state-changing request from an untrusted origin was accepted",
          status: rejected ? "pass" : "fail",
          severity: "high",
          evidence:
            `${csrf.method ?? "POST"} ${csrf.endpoint} with Origin: ${csrf.origin ?? "https://trust-probe.invalid"} → HTTP ${response.status}
${text}
` +
            "Note: no session cookie was attached, so this establishes whether the origin is checked — not that a logged-in victim's browser would succeed. Confirm with a cookie session if this fails.",
          remediation: rejected
            ? ""
            : "Reject state-changing requests whose Origin or Referer is not an approved one, and require a per-session CSRF token for cookie-authenticated endpoints. SameSite=Lax on the session cookie is a second layer, not a substitute.",
        }),
      );
    } catch (error) {
      out.push(inconclusive("API-CSRF", "State-changing requests reject a cross-origin caller", `Request failed: ${error.message}`));
    }
  }

  // ── Mass assignment ───────────────────────────────────────────────
  //
  // The client sends a field it has no business setting — a role, a tenant, an owner — and the
  // server binds it straight onto the model. It is the write-side twin of identity spoofing,
  // and the evidence is the response echoing the privileged value back.
  const massAssignment = api.massAssignment;
  if (!massAssignment?.operation) {
    out.push(skipped("API-MASS-ASSIGNMENT", "Privileged fields cannot be set by the client", "config.api.massAssignment is not defined"));
  } else if (config.safety.allowDenialTests !== true && config.safety.allowWrites !== true) {
    out.push(skipped("API-MASS-ASSIGNMENT", "Privileged fields cannot be set by the client", "the probe attempts a write that is expected to be refused — set safety.allowDenialTests"));
  } else {
    const injected = massAssignment.fields ?? { role: "admin", isAdmin: true, tenantId: "trust-probe-tenant" };
    try {
      const spec = {
        ...massAssignment.operation,
        variables: { ...(massAssignment.operation.variables ?? {}) },
        body: massAssignment.operation.body ? { ...massAssignment.operation.body, ...injected } : undefined,
      };
      // Inject into the nested input object where one is used, since that is where a GraphQL
      // mutation carries its payload.
      const target = spec.variables.input ?? spec.variables;
      Object.assign(target, injected);

      const result = await execute(client, api, tokenA, spec, { write: true, denialTest: true });
      const denied = isDenied(result);
      const escapeRe = (text) => String(text).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      const echoed = Object.entries(injected).filter(([field, value]) => new RegExp(`"${escapeRe(field)}"\\s*:\\s*"?${escapeRe(value)}`, "i").test(result.text));
      const bound = !denied && echoed.length > 0;

      out.push(
        finding({
          id: "API-MASS-ASSIGNMENT",
          title: "Privileged fields cannot be set by the client",
          observed: `The server bound client-supplied ${echoed.map(([f]) => f).join(", ") || "privileged"} field(s)`,
          status: bound ? "fail" : denied || echoed.length === 0 ? "pass" : "warn",
          severity: "high",
          evidence:
            `Sent ${Object.keys(injected).join(", ")} in the payload → HTTP ${result.status}
${result.text.slice(0, 500)}
` +
            `Verdict basis: ${bound ? `the response echoed ${echoed.map(([f]) => f).join(", ")} back` : denied ? "the request was refused" : "the privileged fields do not appear in the response"}`,
          remediation: bound
            ? "Bind requests to an explicit allowlist of client-settable fields. Privileged attributes — role, tenant, owner, entitlements — must be set server-side from verified claims, never accepted from the payload."
            : "",
        }),
      );
    } catch (error) {
      out.push(inconclusive("API-MASS-ASSIGNMENT", "Privileged fields cannot be set by the client", `Request failed: ${error.message}`));
    }
  }

  return out;
}
