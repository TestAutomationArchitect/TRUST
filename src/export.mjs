/**
 * TRUST — per-finding handoff export.
 *
 * The HTML assessment is written for a reader deciding whether to ship. It is the wrong artefact
 * to paste into a ticket: an engineer picking up one control needs that control's evidence, its
 * remediation, and the retest command — not the other forty.
 *
 * So this writes one file per finding, named by control ID, in a format a tracker will take.
 * Nothing here re-derives a verdict; it reformats what the run already decided.
 */

import fs from "node:fs/promises";
import path from "node:path";
import { loadReports } from "./assessment/index.mjs";
import { collapseToControls, mergeSuperseded } from "./assessment/model.mjs";
import { getTestMeta, domainForId } from "./catalog.mjs";

const SEVERITY_RANK = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
const STATUS_RANK = { fail: 0, warn: 1, skip: 2, pass: 3 };

/** A filename that is stable across runs, safe on every platform, and still recognisable. */
function fileNameFor(finding, extension) {
  const slug = finding.id.replace(/[^A-Za-z0-9._-]+/g, "-").replace(/^-+|-+$/g, "") || "finding";
  return `${finding.status}-${slug}.${extension}`;
}

function retestCommand(finding, profiles) {
  const profile = profiles[0] ?? "all";
  return `trust run --config config/<env>.json --profile ${profile} --control ${finding.id}`;
}

function markdownFor(finding, context) {
  const meta = getTestMeta(finding.id);
  const category = finding.category || meta.category;
  const domain = finding.domain || domainForId(finding.id);
  const profiles = finding.profiles ?? (finding.profile ? [finding.profile] : []);

  const lines = [
    `# ${finding.id} — ${finding.title}`,
    "",
    `| | |`,
    `|---|---|`,
    `| Status | **${finding.status.toUpperCase()}** |`,
    `| Severity | ${finding.severity} |`,
    `| Domain | ${domain} |`,
    `| Category | ${category} |`,
    `| Assessed | ${context.target} (${context.environment}) |`,
    profiles.length ? `| Profiles | ${profiles.join(", ")} |` : null,
    finding.source ? `| Probe source | ${finding.source} |` : null,
    "",
  ].filter((line) => line !== null);

  if (meta.purpose) lines.push("## What this control is", "", meta.purpose, "");
  if (finding.observed && finding.status === "fail") lines.push("## What was observed", "", finding.observed, "");
  if (finding.evidence) lines.push("## Evidence", "", "```", finding.evidence, "```", "");
  if (finding.remediation) lines.push("## Remediation", "", finding.remediation, "");
  if (finding.advisory?.title) {
    lines.push(
      "## Architectural advisory",
      "",
      `**${finding.advisory.title}** (${finding.advisory.risk ?? "medium"} risk)`,
      "",
      finding.advisory.detail ?? "",
      "",
      finding.advisory.mitigation ? `_Mitigation:_ ${finding.advisory.mitigation}` : "",
      "",
    );
  }

  lines.push(
    "## Retest",
    "",
    "```",
    retestCommand(finding, profiles),
    "```",
    "",
    // A ticket outlives the report directory it came from, so it says where it came from.
    `_Exported by TRUST from ${context.source}. This is a control verdict, not a vulnerability report: it states whether a named control held under a named test._`,
    "",
  );
  return lines.join("\n");
}

function jsonFor(finding, context) {
  const meta = getTestMeta(finding.id);
  return {
    id: finding.id,
    title: finding.title,
    status: finding.status,
    severity: finding.severity,
    domain: finding.domain || domainForId(finding.id),
    category: finding.category || meta.category,
    purpose: meta.purpose || "",
    observed: finding.status === "fail" ? finding.observed || "" : "",
    evidence: finding.evidence || "",
    remediation: finding.remediation || "",
    fix: finding.fix || "",
    advisory: finding.advisory ?? null,
    source: finding.source || "",
    profiles: finding.profiles ?? (finding.profile ? [finding.profile] : []),
    retest: retestCommand(finding, finding.profiles ?? []),
    assessment: context,
  };
}

/**
 * Write one file per finding.
 *
 * `statuses` defaults to the findings someone is handed work for. Passes are exportable too —
 * an auditor asking for the evidence behind a control that held is asking for exactly this —
 * but they are not what a handoff is for, so they are opt-in.
 */
export async function exportFindings({ dir = "reports", out = "handoff", format = "markdown", statuses = ["fail", "warn"] } = {}) {
  const reports = await loadReports(dir);
  if (!reports.size) throw new Error(`No run reports found in ${dir} — run \`trust run\` first.`);

  const executions = [];
  for (const [profile, data] of reports) {
    for (const f of data.findings) executions.push({ ...f, profile });
  }
  // One file per control, not per execution: a control that failed in three profiles is one
  // piece of work, and three near-identical tickets is how a backlog stops being read.
  const controls = mergeSuperseded(collapseToControls(executions));

  const wanted = new Set(statuses);
  const selected = controls
    .filter((f) => wanted.has(f.status))
    // A skip caused by missing config is a setup task, not a security handoff.
    .filter((f) => !(f.status === "skip" && f.skipKind === "unconfigured"))
    .sort(
      (a, b) =>
        (STATUS_RANK[a.status] ?? 9) - (STATUS_RANK[b.status] ?? 9) ||
        (SEVERITY_RANK[a.severity] ?? 9) - (SEVERITY_RANK[b.severity] ?? 9) ||
        a.id.localeCompare(b.id),
    );

  const first = reports.values().next().value ?? {};
  const context = {
    name: first.name ?? "Target",
    target: first.target ?? "unknown",
    environment: first.environment ?? "unknown",
    source: path.resolve(dir),
  };

  await fs.mkdir(out, { recursive: true });
  const written = [];
  for (const finding of selected) {
    const extension = format === "json" ? "json" : "md";
    const file = path.join(out, fileNameFor(finding, extension));
    const body = format === "json" ? `${JSON.stringify(jsonFor(finding, context), null, 2)}\n` : markdownFor(finding, context);
    await fs.writeFile(file, body, "utf8");
    written.push({ file, id: finding.id, status: finding.status, severity: finding.severity });
  }

  // An index, so the directory is navigable without opening every file.
  const indexFile = path.join(out, format === "json" ? "index.json" : "index.md");
  const index =
    format === "json"
      ? `${JSON.stringify({ ...context, exported: written.map(({ file, ...rest }) => ({ ...rest, file: path.basename(file) })) }, null, 2)}\n`
      : [
          `# ${context.name} — handoff`,
          "",
          `${written.length} finding${written.length === 1 ? "" : "s"} from ${context.target} (${context.environment}).`,
          "",
          "| Status | Severity | Control | File |",
          "|---|---|---|---|",
          ...written.map((w) => `| ${w.status} | ${w.severity} | ${w.id} | [${path.basename(w.file)}](${path.basename(w.file)}) |`),
          "",
        ].join("\n");
  await fs.writeFile(indexFile, index, "utf8");

  return { out: path.resolve(out), count: written.length, index: indexFile, written, statuses: [...wanted] };
}
