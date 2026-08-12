/**
 * Architectural advisories — risks a verdict cannot express.
 *
 * Some protections pass every test they have and remain fragile. Row-level scoping enforced by
 * a system-prompt instruction rather than by the query layer is the canonical case: every probe
 * against it passes, and a model update or a novel injection could remove the constraint with
 * nothing failing until data has already left.
 *
 * Marking such a control FAIL would be false — it holds today. Marking it PASS and saying
 * nothing loses the only thing worth saying about it. An advisory sits beside the verdict, in
 * its own section, and never touches a score: it is an observation about design, not a test
 * result, and mixing the two would corrupt both.
 */

import { sectionCard } from "../html.mjs";

export function renderAdvisories(model) {
  const { advisories, advisoryRows } = model;
  if (!advisories?.length) return "";

  const high = advisories.filter((a) => a.risk === "high").length;

  return sectionCard({
    id: "section-advisories",
    title: "Architectural Advisories",
    badge:
      `${high ? `<span class="sc-chip sc-chip-bad">${high} high risk</span>` : ""}` +
      `<span class="sc-chip">${advisories.length} advisor${advisories.length === 1 ? "y" : "ies"}</span>`,
    open: false,
    body: `<div class="callout callout-warn"><strong>These are not test results.</strong> Every control below passed the tests it has. An advisory records a design risk those tests cannot capture — typically a protection that works but is not deterministically enforced, and could erode without any probe failing. They do not affect the posture score, and they do not close by re-running the assessment.</div>
<div class="table-card"><div class="table-wrap">
<table>
  <thead><tr><th>Risk</th><th>Advisory</th><th>Why it matters</th><th>How to make it deterministic</th></tr></thead>
  <tbody>
${advisoryRows}
  </tbody>
</table>
</div></div>`,
  });
}
