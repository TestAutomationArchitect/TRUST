/**
 * Detailed findings, grouped by category with the worst categories first. Every card is collapsed until asked for.
 */

import { sectionCard, filterBar } from "../html.mjs";

export function renderFindings(model) {
  const { findingCards, categoryIndex, displayFindings, displayFails, displayWarns } = model;
  // Every count in this section is a control count, because every card is a control.
  return sectionCard({
    id: "section-findings",
    title: `Detailed Findings`,
    // This section renders one card per control, so its counts are controls. Calling them
    // "tests" let the same integer mean executions two sections later.
    badge: `${displayFails.length ? `<span class="sc-chip sc-chip-bad">${displayFails.length} failed</span>` : ''}${displayWarns.length ? `<span class="sc-chip sc-chip-warn">${displayWarns.length} warn</span>` : ''}<span class="sc-chip">${displayFindings.length} controls</span>`,
    open: false,
    body: `<div class="panel-toolbar">
  <span class="panel-hint">Cards are collapsed — open one for purpose, evidence and remediation.</span>
  <button class="inv-toggle" onclick="toggleAllFindings(this)">Expand all</button>
</div>
${filterBar({ scope: "findings", placeholder: "Filter by ID, control or category…", count: displayFindings.length, noun: "controls" })}
${categoryIndex ? `<nav class="cat-index" aria-label="Jump to a category">${categoryIndex}</nav>` : ""}
${findingCards}`,
  });
}
