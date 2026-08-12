/**
 * TRUST — trends.
 *
 * A single assessment says where you stand; a series says whether you are improving. This
 * maintains `trends.json` and derives the run-over-run view from it.
 *
 * Where it lives: a dedicated `.trends/` directory, never the reports directory. Reports are
 * output — regenerated, published, wiped by CI between runs. History is state, and losing it
 * silently turns every run into a first run. Keeping them apart also means `reports/` can be
 * deleted freely without destroying the series.
 *
 * In CI the directory must be restored before the run and persisted after it — a cache or
 * artifact step, or a sync from shared storage:
 *
 *   aws s3 sync s3://bucket/trust-trends .trends     # before
 *   trust run … && trust report --dir reports
 *   aws s3 sync .trends s3://bucket/trust-trends     # after
 *
 * TRUST does not talk to object storage itself: that would mean shipping a cloud SDK and
 * holding write credentials for a bucket, neither of which belongs in a zero-dependency
 * security harness. The pipeline already has both.
 *
 * Design rules that keep the history honest:
 *
 *   - **Append, never rewrite.** A historical entry is evidence. Re-running against an older
 *     commit adds a point; it does not edit the past.
 *   - **Comparisons are only offered between comparable runs.** A changed config or catalogue
 *     moves controls between domains and changes the denominator, so entries record
 *     `configHash` and `catalogHash`, and a delta computed across a change says so.
 *   - **Store identity and counts, not evidence.** Trend history must stay small and must not
 *     become a second, unredacted copy of every finding. Only IDs are kept, so
 *     "newly introduced" and "fixed" can be named.
 */

import { readFile, writeFile, mkdir } from "node:fs/promises";
import path from "node:path";
import { SEV_WEIGHT } from "../finding.mjs";

const MAX_ENTRIES = 100;

/** History is state, not output — it must not live in the reports directory. */
export const DEFAULT_TRENDS_DIR = ".trends";

/** One point in the series — deliberately small. */
export function trendEntry(model, reports) {
  const first = reports.values().next().value ?? {};
  const failingIds = model.fails.map((f) => f.id).sort();
  return {
    runId: first.runId ?? null,
    at: first.generatedAt ?? new Date().toISOString(),
    timezone: first.timezone ?? null,
    commit: first.commit ?? null,
    branch: first.branch ?? null,
    toolVersion: first.toolVersion ?? null,
    configHash: first.configHash ?? null,
    catalogHash: first.catalogHash ?? null,
    profiles: [...reports.keys()].sort(),
    // Two runs scored by different units are not comparable, and a silent switch would show up
    // as a score movement nobody made. Recorded so the delta can say so.
    scoringUnit: model.unitCounts?.unit ?? "execution",
    controls: model.unitCounts?.controls ?? null,
    // Every assessed control with its outcome and weight class. This is what makes a later run
    // able to say *why* the score moved — which controls are new, which regressed, which were
    // fixed — instead of reporting a bare delta that a coverage change could equally explain.
    // Identity and status only; no evidence ever enters the history file.
    assessed: model.allFindings
      .filter((f) => f.status !== "skip")
      .map((f) => ({ id: f.id, status: f.status, severity: f.severity }))
      .sort((a, b) => a.id.localeCompare(b.id)),
    score: model.overallScore,
    readiness: model.readiness,
    coverage: { percent: model.coverage.percent, assessed: model.coverage.assessed, applicable: model.coverage.applicable },
    counts: {
      pass: model.passes.length,
      fail: model.fails.length,
      warn: model.warns.length,
      skip: model.skips.length,
      blockers: model.fails.filter((f) => f.severity === "critical" || f.severity === "high").length,
    },
    domains: Object.fromEntries([...model.domainScores.entries()].map(([name, d]) => [name, d.score])),
    failingIds,
    chains: model.attackPaths.map((p) => p.id),
  };
}

/** Read the history, tolerating absence and corruption — neither should stop a run. */
export async function loadTrends(dir) {
  try {
    const parsed = JSON.parse(await readFile(path.join(dir, "trends.json"), "utf8"));
    return Array.isArray(parsed?.runs) ? parsed : { version: 1, runs: [] };
  } catch {
    return { version: 1, runs: [] };
  }
}

/** Append this run and persist. Returns the history including the new entry. */
export async function appendTrend(dir, entry) {
  const history = await loadTrends(dir);
  // Re-writing the same run (a regenerated report) must not create a duplicate point.
  const runs = history.runs.filter((r) => r.runId !== entry.runId);
  runs.push(entry);
  runs.sort((a, b) => new Date(a.at) - new Date(b.at));
  const trimmed = runs.slice(-MAX_ENTRIES);
  await mkdir(dir, { recursive: true });
  await writeFile(path.join(dir, "trends.json"), JSON.stringify({ version: 1, runs: trimmed }, null, 2), { mode: 0o600 });
  return { version: 1, runs: trimmed };
}

/**
 * Compare the current entry with the previous comparable one.
 * Returns null when there is no history yet — a first run has no trend, and inventing one
 * would be worse than showing nothing.
 */
/** Do these two runs measure the same thing? Config, catalogue, scoring unit and profile set. */
function comparableWith(current) {
  return (candidate) =>
    candidate.configHash === current.configHash &&
    candidate.catalogHash === current.catalogHash &&
    (candidate.scoringUnit ?? "execution") === (current.scoringUnit ?? "execution") &&
    String(candidate.profiles) === String(current.profiles);
}

export function deltaAgainstPrevious(history, current) {
  const earlier = history.runs.filter((r) => r.runId !== current.runId);
  if (earlier.length === 0) return null;

  // Compare against the last run that measured the same thing, not simply the last run.
  //
  // Running three profiles separately after a single `all` run changes how many times each
  // control executes, which under execution-weighted scoring changes every number — a domain
  // reads 25% where it read 50%, with nothing about the target having moved. Showing that as a
  // delta produces an alarming red figure that has to be explained away before the report can
  // be shared, which is the definition of noise. The last comparable run is the honest
  // comparison; where none exists, saying so beats inventing one.
  const lastComparable = [...earlier].reverse().find(comparableWith(current));
  const previous = lastComparable ?? earlier[earlier.length - 1];


  const nowFailing = new Set(current.failingIds);
  const wasFailing = new Set(previous.failingIds ?? []);
  const introduced = [...nowFailing].filter((id) => !wasFailing.has(id));
  const fixed = [...wasFailing].filter((id) => !nowFailing.has(id));
  const persisting = [...nowFailing].filter((id) => wasFailing.has(id));

  // A changed config, catalogue or scoring unit makes the two runs measure different things.
  const sameUnit = (previous.scoringUnit ?? "execution") === (current.scoringUnit ?? "execution");
  const comparable = Boolean(lastComparable);
  const caveats = [];
  if (previous.configHash !== current.configHash) caveats.push("the configuration changed between runs");
  if (previous.catalogHash !== current.catalogHash) caveats.push("the control catalogue changed between runs");
  // A switched scoring unit moves the score without anything about the system changing, which
  // is the most misleading delta this report could show if it went unsaid.
  if (!sameUnit) caveats.push(`the scoring unit changed (${previous.scoringUnit ?? "execution"} → ${current.scoringUnit ?? "execution"}), so the score movement reflects the change of unit, not the target`);
  if (String(previous.profiles) !== String(current.profiles)) caveats.push(`different profiles ran (${previous.profiles.join(", ")} → ${current.profiles.join(", ")})`);
  if (lastComparable && earlier[earlier.length - 1] !== lastComparable) {
    caveats.push(
      `compared against ${lastComparable.at?.slice(0, 10) ?? "the last comparable run"} rather than the run immediately before it, which measured something else (${earlier[earlier.length - 1].profiles.join(", ")})`,
    );
  }

  // ── Why the score moved ───────────────────────────────────────────
  // A bare "▲1" invites the reading that something improved. It might equally mean three new
  // passing controls were configured, or that a failing one stopped being assessed. The
  // attribution below separates those, and the common-control score is the only genuinely
  // like-for-like comparison available: the same controls, scored the same way, in both runs.
  const nowAssessed = new Map((current.assessed ?? []).map((c) => [c.id, c]));
  const wasAssessed = new Map((previous.assessed ?? []).map((c) => [c.id, c]));
  const commonIds = [...nowAssessed.keys()].filter((id) => wasAssessed.has(id));

  const scoreOf = (controls) => {
    let weight = 0;
    let earned = 0;
    for (const c of controls) {
      const w = SEV_WEIGHT[c.severity] ?? 1;
      weight += w;
      earned += c.status === "pass" ? w : c.status === "warn" ? w * 0.5 : 0;
    }
    return weight > 0 ? Math.round((earned / weight) * 100) : null;
  };

  const attribution =
    nowAssessed.size && wasAssessed.size
      ? {
          newlyAssessed: [...nowAssessed.keys()].filter((id) => !wasAssessed.has(id)),
          noLongerAssessed: [...wasAssessed.keys()].filter((id) => !nowAssessed.has(id)),
          regressed: commonIds.filter((id) => wasAssessed.get(id).status === "pass" && nowAssessed.get(id).status !== "pass"),
          repaired: commonIds.filter((id) => wasAssessed.get(id).status !== "pass" && nowAssessed.get(id).status === "pass"),
          common: commonIds.length,
          // The like-for-like number: both runs restricted to the controls they share.
          commonScoreNow: scoreOf(commonIds.map((id) => nowAssessed.get(id))),
          commonScoreBefore: scoreOf(commonIds.map((id) => wasAssessed.get(id))),
        }
      : null;

  const nowChains = new Set(current.chains ?? []);
  const wasChains = new Set(previous.chains ?? []);

  // Per-domain movement, including domains that appeared or stopped being assessed.
  const domainNames = [...new Set([...Object.keys(current.domains ?? {}), ...Object.keys(previous.domains ?? {})])].sort();
  const domains = domainNames.map((name) => {
    const now = current.domains?.[name] ?? null;
    const before = previous.domains?.[name] ?? null;
    return {
      name,
      now,
      before,
      delta: now !== null && before !== null ? now - before : null,
      state: now === null ? "no longer assessed" : before === null ? "newly assessed" : "",
    };
  });

  return {
    previous,
    comparable,
    // Where the immediately preceding run measured something else, the section says which run
    // this is actually compared against rather than quietly using it.
    comparedAgainst: previous.at ?? null,
    skippedRun: lastComparable && earlier[earlier.length - 1] !== lastComparable ? earlier[earlier.length - 1].at ?? null : null,
    caveats,
    attribution,
    scoreDelta: current.score - previous.score,
    coverageDelta: current.coverage.percent - previous.coverage.percent,
    blockerDelta: current.counts.blockers - previous.counts.blockers,
    passDelta: current.counts.pass - previous.counts.pass,
    skipDelta: current.counts.skip - previous.counts.skip,
    introduced,
    fixed,
    persisting,
    chainsIntroduced: [...nowChains].filter((c) => !wasChains.has(c)),
    chainsResolved: [...wasChains].filter((c) => !nowChains.has(c)),
    domains,
    readinessChanged: previous.readiness !== current.readiness,
    runsRecorded: history.runs.length,
    firstSeen: history.runs[0]?.at ?? null,
  };
}

/** Per-domain score series, for a sparkline in each domain row. */
export function domainSeries(history, name, limit = 20) {
  return history.runs.slice(-limit).map((r) => r.domains?.[name] ?? null);
}

/** Sparkline points for the score and coverage series, oldest first. */
export function series(history, limit = 20) {
  return history.runs.slice(-limit).map((r) => ({
    at: r.at,
    score: r.score,
    coverage: r.coverage?.percent ?? null,
    blockers: r.counts?.blockers ?? 0,
    readiness: r.readiness,
  }));
}
