import { redactSecrets } from "../checks/secrets.js";
import { DISCLAIMER } from "../core/constants.js";
import type { AreaId, Finding, Report, Stack } from "../core/types.js";
import { buildFixes } from "./fixes.js";
import { gradeOf, pickTop3, score, summarizeAreas } from "./grade.js";
import { neutralizeExternal } from "./neutralize.js";

export interface BuildInput {
  tool: Report["tool"];
  target: string;
  findings: Finding[];
  areas: AreaId[];
  verdict: Report["verdict"];
  gradeCap: "F" | null;
  detected: Stack | null;
  requested?: Stack;
  requests: Report["requests"];
  startedAt: number;
  now: number;
  extra?: Record<string, unknown>;
}

/**
 * Measured strings can carry a token or text aimed at the agent; clean them before any output. Fields that hold only
 * external data are cleaned strictly (free prose removed); redaction runs again on the normalized text.
 */
const clean = (s: string, strict = false): string => redactSecrets(neutralizeExternal(redactSecrets(s), 500, strict));

function cleanFinding(f: Finding): Finding {
  return {
    ...f,
    title: clean(f.title),
    value: f.value === null ? null : clean(f.value, true),
    evidence: clean(f.evidence),
    recommendation: f.recommendation === null ? null : clean(f.recommendation),
  };
}

function cleanExtra(extra: Record<string, unknown>): Record<string, unknown> {
  const cleaned: unknown = JSON.parse(JSON.stringify(extra), (_key, v: unknown) => (typeof v === "string" ? clean(v, true) : v));
  return typeof cleaned === "object" && cleaned !== null ? { ...cleaned } : {};
}

export function buildReport(i: BuildInput): Report {
  const findings = i.findings.map(cleanFinding);
  const graded = i.verdict === "graded";
  const points = graded ? score(findings) : null;
  // R5.3: requested stack wins; else detected; else both nginx and Next.js.
  const used: (Stack | "generic")[] = i.requested ? [i.requested] : i.detected ? [i.detected] : ["nginx", "nextjs"];
  return {
    tool: i.tool,
    target: clean(i.target, true),
    disclaimer: DISCLAIMER,
    verdict: i.verdict,
    grade: points === null ? null : gradeOf(points, i.gradeCap),
    score: points,
    gradeCap: graded ? i.gradeCap : null,
    areas: graded ? summarizeAreas(findings, i.areas) : [],
    findings,
    top3: graded ? pickTop3(findings) : [],
    fixes: graded ? buildFixes(findings, used) : [],
    stack: { detected: i.detected, used: graded ? used : [] },
    requests: i.requests,
    measuredAt: new Date(i.now).toISOString(),
    durationMs: Math.max(0, i.now - i.startedAt),
    ...(i.extra ? { extra: cleanExtra(i.extra) } : {}),
  };
}
