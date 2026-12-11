import { redactSecrets } from "../checks/secrets.js";
import { DISCLAIMER } from "../core/constants.js";
import type { AreaId, Finding, Report, Stack } from "../core/types.js";
import { buildFixes } from "./fixes.js";
import { gradeOf, pickTop3, score, summarizeAreas } from "./grade.js";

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

/** Measured strings (header values, URLs, labels) can carry a token; mask them before any output. */
function redactFinding(f: Finding): Finding {
  return { ...f, title: redactSecrets(f.title), value: f.value === null ? null : redactSecrets(f.value), evidence: redactSecrets(f.evidence) };
}

function redactExtra(extra: Record<string, unknown>): Record<string, unknown> {
  const redacted: unknown = JSON.parse(JSON.stringify(extra), (_key, v: unknown) => (typeof v === "string" ? redactSecrets(v) : v));
  return typeof redacted === "object" && redacted !== null ? { ...redacted } : {};
}

export function buildReport(i: BuildInput): Report {
  const findings = i.findings.map(redactFinding);
  const graded = i.verdict === "graded";
  const points = graded ? score(findings) : null;
  // R5.3: requested stack wins; else detected; else both nginx and Next.js.
  const used: (Stack | "generic")[] = i.requested ? [i.requested] : i.detected ? [i.detected] : ["nginx", "nextjs"];
  return {
    tool: i.tool,
    target: redactSecrets(i.target),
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
    ...(i.extra ? { extra: redactExtra(i.extra) } : {}),
  };
}
