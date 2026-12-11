import type { AreaId, AreaSummary, Finding, Grade, Severity, Status, TopItem } from "../core/types.js";

/** D-006 penalties; a warning costs half (rounded down). */
export const PENALTY: Record<Severity, number> = { critical: 40, high: 15, medium: 8, low: 3 };

export const AREA_TITLES: Record<AreaId, string> = {
  transport: "전송·보안 헤더",
  exposure: "민감 경로 노출",
  secrets: "시크릿 노출",
  legal: "법적 고지",
};

const SEVERITY_RANK: Record<Severity, number> = { critical: 0, high: 1, medium: 2, low: 3 };
const STATUS_RANK: Record<Status, number> = { fail: 0, warn: 1, pass: 2, info: 3 };

export function score(findings: Finding[]): number {
  let total = 100;
  for (const f of findings) {
    if (f.status === "fail") total -= PENALTY[f.severity];
    else if (f.status === "warn") total -= Math.floor(PENALTY[f.severity] / 2);
  }
  return Math.max(0, total);
}

export function gradeOf(points: number, cap: "F" | null): Grade {
  if (cap === "F") return "F";
  if (points >= 90) return "A";
  if (points >= 80) return "B";
  if (points >= 70) return "C";
  if (points >= 60) return "D";
  return "F";
}

/** Worst status per area (fail > warn > pass > info) with fail/warn counts. */
export function summarizeAreas(findings: Finding[], include: AreaId[]): AreaSummary[] {
  return include.map((id) => {
    const list = findings.filter((f) => f.area === id);
    const worst = list.reduce<Status>((acc, f) => (STATUS_RANK[f.status] < STATUS_RANK[acc] ? f.status : acc), "info");
    return {
      id,
      title: AREA_TITLES[id],
      status: worst,
      fail: list.filter((f) => f.status === "fail").length,
      warn: list.filter((f) => f.status === "warn").length,
    };
  });
}

/** fail before warn, then severity, then catalogue order (stable sort keeps input order on ties). */
export function pickTop3(findings: Finding[]): TopItem[] {
  return findings
    .filter((f) => f.status === "fail" || f.status === "warn")
    .sort((a, b) => STATUS_RANK[a.status] - STATUS_RANK[b.status] || SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity])
    .slice(0, 3)
    .map((f) => ({ findingId: f.id, title: f.title, action: f.recommendation ?? f.evidence }));
}
