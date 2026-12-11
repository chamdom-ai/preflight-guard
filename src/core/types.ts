export type ErrorCode =
  | "INVALID_URL"
  | "UNSUPPORTED_TARGET"
  | "BLOCKED_TARGET"
  | "RATE_LIMITED"
  | "BUSY"
  | "REPO_NOT_FOUND"
  | "GITHUB_RATE_LIMITED"
  | "UNSUPPORTED_CONFIG"
  | "INPUT_TOO_LARGE"
  | "INTERNAL";

export type Status = "pass" | "warn" | "fail" | "info";
export type Severity = "critical" | "high" | "medium" | "low";
export type AreaId = "transport" | "exposure" | "secrets" | "legal";
export type Stack = "nextjs" | "vercel" | "nginx" | "cloudflare" | "express";
export type Grade = "A" | "B" | "C" | "D" | "F";

export type ToolName =
  | "run_preflight"
  | "inspect_http_security"
  | "scan_exposed_assets"
  | "check_legal_compliance"
  | "scan_public_repo"
  | "analyze_config";

export interface Finding {
  id: string;
  area: AreaId;
  title: string;
  status: Status;
  severity: Severity;
  value: string | null;
  evidence: string;
  recommendation: string | null;
  fixKeys: string[];
}

export interface AreaSummary {
  id: AreaId;
  title: string;
  status: Status;
  fail: number;
  warn: number;
}

export interface TopItem {
  findingId: string;
  title: string;
  action: string;
}

export interface FixSnippet {
  key: string;
  stack: Stack | "generic";
  title: string;
  language: string;
  code: string;
}

export interface Report {
  tool: ToolName;
  target: string;
  disclaimer: string;
  verdict: "graded" | "unmeasurable";
  grade: Grade | null;
  score: number | null;
  gradeCap: "F" | null;
  areas: AreaSummary[];
  findings: Finding[];
  top3: TopItem[];
  fixes: FixSnippet[];
  stack: { detected: Stack | null; used: (Stack | "generic")[] };
  requests: { used: number; limit: number };
  measuredAt: string;
  durationMs: number;
  extra?: Record<string, unknown>;
}

export class ToolError extends Error {
  constructor(
    public readonly code: ErrorCode,
    message: string,
  ) {
    super(message);
    this.name = "ToolError";
  }
}
