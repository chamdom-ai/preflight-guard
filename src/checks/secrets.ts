import type { Severity } from "../core/types.js";

export interface SecretHit {
  type: string;
  severity: Severity;
  status: "fail" | "warn";
  source: string;
  line: number;
  column: number;
  masked: string;
}

interface Pattern {
  type: string;
  label: string;
  re: RegExp;
  status: "fail" | "warn";
  severity: Severity;
  accept?: (token: string) => boolean;
}

const hasDigit = (t: string) => /\d/.test(t);

function jwtRole(token: string): string | null {
  const payload = token.split(".")[1];
  if (!payload) return null;
  try {
    const json = JSON.parse(Buffer.from(payload, "base64url").toString("utf8")) as { role?: unknown };
    return typeof json.role === "string" ? json.role : null;
  } catch {
    return null;
  }
}

/** Order is the reporting order (requirements §4.2). */
export const SECRET_PATTERNS: readonly Pattern[] = [
  { type: "openai", label: "OpenAI API 키", re: /\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{40,}/g, status: "fail", severity: "critical", accept: hasDigit },
  { type: "openai", label: "OpenAI API 키", re: /\bsk-[A-Za-z0-9]{48}\b/g, status: "fail", severity: "critical", accept: (t) => hasDigit(t) && /[a-z]/.test(t) && /[A-Z]/.test(t) },
  { type: "anthropic", label: "Anthropic API 키", re: /\bsk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_-]{80,}/g, status: "fail", severity: "critical" },
  { type: "stripe", label: "Stripe 비밀 키", re: /\b(?:sk|rk)_live_[A-Za-z0-9]{20,}\b/g, status: "fail", severity: "critical", accept: hasDigit },
  { type: "github", label: "GitHub 토큰", re: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b/g, status: "fail", severity: "critical", accept: hasDigit },
  { type: "github", label: "GitHub 토큰", re: /\bgithub_pat_[A-Za-z0-9_]{60,}\b/g, status: "fail", severity: "critical" },
  { type: "aws", label: "AWS 액세스 키", re: /\bAKIA[0-9A-Z]{16}\b/g, status: "fail", severity: "critical", accept: (t) => t !== "AKIAIOSFODNN7EXAMPLE" },
  { type: "slack", label: "Slack 토큰", re: /\bxox[baprs]-[A-Za-z0-9-]{10,}/g, status: "fail", severity: "critical", accept: hasDigit },
  { type: "private_key", label: "PEM 개인키", re: /-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----/g, status: "fail", severity: "critical" },
  {
    type: "supabase_service_role",
    label: "Supabase service_role 키",
    re: /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/g,
    status: "fail",
    severity: "critical",
    accept: (t) => jwtRole(t) === "service_role",
  },
  { type: "google_api_key", label: "Google API 키", re: /\bAIza[0-9A-Za-z_-]{35}\b/g, status: "warn", severity: "medium" },
];

export const SECRET_LABELS: Record<string, string> = Object.fromEntries(SECRET_PATTERNS.map((p) => [p.type, p.label]));

const MAX_HITS_PER_PATTERN = 20;

export function maskSecret(raw: string): string {
  return `${raw.slice(0, 4)}…(${raw.length}자)`;
}

export const PEM_MASK = "[PEM 개인키 가림]";
const PEM_BLOCK = /-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----[\s\S]*?(?:-----END (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----|$)/g;

/** Replaces every recognized token in report-bound text with its mask; a PEM key is removed whole (to the end when unterminated). */
export function redactSecrets(text: string): string {
  let out = text.replace(PEM_BLOCK, PEM_MASK);
  for (const p of SECRET_PATTERNS) out = out.replace(p.re, (token) => (!p.accept || p.accept(token) ? maskSecret(token) : token));
  return out;
}

function lineCol(text: string, index: number): { line: number; column: number } {
  let line = 1;
  let lastBreak = -1;
  for (let i = text.indexOf("\n"); i !== -1 && i < index; i = text.indexOf("\n", i + 1)) {
    line++;
    lastBreak = i;
  }
  return { line, column: index - lastBreak };
}

/** Deterministic: pattern order, then position. The raw token never leaves this function. */
export function findSecrets(text: string, source: string): SecretHit[] {
  const hits: SecretHit[] = [];
  const seen = new Set<string>();
  for (const p of SECRET_PATTERNS) {
    let count = 0;
    for (const m of text.matchAll(p.re)) {
      const token = m[0];
      if (p.accept && !p.accept(token)) continue;
      const key = `${p.type}:${token}`;
      if (seen.has(key)) continue;
      seen.add(key);
      const { line, column } = lineCol(text, m.index);
      hits.push({ type: p.type, severity: p.severity, status: p.status, source, line, column, masked: maskSecret(token) });
      if (++count >= MAX_HITS_PER_PATTERN) break;
    }
  }
  return hits;
}
