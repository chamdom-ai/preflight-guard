// R10.4: fail when a submission file contains a password, API key or token pattern.
// Usage: node scripts/check-secrets-file.mjs <file.pdf|file.md> [...]
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";

const PATTERNS = [
  ["OpenAI key", /\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{40,}|\bsk-[A-Za-z0-9]{48}\b/],
  ["Anthropic key", /\bsk-ant-[A-Za-z0-9_-]{40,}/],
  ["Stripe key", /\b(?:sk|rk)_live_[A-Za-z0-9]{20,}/],
  ["GitHub token", /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b|\bgithub_pat_[A-Za-z0-9_]{60,}/],
  ["AWS key", /\bAKIA[0-9A-Z]{16}\b/],
  ["Slack token", /\bxox[baprs]-[A-Za-z0-9-]{10,}/],
  ["Google API key", /\bAIza[0-9A-Za-z_-]{35}\b/],
  ["PEM private key", /-----BEGIN [A-Z ]*PRIVATE KEY-----/],
  ["JWT", /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/],
  ["password assignment", /(?:password|passwd|비밀번호)\s*[:=]\s*\S{4,}/i],
  ["bearer token", /\bBearer\s+[A-Za-z0-9._-]{20,}/],
];

/** PDF text via pdftotext when available, else the raw bytes (catches uncompressed text streams). */
function textOf(path) {
  if (path.toLowerCase().endsWith(".pdf")) {
    try {
      return execFileSync("pdftotext", ["-layout", path, "-"], { encoding: "utf8" });
    } catch {
      return readFileSync(path, "latin1");
    }
  }
  return readFileSync(path, "utf8");
}

const files = process.argv.slice(2);
if (files.length === 0) {
  console.error("usage: node scripts/check-secrets-file.mjs <file> [...]");
  process.exit(2);
}
let found = 0;
for (const file of files) {
  const text = textOf(file);
  for (const [label, re] of PATTERNS) {
    if (re.test(text)) {
      console.error(`${file}: ${label} 패턴 발견`);
      found++;
    }
  }
}
if (found) process.exit(1);
console.log(`ok: ${files.length}개 파일에서 비밀 패턴 없음`);
