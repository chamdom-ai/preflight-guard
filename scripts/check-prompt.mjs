// R9.1–R9.3: required routing, answer-format and refusal rules must stay in the builder prompt.
import { readFileSync } from "node:fs";

const read = (path) => readFileSync(new URL(`../${path}`, import.meta.url), "utf8");
const prompt = read("agent/system-prompt.md");
const starters = read("agent/starter-messages.md");

const required = [
  ["prompt", prompt, ["run_preflight", "inspect_http_security", "scan_exposed_assets", "check_legal_compliance", "scan_public_repo", "analyze_config"]],
  ["prompt", prompt, ["면책 문구", "종합 등급", "4개 영역", "Top 3", "수정 코드", "측정 불가"]],
  ["prompt", prompt, ["도구를 호출하지 않고", "SQL 인젝션", "XSS", "무차별 대입", "비침습"]],
  ["prompt", prompt, ["BLOCKED_TARGET", "RATE_LIMITED", "INPUT_TOO_LARGE"]],
  ["starters", starters, ["https://example.com 런칭 전 보안 점검해줘", "https://class.chamdom.ai 개인정보 고지랑 보안 헤더 같이 봐줘", "next.config.js"]],
];

const missing = required.flatMap(([file, text, needles]) => needles.filter((n) => !text.includes(n)).map((n) => `${file}: ${n}`));
if (missing.length) {
  console.error(`missing:\n${missing.join("\n")}`);
  process.exit(1);
}
console.log(`ok: ${required.reduce((n, [, , needles]) => n + needles.length, 0)} rules present`);
