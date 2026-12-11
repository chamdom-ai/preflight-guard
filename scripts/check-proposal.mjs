// R10.1: the proposal must name what the implementation actually ships.
import { readFileSync } from "node:fs";

const text = readFileSync(new URL("../docs/proposal.md", import.meta.url), "utf8");
const required = [
  "run_preflight",
  "inspect_http_security",
  "scan_exposed_assets",
  "check_legal_compliance",
  "scan_public_repo",
  "analyze_config",
  "시나리오 A",
  "시나리오 B",
  "시나리오 C",
  "시나리오 D",
  "본 결과는 공개 응답 기반의 런칭 전 기초 점검이며, 정식 모의해킹이나 법적 인증을 대체하지 않습니다",
  "최대 10회",
  "BLOCKED_TARGET",
  "MCP 도구 (6종)",
];
const missing = required.filter((s) => !text.includes(s));
if (/도구\s*4종|결정론적\(Deterministic\) MCP 도구 4종/.test(text)) missing.push("stale: 도구 4종 표기");
if (missing.length) {
  console.error(`missing:\n${missing.join("\n")}`);
  process.exit(1);
}
console.log(`ok: ${required.length} items present`);
