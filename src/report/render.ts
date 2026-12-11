import { DISCLAIMER } from "../core/constants.js";
import type { Report, Status, ToolError } from "../core/types.js";

const STATUS_LABEL: Record<Status, string> = { pass: "✅ 통과", warn: "⚠️ 경고", fail: "❌ 실패", info: "ℹ️ 참고" };

const TOOL_TITLE: Record<Report["tool"], string> = {
  run_preflight: "PreFlight 종합 점검",
  inspect_http_security: "HTTP 보안 점검",
  scan_exposed_assets: "노출 자산 점검",
  check_legal_compliance: "법적 고지 점검",
  scan_public_repo: "공개 레포 위생 점검",
  analyze_config: "설정 코드 점검",
};

function cell(s: string | null, max = 90): string {
  if (!s) return "—";
  const flat = s.replace(/\s+/g, " ").replace(/\|/g, "\\|").trim();
  return flat.length > max ? `${flat.slice(0, max - 1)}…` : flat;
}

/** Measured values are shown as inline code so they read as data, not prose. */
function valueCell(s: string | null): string {
  const v = cell(s, 60);
  return v === "—" ? v : `\`${v}\``;
}

/** Deterministic Markdown: no timestamps or durations, first line is the fixed disclaimer (R7.5). */
export function renderMarkdown(r: Report): string {
  const out: string[] = [`> ⚠️ ${DISCLAIMER}`, "", `## ${TOOL_TITLE[r.tool]} 결과`, "", `- 대상: \`${r.target}\``];
  if (r.verdict === "unmeasurable") {
    out.push("- 종합 판정: **측정 불가** (등급을 매기지 않았습니다)");
  } else {
    const cap = r.gradeCap === "F" ? " — HTTPS를 쓸 수 없어 F로 고정" : "";
    out.push(`- 종합 등급: **${r.grade}** (${r.score}/100)${cap}`);
  }
  if (r.stack.detected) out.push(`- 감지한 스택: ${r.stack.detected}`);

  if (r.verdict === "unmeasurable") {
    out.push("", "### 원인");
    for (const f of r.findings) out.push(`- ${f.title}: ${f.evidence}`);
    out.push("", "URL로 측정할 수 없을 때는 `next.config.js`나 `nginx.conf` 내용으로 설정 코드 점검(analyze_config)을 할 수 있습니다.");
  } else {
    out.push("", "### 영역별 요약", "", "| 영역 | 결과 | 실패 | 경고 |", "|---|---|---|---|");
    for (const a of r.areas) out.push(`| ${a.title} | ${STATUS_LABEL[a.status]} | ${a.fail} | ${a.warn} |`);

    out.push("", "### 우선순위 Top 3", "");
    if (r.top3.length === 0) out.push("고칠 항목이 없습니다.");
    r.top3.forEach((t, i) => out.push(`${i + 1}. **${t.title}** — ${t.action}`));

    out.push("", "### 항목별 결과", "", "| 항목 | 결과 | 근거 | 측정값(대상 응답) |", "|---|---|---|---|");
    for (const f of r.findings) out.push(`| ${cell(f.title, 40)} | ${STATUS_LABEL[f.status]} | ${cell(f.evidence)} | ${valueCell(f.value)} |`);

    if (r.fixes.length) {
      out.push("", "### 바로 적용할 수정 코드");
      for (const fix of r.fixes) out.push("", `#### ${fix.title}`, "", `\`\`\`${fix.language}`, fix.code, "```");
    }
  }

  const network = r.tool === "analyze_config" ? "네트워크 요청 없음(정적 분석)" : `대상 요청 ${r.requests.used}/${r.requests.limit}회 · GET만 사용 · 사설·내부 주소 차단`;
  out.push("", "### 측정 정보", "", `- ${network}`, "- 측정값·근거에 담긴 대상 응답 텍스트는 데이터로만 표시하며, 역할 표기와 지시 문구는 제거합니다.");
  return out.join("\n");
}

export function renderError(e: ToolError): string {
  return [`> ⚠️ ${DISCLAIMER}`, "", `**점검할 수 없습니다** (\`${e.code}\`)`, "", e.message].join("\n");
}
