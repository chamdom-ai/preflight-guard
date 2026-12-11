import type { Finding, Severity, Status } from "../core/types.js";
import type { FetchOutcome } from "../net/safe-fetch.js";
import { SECRET_LABELS, type SecretHit } from "./secrets.js";

export const SENSITIVE_PATHS = ["/.env", "/.git/HEAD", "/robots.txt", "/sitemap.xml"] as const;
export type SensitivePath = (typeof SENSITIVE_PATHS)[number];

function mk(
  id: string,
  area: Finding["area"],
  title: string,
  status: Status,
  severity: Severity,
  value: string | null,
  evidence: string,
  recommendation: string | null,
  fixKeys: string[],
): Finding {
  return { id, area, title, status, severity, value, evidence, recommendation, fixKeys };
}

function looksLikeHtml(o: FetchOutcome): boolean {
  return (o.headers["content-type"] ?? "").toLowerCase().includes("text/html") || /^\s*</.test(o.body);
}

function unmeasured(o: FetchOutcome): string {
  return o.skipped ? "요청 한도로 생략" : `측정 불가: ${o.error?.message ?? "응답 없음"}`;
}

const PATH_META: Record<SensitivePath, { id: string; title: string }> = {
  "/.env": { id: "path.env", title: "/.env 공개 여부" },
  "/.git/HEAD": { id: "path.git", title: "/.git 저장소 공개 여부" },
  "/robots.txt": { id: "info.robots", title: "robots.txt" },
  "/sitemap.xml": { id: "info.sitemap", title: "sitemap.xml" },
};

// Line-local whitespace only: `\s*` after `^` would rescan following blank lines from every line start.
const ENV_LINE = /^[ \t]*(?:export[ \t]+)?[A-Za-z_][A-Za-z0-9_]*[ \t]*=[ \t]*\S/gm;

/** R2.1: .env/.git count as exposed only when the content proves it (SPA catch-all HTML does not). */
export function judgePathResponse(path: SensitivePath, o: FetchOutcome): Finding {
  const { id, title } = PATH_META[path];
  // Only a 200 needs the body as proof; an unreadable 200 body proves neither exposure nor absence.
  if (o.status === null || (o.error && o.status === 200)) return mk(id, "exposure", title, "info", "low", null, unmeasured(o), null, []);
  const status = `HTTP ${o.status}`;
  if (path === "/robots.txt" || path === "/sitemap.xml") {
    const present = o.status === 200 && !looksLikeHtml(o);
    return mk(id, "exposure", title, "info", "low", status, present ? "있음" : "없음", null, []);
  }
  if (path === "/.env") {
    const plain = o.status === 200 && !looksLikeHtml(o);
    const lines = plain ? (o.body.match(ENV_LINE)?.length ?? 0) : 0;
    if (lines > 0) {
      return mk(id, "exposure", title, "fail", "critical", status, `환경변수 형식 줄 ${lines}개가 공개됨(값은 표시하지 않음)`, "웹 루트에서 .env를 제거하고 점 파일 접근을 차단한 뒤, 노출된 키를 모두 교체하세요.", ["path.dotfiles", "secret.rotate"]);
    }
    // A cut-off plain-text body without assignments in its prefix proves nothing either way.
    return plain && o.truncated
      ? mk(id, "exposure", title, "info", "low", status, "응답이 커서 앞부분만 확인함(판단 불가)", null, [])
      : mk(id, "exposure", title, "pass", "critical", status, "공개되지 않음", null, []);
  }
  const gitHead = o.status === 200 && /^(ref: refs\/|[0-9a-f]{40}\s*$)/m.test(o.body.trimStart()) && !looksLikeHtml(o);
  return gitHead
    ? mk(id, "exposure", title, "fail", "critical", status, ".git/HEAD가 공개됨(소스 전체 복원 가능)", "배포 산출물에서 .git을 빼고 점 파일 접근을 차단하세요.", ["path.dotfiles"])
    : mk(id, "exposure", title, "pass", "critical", status, "공개되지 않음", null, []);
}

const SOURCEMAP_TITLE = "공개 소스맵";

/** True when a (possibly cut-off) JSON prefix has `"sources": [` as a key of the top-level object (linear scan). */
function hasTopLevelSourcesArray(prefix: string): boolean {
  let depth = 0;
  let i = 0;
  while (i < prefix.length) {
    const c = prefix[i]!;
    if (c === '"') {
      let end = i + 1;
      while (end < prefix.length && prefix[end] !== '"') end += prefix[end] === "\\" ? 2 : 1;
      if (depth === 1 && prefix.slice(i, end + 1) === '"sources"' && /^\s*:\s*\[/.test(prefix.slice(end + 1, end + 64))) return true;
      i = end + 1;
      continue;
    }
    if (c === "{" || c === "[") depth++;
    else if (c === "}" || c === "]") depth--;
    i++;
  }
  return false;
}

/** Last sourceMappingURL comment of a bundle, resolved against the bundle URL. */
export function findSourceMapUrl(script: string, scriptUrl: string): string | null {
  const matches = [...script.slice(-4096).matchAll(/\/\/[#@]\s*sourceMappingURL\s*=\s*(\S+)/g)];
  const raw = matches.at(-1)?.[1];
  if (!raw) return null;
  if (raw.startsWith("data:")) return raw.slice(0, 40);
  try {
    return new URL(raw, scriptUrl).href;
  } catch {
    return null;
  }
}

export function judgeSourceMap(o: FetchOutcome, mapUrl: string): Finding {
  if (mapUrl.startsWith("data:")) {
    return mk("path.sourcemap", "exposure", SOURCEMAP_TITLE, "warn", "medium", "inline", "번들에 인라인 소스맵이 포함됨(원본 코드 노출)", "프로덕션 빌드에서 소스맵 생성을 끄거나 외부 공개를 막으세요.", ["path.sourcemap"]);
  }
  if (o.status === null || (o.error && o.status === 200)) return mk("path.sourcemap", "exposure", SOURCEMAP_TITLE, "info", "medium", mapUrl, unmeasured(o), null, []);
  let sources = -1;
  if (o.status === 200) {
    try {
      const json = JSON.parse(o.body) as { sources?: unknown };
      if (Array.isArray(json.sources)) sources = json.sources.length;
    } catch {
      if (o.truncated) {
        // Only a top-level `"sources": [` property proves a map; the word as a value or a nested key does not.
        if (!hasTopLevelSourcesArray(o.body)) return mk("path.sourcemap", "exposure", SOURCEMAP_TITLE, "info", "medium", mapUrl, "소스맵이 커서 앞부분만 확인함(판단 불가)", null, []);
        sources = 0;
      }
    }
  }
  return sources >= 0
    ? mk("path.sourcemap", "exposure", SOURCEMAP_TITLE, "warn", "medium", mapUrl, sources > 0 ? `소스맵 공개(원본 파일 ${sources}개)` : "소스맵 공개", "프로덕션 빌드에서 소스맵 생성을 끄거나 외부 공개를 막으세요.", ["path.sourcemap"])
    : mk("path.sourcemap", "exposure", SOURCEMAP_TITLE, "pass", "medium", mapUrl, `소스맵 비공개(HTTP ${o.status})`, null, []);
}

export function sourceMapNotReferenced(scanned: number): Finding {
  return scanned > 0
    ? mk("path.sourcemap", "exposure", SOURCEMAP_TITLE, "pass", "medium", null, `번들 ${scanned}개에 sourceMappingURL 없음`, null, [])
    : mk("path.sourcemap", "exposure", SOURCEMAP_TITLE, "info", "medium", null, "점검한 번들 없음", null, []);
}

/** One finding per secret type (fixed order); a single pass finding when nothing was found. */
export function secretFindings(hits: SecretHit[], scannedCount = 0): Finding[] {
  if (hits.length === 0) {
    return [
      scannedCount > 0
        ? mk("secret.scan", "secrets", "번들 속 시크릿", "pass", "critical", null, `본문·스크립트 ${scannedCount}개에서 키 패턴 미발견`, null, [])
        : mk("secret.scan", "secrets", "번들 속 시크릿", "info", "critical", null, "점검한 본문·스크립트 없음", null, []),
    ];
  }
  const byType = new Map<string, SecretHit[]>();
  for (const h of hits) {
    const list = byType.get(h.type);
    if (list) list.push(h);
    else byType.set(h.type, [h]);
  }
  return [...byType.entries()].map(([type, list]) => {
    const first = list[0]!;
    const where = list
      .slice(0, 5)
      .map((h) => `${h.source}:${h.line}:${h.column} → ${h.masked}`)
      .join(", ");
    return mk(
      `secret.${type}`,
      "secrets",
      `번들 속 ${SECRET_LABELS[type] ?? type}`,
      first.status,
      first.severity,
      where,
      `${list.length}건 발견(키는 앞 4자리만 표시)`,
      first.status === "fail" ? "키를 즉시 폐기·재발급하고 서버 환경변수로 옮겨 서버에서만 호출하세요." : "공개용 키라면 HTTP 리퍼러·API 사용 제한을 설정하세요.",
      ["secret.rotate"],
    );
  });
}
