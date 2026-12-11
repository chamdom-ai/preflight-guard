import { LIMITS } from "../core/constants.js";
import { type Finding, type Severity, type Status, ToolError } from "../core/types.js";
import { secretFindings } from "./exposed-assets.js";
import { findSecrets } from "./secrets.js";

export type ConfigKind = "nextjs" | "nginx";

function mk(
  id: string,
  area: Finding["area"],
  title: string,
  status: Status,
  severity: Severity,
  evidence: string,
  recommendation: string | null,
  fixKeys: string[],
  value: string | null = null,
): Finding {
  const actionable = status === "fail" || status === "warn";
  return { id, area, title, status, severity, value, evidence, recommendation: actionable ? recommendation : null, fixKeys: actionable ? fixKeys : [] };
}

const NGINX_SIGNAL = /\bserver\s*\{|\blocation\s+[^{;]{0,200}\{|\badd_header\s+\S|\blisten\s+\d+/;
const NEXT_SIGNAL = /module\.exports|export\s+default|nextConfig|NextConfig|async\s+headers\s*\(|images\s*:\s*\{/;

export function detectConfigKind(content: string): ConfigKind | null {
  // Judge only active code: nginx `#` comments go first (so a `/*` inside them is inert), then JS comments
  // (so `// server { … }` does not count). Next.js signals use JS comment rules only.
  if (NGINX_SIGNAL.test(stripJsComments(stripNginxComments(content)))) return "nginx";
  if (NEXT_SIGNAL.test(stripJsComments(content))) return "nextjs";
  return null;
}

/** Text inside the bracket or brace opening at `open`, skipping quoted strings; to the end when unbalanced (linear). */
function enclosed(content: string, open: number): string {
  let depth = 0;
  let quote = "";
  for (let i = open; i < content.length; i++) {
    const c = content[i];
    if (quote) {
      if (c === "\\") i++;
      else if (c === quote) quote = "";
    } else if (c === '"' || c === "'" || c === "`") quote = c;
    else if (c === "[" || c === "{") depth++;
    else if (c === "]" || c === "}") {
      depth--;
      if (depth === 0) return content.slice(open + 1, i);
    }
  }
  return content.slice(open + 1);
}

const IDENT = /[\w$]/;

/** Body of the first `key: [` / `"key": {` property outside string literals, or "" when absent (linear). */
function propertyBody(content: string, key: string, opener: "[" | "{"): string {
  let quote = "";
  for (let i = 0; i < content.length; i++) {
    const c = content[i]!;
    if (quote) {
      if (c === "\\") i++;
      else if (c === quote) quote = "";
      continue;
    }
    let end: number;
    if (c === '"' || c === "'" || c === "`") {
      if (!(content.startsWith(key, i + 1) && content[i + 1 + key.length] === c)) {
        quote = c;
        continue;
      }
      end = i + 2 + key.length;
    } else if (content.startsWith(key, i) && !IDENT.test(content[i - 1] ?? "") && !IDENT.test(content[i + key.length] ?? "")) {
      end = i + key.length;
    } else {
      continue;
    }
    let j = end;
    while (/\s/.test(content[j] ?? "")) j++;
    if (content[j] === ":") {
      j++;
      while (/\s/.test(content[j] ?? "")) j++;
      if (content[j] === opener) return enclosed(content, j);
    }
    i = end - 1;
  }
  return "";
}

/** Value assigned to a header name in either config style, or null when the header is never set. */
function headerValue(content: string, kind: ConfigKind, name: string): string | null {
  const escaped = name.replace(/-/g, "\\-");
  if (kind === "nginx") {
    // Each branch starts on a distinct character and is bounded by the 100 KB input cap, so a missing `;` stays linear.
    const m = new RegExp(`add_header\\s+["']?${escaped}["']?\\s+(?:"([^"]{0,100000})"|'([^']{0,100000})'|([^\\s;"'][^;]{0,100000}))`, "i").exec(content);
    if (!m) return null;
    if (m[1] !== undefined || m[2] !== undefined) return m[1] ?? m[2]!;
    // trim + an end-anchored test instead of /\s+always\s*$/, which backtracks quadratically on long whitespace runs.
    const value = (m[3] ?? "").trim();
    return /\salways$/i.test(value) ? value.slice(0, -6).trim() : value;
  }
  const m = new RegExp(`["'\`]${escaped}["'\`][ \\t]{0,20},?\\s{0,40}(?:value\\s{0,10}:\\s{0,10})?(?:"([^"]{0,100000})"|'([^']{0,100000})'|\`([^\`]{0,100000})\`)`, "i").exec(content);
  if (m) return m[1] ?? m[2] ?? m[3] ?? "";
  return new RegExp(`["'\`]${escaped}["'\`]`, "i").test(content) ? "" : null;
}

/** Removes `#` comments outside quotes so commented-out directives do not count (linear). */
function stripNginxComments(content: string): string {
  return content
    .split("\n")
    .map((line) => {
      let quote = "";
      for (let i = 0; i < line.length; i++) {
        const c = line[i]!;
        if (quote) {
          if (c === quote && line[i - 1] !== "\\") quote = "";
        } else if (c === '"' || c === "'") quote = c;
        else if (c === "#") return line.slice(0, i);
      }
      return line;
    })
    .join("\n");
}

/** Removes `//` and block comments outside string literals (linear; regex literals are not special-cased). */
function stripJsComments(content: string): string {
  let out = "";
  let i = 0;
  let quote = "";
  while (i < content.length) {
    const c = content[i]!;
    if (quote) {
      out += c;
      if (c === "\\") {
        out += content[i + 1] ?? "";
        i += 2;
        continue;
      }
      if (c === quote) quote = "";
      i++;
    } else if (c === '"' || c === "'" || c === "`") {
      quote = c;
      out += c;
      i++;
    } else if (c === "/" && content[i + 1] === "/") {
      const end = content.indexOf("\n", i);
      i = end === -1 ? content.length : end;
    } else if (c === "/" && content[i + 1] === "*") {
      const end = content.indexOf("*/", i + 2);
      i = end === -1 ? content.length : end + 2;
    } else {
      out += c;
      i++;
    }
  }
  return out;
}

const HEADER_TITLES: Record<string, string> = {
  "header.hsts": "HSTS 설정",
  "header.csp": "CSP 설정",
  "header.clickjacking": "클릭재킹 방어 설정",
  "header.xcto": "X-Content-Type-Options 설정",
  "header.referrer": "Referrer-Policy 설정",
  "header.permissions": "Permissions-Policy 설정",
};

function headerFindings(content: string, kind: ConfigKind): Finding[] {
  const t = HEADER_TITLES;
  const hsts = headerValue(content, kind, "Strict-Transport-Security");
  const csp = headerValue(content, kind, "Content-Security-Policy");
  const cspRo = headerValue(content, kind, "Content-Security-Policy-Report-Only");
  const xfo = headerValue(content, kind, "X-Frame-Options");
  const xcto = headerValue(content, kind, "X-Content-Type-Options");
  const referrer = headerValue(content, kind, "Referrer-Policy");
  const permissions = headerValue(content, kind, "Permissions-Policy");
  const set = "설정 코드에 있음";
  const unset = "설정 코드에 없음";
  return [
    hsts !== null
      ? mk("header.hsts", "transport", t["header.hsts"]!, "pass", "medium", set, null, [], hsts)
      : mk("header.hsts", "transport", t["header.hsts"]!, "fail", "medium", unset, "Strict-Transport-Security 헤더를 추가하세요.", ["header.hsts"]),
    csp !== null
      ? /'unsafe-(inline|eval)'/.test(csp) && !/'nonce-|'sha(256|384|512)-/.test(csp)
        ? mk("header.csp", "transport", t["header.csp"]!, "warn", "low", "unsafe-inline/unsafe-eval 허용", "가능하면 nonce·hash 기반으로 바꾸세요.", ["header.csp"], csp)
        : mk("header.csp", "transport", t["header.csp"]!, "pass", "medium", set, null, [], csp)
      : cspRo !== null
        ? mk("header.csp", "transport", t["header.csp"]!, "warn", "medium", "Report-Only만 있음", "시험이 끝나면 Content-Security-Policy로 적용하세요.", ["header.csp"], cspRo)
        : mk("header.csp", "transport", t["header.csp"]!, "fail", "medium", unset, "Content-Security-Policy 헤더를 추가하세요.", ["header.csp"]),
    xfo !== null || (csp ?? "").toLowerCase().includes("frame-ancestors")
      ? mk("header.clickjacking", "transport", t["header.clickjacking"]!, "pass", "medium", set, null, [], xfo)
      : mk("header.clickjacking", "transport", t["header.clickjacking"]!, "fail", "medium", unset, "X-Frame-Options: DENY 또는 frame-ancestors를 추가하세요.", ["header.clickjacking"]),
    xcto !== null && /nosniff/i.test(xcto)
      ? mk("header.xcto", "transport", t["header.xcto"]!, "pass", "low", set, null, [], xcto)
      : mk("header.xcto", "transport", t["header.xcto"]!, "fail", "low", xcto === null ? unset : "nosniff가 아님", "X-Content-Type-Options: nosniff를 추가하세요.", ["header.xcto"], xcto),
    referrer === null
      ? mk("header.referrer", "transport", t["header.referrer"]!, "warn", "low", unset, "Referrer-Policy: strict-origin-when-cross-origin을 추가하세요.", ["header.referrer"])
      : /unsafe-url/i.test(referrer)
        ? mk("header.referrer", "transport", t["header.referrer"]!, "fail", "low", "unsafe-url 사용", "unsafe-url 대신 strict-origin-when-cross-origin을 쓰세요.", ["header.referrer"], referrer)
        : mk("header.referrer", "transport", t["header.referrer"]!, "pass", "low", set, null, [], referrer),
    permissions !== null
      ? mk("header.permissions", "transport", t["header.permissions"]!, "pass", "low", set, null, [], permissions)
      : mk("header.permissions", "transport", t["header.permissions"]!, "warn", "low", unset, "Permissions-Policy를 추가하세요.", ["header.permissions"]),
  ];
}

function corsFinding(content: string, kind: ConfigKind): Finding {
  const origin = headerValue(content, kind, "Access-Control-Allow-Origin");
  const credentials = headerValue(content, kind, "Access-Control-Allow-Credentials");
  const reflects = kind === "nginx" && origin !== null && /\$http_origin/.test(origin);
  const risky = origin !== null && (origin.trim() === "*" || reflects) && /true/i.test(credentials ?? "");
  return risky
    ? mk("header.cors", "transport", "CORS 설정", "fail", "high", "와일드카드·Origin 반사와 자격 증명을 함께 허용", "허용 출처를 명시 목록으로 바꾸고 자격 증명과 와일드카드를 함께 쓰지 마세요.", ["header.cors"], `${origin} + credentials`)
    : mk("header.cors", "transport", "CORS 설정", "pass", "high", origin === null ? "CORS 헤더 설정 없음" : "위험한 조합 없음", null, [], origin);
}

function nextFindings(content: string): Finding[] {
  // Only entries of images.remotePatterns / images.domains count, and only the host part of a URL entry.
  const images = propertyBody(content, "images", "{");
  const patterns = propertyBody(images, "remotePatterns", "[");
  const domains = propertyBody(images, "domains", "[");
  const wildcardImages =
    /["']?hostname["']?\s*:\s*["'`][^"'`\n]{0,253}\*/.test(patterns) || /["'`]https?:\/\/[^"'`/\s]{0,253}\*/.test(patterns) || /["'`][^"'`\n]{0,253}\*/.test(domains);
  const svg = /dangerouslyAllowSVG\s*:\s*true/.test(content);
  const poweredOff = /poweredByHeader\s*:\s*false/.test(content);
  const sourceMaps = /productionBrowserSourceMaps\s*:\s*true/.test(content);
  return [
    wildcardImages
      ? mk("config.next.images", "transport", "이미지 최적화 원격 호스트", "warn", "medium", "remotePatterns/domains에 와일드카드 호스트", "이미지를 가져올 호스트를 명시적으로 제한하세요(이미지 프록시 악용 방지).", ["config.next.images"])
      : mk("config.next.images", "transport", "이미지 최적화 원격 호스트", "pass", "medium", "와일드카드 호스트 없음", null, []),
    svg
      ? mk("config.next.svg", "transport", "SVG 이미지 허용", "warn", "medium", "dangerouslyAllowSVG: true", "SVG를 허용해야 하면 contentSecurityPolicy와 contentDispositionType: 'attachment'를 함께 설정하세요.", ["config.next.svg"])
      : mk("config.next.svg", "transport", "SVG 이미지 허용", "pass", "medium", "비활성", null, []),
    poweredOff
      ? mk("header.disclosure", "transport", "X-Powered-By 노출", "pass", "low", "poweredByHeader: false", null, [])
      : mk("header.disclosure", "transport", "X-Powered-By 노출", "warn", "low", "poweredByHeader를 끄지 않음(X-Powered-By: Next.js)", "poweredByHeader: false를 추가하세요.", ["header.disclosure"]),
    sourceMaps
      ? mk("path.sourcemap", "exposure", "프로덕션 소스맵", "warn", "medium", "productionBrowserSourceMaps: true", "프로덕션 브라우저 소스맵을 끄세요.", ["path.sourcemap"])
      : mk("path.sourcemap", "exposure", "프로덕션 소스맵", "pass", "medium", "비활성", null, []),
  ];
}

function nginxFindings(content: string): Finding[] {
  const tokensOff = /server_tokens\s+off\s*;/.test(content);
  const autoindex = /autoindex\s+on\s*;/.test(content);
  const protocols = /ssl_protocols\s+([^;]*);/.exec(content)?.[1] ?? null;
  const legacy = protocols !== null && /\b(SSLv\d|TLSv1(\.1)?)(?![.\d])/.test(protocols);
  const listens80 = /listen\s+(\[::\]:)?80\b/.test(content);
  const redirects = /return\s+30[18]\s+https:\/\/|rewrite\s+\S+\s+https:\/\//.test(content);
  const dotfiles = [...content.matchAll(/location\s+~\*?\s+([^{]{0,200})\{([^}]{0,4000})\}/g)].some(
    (m) => (m[1] ?? "").includes("\\.") && /\bdeny\s+all/.test(m[2] ?? ""),
  );
  const addHeaders = [...content.matchAll(/add_header\s+(?:"[^"]{0,4000}"|'[^']{0,4000}'|[^;"']){0,500};/g)].map((m) => m[0]);
  const withoutAlways = addHeaders.filter((l) => !/\balways\s*;$/.test(l));
  return [
    tokensOff
      ? mk("header.disclosure", "transport", "nginx 버전 노출", "pass", "low", "server_tokens off", null, [])
      : mk("header.disclosure", "transport", "nginx 버전 노출", "warn", "low", "server_tokens off 없음", "http 블록에 server_tokens off;를 추가하세요.", ["header.disclosure"]),
    autoindex
      ? mk("config.nginx.autoindex", "exposure", "디렉터리 목록", "fail", "medium", "autoindex on", "autoindex를 끄세요.", ["config.nginx.autoindex"])
      : mk("config.nginx.autoindex", "exposure", "디렉터리 목록", "pass", "medium", "비활성", null, []),
    protocols === null
      ? mk("tls.version", "transport", "ssl_protocols", "info", "high", "ssl_protocols 지정 없음(nginx 기본값 사용)", null, [])
      : legacy
        ? mk("tls.version", "transport", "ssl_protocols", "fail", "high", "TLS 1.1 이하 허용", "ssl_protocols TLSv1.2 TLSv1.3;으로 제한하세요.", ["tls.version"], protocols.trim())
        : mk("tls.version", "transport", "ssl_protocols", "pass", "high", "TLS 1.2 이상만 허용", null, [], protocols.trim()),
    !listens80
      ? mk("https.enforce", "transport", "HTTP→HTTPS 리다이렉트", "info", "medium", "80 포트 server 블록 없음", null, [])
      : redirects
        ? mk("https.enforce", "transport", "HTTP→HTTPS 리다이렉트", "pass", "medium", "80 → https 리다이렉트 있음", null, [])
        : mk("https.enforce", "transport", "HTTP→HTTPS 리다이렉트", "warn", "medium", "80 포트를 듣지만 https 리다이렉트가 없음", "listen 80 블록에 return 301 https://$host$request_uri;를 넣으세요.", ["https.redirect"]),
    dotfiles
      ? mk("path.dotfiles", "exposure", "점 파일 접근 차단", "pass", "medium", "점 파일 deny location 있음", null, [])
      : mk("path.dotfiles", "exposure", "점 파일 접근 차단", "warn", "medium", ".env·.git 같은 점 파일 차단 location 없음", "location ~ /\\.(?!well-known) { deny all; }를 추가하세요.", ["path.dotfiles"]),
    withoutAlways.length
      ? mk("config.nginx.always", "transport", "add_header always", "warn", "low", `always 없는 add_header ${withoutAlways.length}개(오류 응답에는 헤더가 빠짐)`, "보안 헤더 add_header 끝에 always를 붙이세요.", ["config.nginx.always"])
      : mk("config.nginx.always", "transport", "add_header always", "pass", "low", addHeaders.length ? "모든 add_header에 always" : "add_header 없음", null, []),
  ];
}

export interface ConfigAnalysis {
  kind: ConfigKind;
  findings: Finding[];
}

/** R6: static analysis only — no network. */
export function analyzeConfig(content: string, kind?: ConfigKind, source = "config"): ConfigAnalysis {
  if (Buffer.byteLength(content, "utf8") > LIMITS.configBytes) {
    throw new ToolError("INPUT_TOO_LARGE", `설정 코드는 ${LIMITS.configBytes.toLocaleString("en-US")}바이트까지 받을 수 있습니다.`);
  }
  const detected = content.trim() ? (kind ?? detectConfigKind(content)) : null;
  if (!detected) {
    throw new ToolError("UNSUPPORTED_CONFIG", "지원하는 설정은 next.config.js(mjs/ts)와 nginx.conf입니다. kind 인자로 종류를 지정할 수도 있습니다.");
  }
  // Secrets are searched in the raw text: a key inside a comment is still a leak.
  const hits = findSecrets(content, source);
  const code = detected === "nginx" ? stripNginxComments(content) : stripJsComments(content);
  return {
    kind: detected,
    findings: [
      ...headerFindings(code, detected),
      corsFinding(code, detected),
      ...(detected === "nextjs" ? nextFindings(code) : nginxFindings(code)),
      ...(hits.length ? secretFindings(hits) : []),
    ],
  };
}
