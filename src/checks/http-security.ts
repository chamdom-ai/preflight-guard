import { PROBE_ORIGIN } from "../core/constants.js";
import type { Finding, Severity, Status } from "../core/types.js";
import type { FetchOutcome } from "../net/safe-fetch.js";
import { metaContent } from "./html.js";

type Spec = Pick<Finding, "id" | "title"> & { fixKeys: string[]; recommendation: string };

const SPEC = {
  tlsVersion: { id: "tls.version", title: "TLS 버전", fixKeys: ["tls.version"], recommendation: "TLS 1.2 이상만 허용하도록 서버·CDN 설정을 바꾸세요." },
  tlsCert: { id: "tls.cert", title: "TLS 인증서", fixKeys: ["tls.cert"], recommendation: "유효한 인증서로 교체하고 자동 갱신(예: Let's Encrypt)을 설정하세요." },
  https: { id: "https.enforce", title: "HTTPS 강제", fixKeys: ["https.redirect"], recommendation: "HTTP 요청을 HTTPS로 301 리다이렉트하세요." },
  hsts: { id: "header.hsts", title: "HSTS(Strict-Transport-Security)", fixKeys: ["header.hsts"], recommendation: "Strict-Transport-Security: max-age=31536000; includeSubDomains 를 추가하세요." },
  csp: { id: "header.csp", title: "콘텐츠 보안 정책(CSP)", fixKeys: ["header.csp"], recommendation: "Content-Security-Policy를 추가하세요. 먼저 Report-Only로 시험한 뒤 적용하면 안전합니다." },
  clickjacking: { id: "header.clickjacking", title: "클릭재킹 방어", fixKeys: ["header.clickjacking"], recommendation: "X-Frame-Options: DENY 또는 CSP frame-ancestors 'none' 을 추가하세요." },
  xcto: { id: "header.xcto", title: "X-Content-Type-Options", fixKeys: ["header.xcto"], recommendation: "X-Content-Type-Options: nosniff 를 추가하세요." },
  referrer: { id: "header.referrer", title: "Referrer-Policy", fixKeys: ["header.referrer"], recommendation: "Referrer-Policy: strict-origin-when-cross-origin 을 추가하세요." },
  permissions: { id: "header.permissions", title: "Permissions-Policy", fixKeys: ["header.permissions"], recommendation: "쓰지 않는 브라우저 기능을 Permissions-Policy로 끄세요(예: camera=(), microphone=(), geolocation=())." },
  cors: { id: "header.cors", title: "CORS 설정", fixKeys: ["header.cors"], recommendation: "Access-Control-Allow-Origin에 허용할 출처만 명시하고, 자격 증명과 와일드카드·반사를 함께 쓰지 마세요." },
  cookieSecure: { id: "cookie.secure", title: "쿠키 Secure 속성", fixKeys: ["cookie.flags"], recommendation: "모든 쿠키에 Secure 속성을 붙이세요." },
  cookieHttpOnly: { id: "cookie.httponly", title: "세션 쿠키 HttpOnly", fixKeys: ["cookie.flags"], recommendation: "세션·인증 쿠키에 HttpOnly를 붙여 스크립트 접근을 막으세요." },
  cookieSameSite: { id: "cookie.samesite", title: "쿠키 SameSite 속성", fixKeys: ["cookie.flags"], recommendation: "쿠키에 SameSite=Lax(또는 Strict)를 지정하세요." },
  disclosure: { id: "header.disclosure", title: "서버 버전 노출", fixKeys: ["header.disclosure"], recommendation: "Server·X-Powered-By 헤더의 버전 정보를 숨기세요." },
} satisfies Record<string, Spec>;

function mk(spec: Spec, status: Status, severity: Severity, value: string | null, evidence: string): Finding {
  return {
    id: spec.id,
    area: "transport",
    title: spec.title,
    status,
    severity,
    value,
    evidence,
    recommendation: status === "pass" || status === "info" ? null : spec.recommendation,
    fixKeys: status === "pass" || status === "info" ? [] : spec.fixKeys,
  };
}

const MODERN_TLS: Record<string, true> = { "TLSv1.2": true, "TLSv1.3": true };

/** Version and certificate findings from the final hop alone. */
function finalTlsFindings(https: FetchOutcome): [Finding, Finding] {
  const kind = https.error?.kind;
  if (https.tls) {
    const proto = https.tls.protocol ?? "알 수 없음";
    const version = MODERN_TLS[proto] ? mk(SPEC.tlsVersion, "pass", "high", proto, `${proto} 협상`) : mk(SPEC.tlsVersion, "fail", "high", proto, `${proto}로 협상됨(TLS 1.1 이하)`);
    const days = https.tls.daysRemaining;
    const cert =
      days === null
        ? mk(SPEC.tlsCert, "warn", "medium", null, "인증서 만료일을 읽지 못함(측정 불가)")
        : days < 0
          ? mk(SPEC.tlsCert, "fail", "critical", https.tls.validTo, "인증서가 만료됨")
          : days <= 14
            ? mk(SPEC.tlsCert, "warn", "medium", https.tls.validTo, `만료까지 ${days}일 남음`)
            : mk(SPEC.tlsCert, "pass", "critical", https.tls.validTo, `만료까지 ${days}일`);
    return [version, cert];
  }
  const msg = https.error?.message ?? "응답 없음";
  switch (kind) {
    case "tls-cert":
      return [mk(SPEC.tlsVersion, "info", "high", null, "인증서 오류로 미측정"), mk(SPEC.tlsCert, "fail", "critical", null, msg)];
    case "tls-protocol":
    case "tls-handshake":
      return [mk(SPEC.tlsVersion, "fail", "high", null, msg), mk(SPEC.tlsCert, "info", "critical", null, "TLS 협상 실패로 미측정")];
    case "refused":
      return [mk(SPEC.tlsVersion, "info", "high", null, "443 포트 미제공"), mk(SPEC.tlsCert, "info", "critical", null, "443 포트 미제공")];
    default:
      if (https.skipped) {
        return [mk(SPEC.tlsVersion, "info", "high", null, "요청 한도로 생략"), mk(SPEC.tlsCert, "info", "critical", null, "요청 한도로 생략")];
      }
      return [mk(SPEC.tlsVersion, "warn", "low", null, `측정 불가: ${msg}`), mk(SPEC.tlsCert, "warn", "medium", null, `측정 불가: ${msg}`)];
  }
}

function tlsFindings(https: FetchOutcome): Finding[] {
  const [version, cert] = finalTlsFindings(https);
  // A legacy hop is measured evidence on its own; the certificate still comes from the final hop.
  const hop = https.legacyTlsHop;
  if (!hop) return [version, cert];
  const hopFinding = mk(SPEC.tlsVersion, "fail", "high", `${hop.protocol} @ ${new URL(hop.url).host}`, `리다이렉트 중간 단계에서 ${hop.protocol}로 협상됨(TLS 1.1 이하)`);
  const finalPlain = !https.tls && !https.error && !https.skipped;
  return [hopFinding, finalPlain ? mk(SPEC.tlsCert, "info", "critical", null, "최종 응답이 HTTPS가 아니어서 인증서 미측정") : cert];
}

function httpsEnforce(https: FetchOutcome, http: FetchOutcome): Finding {
  const s = http.status;
  if (https.error?.kind === "refused" && s !== null && s >= 200 && s < 300) {
    return mk(SPEC.https, "fail", "critical", `HTTP ${s}`, "443 연결 거부, HTTP로만 제공(HTTPS 미제공)");
  }
  if (s === null) {
    if (http.error?.kind === "refused") return mk(SPEC.https, "pass", "high", null, "80 포트 미제공(HTTPS만 제공)");
    if (http.skipped) return mk(SPEC.https, "info", "high", null, "요청 한도로 생략");
    return mk(SPEC.https, "warn", "low", null, `HTTP 측정 불가: ${http.error?.message ?? "응답 없음"}`);
  }
  const location = absoluteLocation(http.headers.location ?? "", http.finalUrl);
  if (s >= 300 && s < 400) {
    return location.toLowerCase().startsWith("https://")
      ? mk(SPEC.https, "pass", "high", `${s} → ${location}`, "HTTP 요청을 HTTPS로 리다이렉트")
      : mk(SPEC.https, "warn", "low", location ? `${s} → ${location}` : `HTTP ${s}`, location ? "HTTP 리다이렉트가 HTTPS로 가지 않음" : "리다이렉트에 Location 헤더가 없음");
  }
  if (s >= 200 && s < 300) return mk(SPEC.https, "fail", "high", `HTTP ${s}`, "HTTP로 콘텐츠를 제공함(HTTPS 강제 안 됨)");
  return mk(SPEC.https, "warn", "low", `HTTP ${s}`, `HTTP 요청이 ${s}로 응답`);
}

/** Location resolved against the probed URL, so a relative redirect is judged and shown like an absolute one. */
function absoluteLocation(location: string, base: string): string {
  if (!location) return "";
  try {
    return new URL(location, base).href;
  } catch {
    return location;
  }
}

const HSTS_MIN = 15_552_000;

function directives(policy: string, name: string): string | null {
  for (const part of policy.split(";")) {
    const [key, ...rest] = part.trim().split(/\s+/);
    if (key?.toLowerCase() === name) return rest.join(" ");
  }
  return null;
}

function cspFinding(h: Record<string, string>, body: string): Finding {
  const header = h["content-security-policy"];
  const meta = header ? null : metaContent(body, "content-security-policy");
  const policy = header ?? meta;
  if (!policy) {
    return h["content-security-policy-report-only"]
      ? mk(SPEC.csp, "warn", "medium", h["content-security-policy-report-only"]!, "Report-Only만 있어 차단하지 않음")
      : mk(SPEC.csp, "fail", "medium", null, "CSP 헤더 없음");
  }
  const scriptSrc = (directives(policy, "script-src") ?? directives(policy, "default-src") ?? "").toLowerCase();
  const nonceOrHash = /'nonce-|'sha(256|384|512)-|'strict-dynamic'/.test(scriptSrc);
  const where = header ? "헤더" : "meta 태그";
  if ((scriptSrc.includes("'unsafe-inline'") && !nonceOrHash) || scriptSrc.includes("'unsafe-eval'")) {
    return mk(SPEC.csp, "warn", "low", policy, `CSP(${where})에 unsafe-inline/unsafe-eval 허용`);
  }
  return mk(SPEC.csp, "pass", "medium", policy, `CSP 적용(${where})`);
}

interface Cookie {
  name: string;
  secure: boolean;
  httpOnly: boolean;
  sameSite: string | null;
}

function parseCookies(raw: string[]): Cookie[] {
  return raw.map((line) => {
    const [pair, ...attrs] = line.split(";");
    const lower = attrs.map((a) => a.trim().toLowerCase());
    const ss = lower.find((a) => a.startsWith("samesite"));
    return {
      name: (pair ?? "").split("=")[0]!.trim(),
      secure: lower.includes("secure"),
      httpOnly: lower.includes("httponly"),
      sameSite: ss ? (ss.split("=")[1] ?? "").trim() : null,
    };
  });
}

const SESSION_LIKE = /(sess|sid|token|auth|jwt|login)/i;

function cookieFindings(raw: string[]): Finding[] {
  const cookies = parseCookies(raw).sort((a, b) => a.name.localeCompare(b.name));
  if (cookies.length === 0) {
    return [
      mk(SPEC.cookieSecure, "info", "medium", null, "쿠키 없음"),
      mk(SPEC.cookieHttpOnly, "info", "medium", null, "쿠키 없음"),
      mk(SPEC.cookieSameSite, "info", "low", null, "쿠키 없음"),
    ];
  }
  const names = (list: Cookie[]) => list.map((c) => c.name).join(", ");
  const insecure = cookies.filter((c) => !c.secure);
  const sessionNoHttpOnly = cookies.filter((c) => SESSION_LIKE.test(c.name) && !c.httpOnly);
  const noneWithoutSecure = cookies.filter((c) => c.sameSite === "none" && !c.secure);
  const noSameSite = cookies.filter((c) => c.sameSite === null);
  return [
    insecure.length
      ? mk(SPEC.cookieSecure, "fail", "medium", names(insecure), `Secure 없는 쿠키 ${insecure.length}개`)
      : mk(SPEC.cookieSecure, "pass", "medium", names(cookies), "모든 쿠키에 Secure"),
    sessionNoHttpOnly.length
      ? mk(SPEC.cookieHttpOnly, "fail", "medium", names(sessionNoHttpOnly), "세션·인증 쿠키에 HttpOnly 없음")
      : mk(SPEC.cookieHttpOnly, "pass", "medium", null, "세션성 쿠키에 HttpOnly 적용(또는 세션성 쿠키 없음)"),
    noneWithoutSecure.length
      ? mk(SPEC.cookieSameSite, "fail", "medium", names(noneWithoutSecure), "SameSite=None인데 Secure 없음")
      : noSameSite.length
        ? mk(SPEC.cookieSameSite, "warn", "low", names(noSameSite), `SameSite 미지정 쿠키 ${noSameSite.length}개`)
        : mk(SPEC.cookieSameSite, "pass", "low", null, "모든 쿠키에 SameSite 지정"),
  ];
}

function headerFindings(o: FetchOutcome, mode: "https" | "http-fallback"): Finding[] {
  const h = o.headers;
  const hsts = h["strict-transport-security"];
  const maxAge = hsts ? Number(/max-age\s*=\s*"?(\d+)/i.exec(hsts)?.[1] ?? NaN) : NaN;
  const hstsFinding =
    mode === "http-fallback"
      ? mk(SPEC.hsts, "info", "medium", hsts ?? null, "HTTPS를 쓰지 않아 HSTS 해당 없음")
      : !hsts
        ? mk(SPEC.hsts, "fail", "medium", null, "HSTS 헤더 없음")
        : Number.isNaN(maxAge) || maxAge < HSTS_MIN
          ? mk(SPEC.hsts, "warn", "low", hsts, "max-age가 180일 미만")
          : mk(SPEC.hsts, "pass", "medium", hsts, "HSTS 적용");

  const xfo = (h["x-frame-options"] ?? "").trim();
  const frameAncestors = h["content-security-policy"] ? directives(h["content-security-policy"], "frame-ancestors") : null;
  const xfoUpper = xfo.toUpperCase();
  const clickjacking =
    xfoUpper === "DENY" || xfoUpper === "SAMEORIGIN"
      ? mk(SPEC.clickjacking, "pass", "medium", xfo, "X-Frame-Options 적용")
      : frameAncestors !== null
        ? mk(SPEC.clickjacking, "pass", "medium", `frame-ancestors ${frameAncestors}`, "CSP frame-ancestors 적용")
        : xfoUpper.startsWith("ALLOW-FROM")
          ? mk(SPEC.clickjacking, "warn", "low", xfo, "ALLOW-FROM은 최신 브라우저가 무시함")
          : mk(SPEC.clickjacking, "fail", "medium", xfo || null, "X-Frame-Options·frame-ancestors 없음");

  const xcto = (h["x-content-type-options"] ?? "").trim();
  const xctoFinding =
    xcto.toLowerCase() === "nosniff"
      ? mk(SPEC.xcto, "pass", "low", xcto, "nosniff 적용")
      : mk(SPEC.xcto, "fail", "low", xcto || null, xcto ? "nosniff가 아님" : "헤더 없음");

  const referrer = (h["referrer-policy"] ?? metaContent(o.body, "referrer") ?? "").trim();
  const referrerFinding = !referrer
    ? mk(SPEC.referrer, "warn", "low", null, "헤더 없음(브라우저 기본값 사용)")
    : referrer.toLowerCase().split(",").map((s) => s.trim()).includes("unsafe-url")
      ? mk(SPEC.referrer, "fail", "low", referrer, "unsafe-url은 전체 URL을 외부로 보냄")
      : mk(SPEC.referrer, "pass", "low", referrer, "정책 지정");

  const permissions = h["permissions-policy"] ?? h["feature-policy"];
  const permissionsFinding = permissions
    ? mk(SPEC.permissions, "pass", "low", permissions, "정책 지정")
    : mk(SPEC.permissions, "warn", "low", null, "헤더 없음");

  const acao = (h["access-control-allow-origin"] ?? "").trim();
  const credentials = (h["access-control-allow-credentials"] ?? "").trim().toLowerCase() === "true";
  const reflected = acao === PROBE_ORIGIN;
  const cors = !acao
    ? mk(SPEC.cors, "pass", "high", null, "Access-Control-Allow-Origin 없음")
    : (acao === "*" || reflected) && credentials
      ? mk(SPEC.cors, "fail", "high", `${acao} + credentials`, reflected ? "임의 Origin을 반사하면서 자격 증명 허용" : "와일드카드와 자격 증명을 함께 허용")
      : reflected
        ? mk(SPEC.cors, "warn", "medium", acao, "임의 Origin을 그대로 반사")
        : acao === "*"
          ? mk(SPEC.cors, "warn", "low", acao, "모든 출처 허용(공개 리소스라면 무방)")
          : mk(SPEC.cors, "pass", "high", acao, "특정 출처만 허용");

  const server = h["server"] ?? "";
  const powered = h["x-powered-by"] ?? "";
  const versioned = [server, powered].filter((v) => /\d+\.\d+/.test(v));
  const disclosure = versioned.length
    ? mk(SPEC.disclosure, "warn", "low", versioned.join(" / "), "헤더에 소프트웨어 버전이 드러남")
    : mk(SPEC.disclosure, "pass", "low", [server, powered].filter(Boolean).join(" / ") || null, "버전 미노출");

  return [
    hstsFinding,
    cspFinding(h, o.body),
    clickjacking,
    xctoFinding,
    referrerFinding,
    permissionsFinding,
    cors,
    ...cookieFindings(o.setCookies),
    disclosure,
  ];
}

const HEADER_SPECS = [SPEC.hsts, SPEC.csp, SPEC.clickjacking, SPEC.xcto, SPEC.referrer, SPEC.permissions, SPEC.cors, SPEC.cookieSecure, SPEC.cookieHttpOnly, SPEC.cookieSameSite, SPEC.disclosure];

/**
 * requirements §4.1 in fixed order. `main` is always the HTTPS outcome (possibly an error) and
 * `httpProbe` the plain-HTTP outcome; `mode` says which one carries the headers to judge
 * ("none": HTTPS is unusable and the HTTP response cannot stand in, so headers stay unmeasured).
 */
export function evaluateHttpSecurity(main: FetchOutcome, httpProbe: FetchOutcome, mode: "https" | "http-fallback" | "none"): Finding[] {
  const source = mode === "https" ? main : httpProbe;
  const headers =
    mode === "none" || source.status === null
      ? HEADER_SPECS.map((s) => mk(s, "info", "low", null, "HTTPS 사용 불가로 미측정"))
      : headerFindings(source, mode);
  return [...tlsFindings(main), httpsEnforce(main, httpProbe), ...headers];
}

export function isBotChallenge(o: FetchOutcome): boolean {
  const s = o.status;
  if (s !== 403 && s !== 429 && s !== 503) return false;
  const h = o.headers;
  const server = (h["server"] ?? "").toLowerCase();
  return Boolean(
    (h["cf-mitigated"] ?? "").toLowerCase().includes("challenge") ||
      (server.includes("cloudflare") && (o.body.includes("cf-chl") || /Just a moment/i.test(o.body))) ||
      h["x-amzn-waf-action"] ||
      h["x-sucuri-block"] ||
      h["x-datadome"] ||
      (server.includes("akamaighost") && s === 403),
  );
}
