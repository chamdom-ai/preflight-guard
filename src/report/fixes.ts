import type { Finding, FixSnippet, Stack } from "../core/types.js";

type Target = Stack | "generic";

const HEADER_VALUES: ReadonlyArray<readonly [key: string, name: string, value: string]> = [
  ["header.hsts", "Strict-Transport-Security", "max-age=31536000; includeSubDomains"],
  ["header.csp", "Content-Security-Policy", "default-src 'self'; base-uri 'self'; object-src 'none'; frame-ancestors 'none'; upgrade-insecure-requests"],
  ["header.clickjacking", "X-Frame-Options", "DENY"],
  ["header.xcto", "X-Content-Type-Options", "nosniff"],
  ["header.referrer", "Referrer-Policy", "strict-origin-when-cross-origin"],
  ["header.permissions", "Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()"],
];

const CSP_NOTE = "CSP는 실제로 쓰는 외부 스크립트·이미지·API 도메인을 추가한 뒤, 먼저 Content-Security-Policy-Report-Only로 시험하고 적용하세요.";

function headerSnippet(stack: Target, headers: (readonly [string, string, string])[], hideVersion: boolean): FixSnippet | null {
  const hasCsp = headers.some(([k]) => k === "header.csp");
  // Stacks that cannot express the version-hiding fix get no snippet when no header is missing.
  const versionCapable = stack === "nextjs" || stack === "nginx" || stack === "express";
  if (headers.length === 0 && !(hideVersion && versionCapable)) return null;
  switch (stack) {
    case "nextjs": {
      const lines = headers.map(([, n, v]) => `  { key: "${n}", value: "${v}" },`);
      const code = [
        "// next.config.js — 모든 경로에 보안 헤더 추가 (기존 설정 객체에 headers()를 합치세요)",
        ...(hasCsp ? [`// ${CSP_NOTE}`] : []),
        "const securityHeaders = [",
        ...lines,
        "];",
        "",
        "module.exports = {",
        ...(hideVersion ? ["  poweredByHeader: false,"] : []),
        "  async headers() {",
        '    return [{ source: "/(.*)", headers: securityHeaders }];',
        "  },",
        "};",
      ].join("\n");
      return { key: "security-headers", stack, title: "Next.js — next.config.js", language: "js", code };
    }
    case "vercel": {
      const json = { headers: [{ source: "/(.*)", headers: headers.map(([, key, value]) => ({ key, value })) }] };
      return { key: "security-headers", stack, title: "Vercel — vercel.json", language: "json", code: JSON.stringify(json, null, 2) };
    }
    case "nginx": {
      const code = [
        "# nginx — server(또는 location) 블록 안",
        ...(hasCsp ? [`# ${CSP_NOTE}`] : []),
        ...(hideVersion ? ["server_tokens off;"] : []),
        ...headers.map(([, n, v]) => `add_header ${n} "${v}" always;`),
      ].join("\n");
      return { key: "security-headers", stack, title: "nginx — server 블록", language: "nginx", code };
    }
    case "cloudflare": {
      const code = ["# Cloudflare Pages — 프로젝트 루트(빌드 출력)의 _headers 파일", "/*", ...headers.map(([, n, v]) => `  ${n}: ${v}`)].join("\n");
      return { key: "security-headers", stack, title: "Cloudflare Pages — _headers", language: "text", code };
    }
    case "express": {
      // Only the missing headers, so a working policy elsewhere in the app is not replaced.
      const code = [
        "// Express — 라우터보다 먼저 등록",
        ...(hideVersion ? ['app.disable("x-powered-by");'] : []),
        ...(headers.length
          ? ["app.use((req, res, next) => {", ...headers.map(([, n, v]) => `  res.setHeader("${n}", "${v}");`), "  next();", "});"]
          : []),
      ].join("\n");
      return { key: "security-headers", stack, title: "Express — 응답 헤더 미들웨어", language: "js", code };
    }
    default:
      return {
        key: "security-headers",
        stack,
        title: "응답 헤더(공통)",
        language: "http",
        code: headers.map(([, n, v]) => `${n}: ${v}`).join("\n"),
      };
  }
}

const GENERIC: Record<string, Omit<FixSnippet, "stack">> = {
  "https.redirect": {
    key: "https.redirect",
    title: "HTTP → HTTPS 리다이렉트",
    language: "text",
    code: "• nginx: server { listen 80; server_name _; return 301 https://$host$request_uri; }\n• Cloudflare: SSL/TLS → Edge Certificates → Always Use HTTPS 켜기\n• Vercel·Netlify: 자동 처리(커스텀 도메인 HTTPS 설정 확인)",
  },
  "tls.version": {
    key: "tls.version",
    title: "TLS 1.2 이상만 허용",
    language: "text",
    code: "• nginx: ssl_protocols TLSv1.2 TLSv1.3;\n• Cloudflare: SSL/TLS → Edge Certificates → Minimum TLS Version 1.2\n• 로드밸런서·CDN: TLS 1.2+ 보안 정책 선택",
  },
  "tls.cert": {
    key: "tls.cert",
    title: "인증서 교체·자동 갱신",
    language: "bash",
    code: "# Let's Encrypt(certbot) 예시\nsudo certbot --nginx -d example.com -d www.example.com\nsudo systemctl list-timers | grep certbot   # 자동 갱신 타이머 확인",
  },
  "cookie.flags": {
    key: "cookie.flags",
    title: "쿠키 보안 속성",
    language: "js",
    code: '// Next.js(App Router)\ncookies().set({ name: "sid", value, httpOnly: true, secure: true, sameSite: "lax", path: "/" });\n// Express\nres.cookie("sid", value, { httpOnly: true, secure: true, sameSite: "lax" });\n// nginx 프록시(1.19.3+)\n// proxy_cookie_flags ~ secure httponly samesite=lax;',
  },
  "header.cors": {
    key: "header.cors",
    title: "CORS 허용 출처 명시",
    language: "js",
    code: '// Express — npm i cors\napp.use(cors({ origin: ["https://app.example.com"], credentials: true }));\n// 원칙: 자격 증명(credentials)을 허용하면 Origin은 반드시 명시 목록으로. "*"와 Origin 반사 금지.',
  },
  "header.disclosure": {
    key: "header.disclosure",
    title: "버전 정보 숨기기",
    language: "text",
    code: "• nginx: server_tokens off;\n• Next.js: next.config.js에 poweredByHeader: false\n• Express: app.disable(\"x-powered-by\")",
  },
  "path.dotfiles": {
    key: "path.dotfiles",
    title: "점 파일(.env·.git) 차단",
    language: "nginx",
    code: "# nginx\nlocation ~ /\\.(?!well-known/) {\n    deny all;\n    return 404;\n}\n# 정적 호스팅이라면 .env·.git이 빌드 출력(public/, dist/)에 들어가지 않게 하세요.",
  },
  "path.sourcemap": {
    key: "path.sourcemap",
    title: "프로덕션 소스맵 끄기",
    language: "js",
    code: "// Next.js — next.config.js\nmodule.exports = { productionBrowserSourceMaps: false };\n// Vite — vite.config.ts\nexport default { build: { sourcemap: false } };\n// 이미 배포된 .map은 서버에서 차단: location ~* \\.map$ { deny all; }",
  },
  "secret.rotate": {
    key: "secret.rotate",
    title: "노출된 키 대응 순서",
    language: "text",
    code: "1. 노출된 키를 즉시 폐기하고 새 키를 발급합니다(사용 기록도 확인).\n2. 새 키는 서버 환경변수에만 두고 서버(API 라우트·서버 액션)에서만 호출합니다.\n3. 클라이언트로 나가는 접두사(NEXT_PUBLIC_·VITE_)에 비밀 키를 넣지 않습니다.\n4. git 히스토리에 남았다면 git filter-repo 등으로 지우고 강제 푸시 전 팀과 조율합니다.",
  },
  "repo.gitignore": {
    key: "repo.gitignore",
    title: ".gitignore에 환경 파일 추가",
    language: "gitignore",
    code: ".env\n.env*.local\n.env.production\n!.env.example",
  },
  "repo.env_example": {
    key: "repo.env_example",
    title: ".env.example 예시",
    language: "dotenv",
    code: "# 키 이름만 적고 값은 비워 둡니다\nDATABASE_URL=\nOPENAI_API_KEY=\nNEXT_PUBLIC_SITE_URL=",
  },
  "config.next.images": {
    key: "config.next.images",
    title: "Next.js 이미지 원격 호스트 제한",
    language: "js",
    code: 'images: {\n  remotePatterns: [{ protocol: "https", hostname: "images.example.com", pathname: "/uploads/**" }],\n},',
  },
  "config.next.svg": {
    key: "config.next.svg",
    title: "Next.js SVG 허용 시 방어",
    language: "js",
    code: "images: {\n  dangerouslyAllowSVG: true,\n  contentDispositionType: \"attachment\",\n  contentSecurityPolicy: \"default-src 'self'; script-src 'none'; sandbox;\",\n},",
  },
  "config.nginx.autoindex": {
    key: "config.nginx.autoindex",
    title: "디렉터리 목록 끄기",
    language: "nginx",
    code: "autoindex off;",
  },
  "config.nginx.always": {
    key: "config.nginx.always",
    title: "오류 응답에도 헤더 붙이기",
    language: "nginx",
    code: 'add_header X-Content-Type-Options "nosniff" always;\n# 주의: location 블록에 add_header가 하나라도 있으면 server 블록의 add_header는 상속되지 않습니다.',
  },
};

const LEGAL_KEYS = ["legal.privacy", "legal.privacy_name", "legal.terms", "legal.business", "legal.contact"];

function legalSnippet(keys: Set<string>): FixSnippet {
  const lines = ['<footer class="site-footer">'];
  if (keys.has("legal.privacy") || keys.has("legal.privacy_name")) lines.push('  <a href="/privacy"><strong>개인정보처리방침</strong></a>');
  if (keys.has("legal.terms")) lines.push('  <a href="/terms">이용약관</a>');
  if (keys.has("legal.business")) {
    lines.push("  <p>상호: ○○ | 대표: ○○○ | 사업자등록번호: 000-00-00000 | 통신판매업 신고: 제0000-지역-0000호</p>");
    lines.push("  <p>주소: ○○시 ○○구 ○○로 00</p>");
  }
  if (keys.has("legal.contact") || keys.has("legal.business")) lines.push('  <p>문의: <a href="mailto:help@example.com">help@example.com</a> | 000-0000-0000</p>');
  lines.push("</footer>");
  return {
    key: "legal.footer",
    stack: "generic",
    title: "푸터 법정 고지 예시(값은 실제 정보로 교체)",
    language: "html",
    code: `<!-- 개인정보처리방침은 개인정보보호위원회 작성지침을 참고해 작성하고, 링크 문구는 '개인정보처리방침'을 그대로 쓰세요. -->\n${lines.join("\n")}`,
  };
}

/**
 * Header fixes are merged into one snippet per stack and cover only headers that are absent;
 * a header that exists but is weak gets a targeted amendment note instead of a replacement.
 * Other fixes appear once, in the order their findings appear.
 */
export function buildFixes(findings: Finding[], stacks: Target[]): FixSnippet[] {
  const keys = new Set<string>();
  const absent = new Set<string>();
  const amend: FixSnippet[] = [];
  for (const f of findings) {
    if (f.status !== "fail" && f.status !== "warn") continue;
    for (const k of f.fixKeys) {
      keys.add(k);
      if (!HEADER_VALUES.some(([h]) => h === k)) continue;
      if (f.value === null) absent.add(k);
      else if (f.recommendation) amend.push({ key: `${k}.amend`, stack: "generic", title: `${f.title} 조정(기존 값 유지)`, language: "text", code: `현재 값: ${f.value}\n${f.recommendation}` });
    }
  }
  const headers = HEADER_VALUES.filter(([k]) => absent.has(k));
  const hideVersion = keys.has("header.disclosure");
  const fixes: FixSnippet[] = [];
  for (const stack of stacks) {
    const snippet = headerSnippet(stack, headers, hideVersion);
    if (snippet) fixes.push(snippet);
  }
  fixes.push(...amend);
  const headerCovered = stacks.some((s) => s !== "generic" && s !== "vercel" && s !== "cloudflare");
  for (const key of keys) {
    if (HEADER_VALUES.some(([k]) => k === key)) continue;
    if (key === "header.disclosure" && headerCovered) continue;
    const generic = GENERIC[key];
    if (generic) fixes.push({ ...generic, stack: "generic" });
  }
  if (LEGAL_KEYS.some((k) => keys.has(k))) fixes.push(legalSnippet(keys));
  return fixes;
}
