export const DISCLAIMER =
  "본 결과는 공개 응답 기반의 런칭 전 기초 점검이며, 정식 모의해킹이나 법적 인증을 대체하지 않습니다";

export const LIMITS = {
  requestsPerCall: 10,
  timeoutMs: 5000,
  callDeadlineMs: 55_000,
  maxRedirects: 3,
  htmlBytes: 1_500_000,
  scriptBytes: 2_000_000,
  smallBytes: 65_536,
  configBytes: 100_000,
  urlChars: 2048,
  hostWindowMs: 60_000,
  hostWindowMax: 30,
  concurrency: 6,
  queueMax: 30,
  githubRequests: 5,
} as const;

export const USER_AGENT = "Mozilla/5.0 (compatible; PreFlightGuard/0.1; +non-intrusive pre-launch check)";

/** Probe origin sent only on the main request to detect CORS origin reflection. */
export const PROBE_ORIGIN = "https://preflight-guard.invalid";

export const VERSION = "0.1.0";
