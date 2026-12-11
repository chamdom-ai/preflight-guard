import { analyzeConfig, type ConfigKind } from "./checks/config.js";
import {
  findSourceMapUrl,
  judgePathResponse,
  judgeSourceMap,
  SENSITIVE_PATHS,
  secretFindings,
  sourceMapNotReferenced,
} from "./checks/exposed-assets.js";
import { extractScriptSrcs } from "./checks/html.js";
import { evaluateHttpSecurity, isBotChallenge } from "./checks/http-security.js";
import { evaluateLegal } from "./checks/legal.js";
import { parseGithubUrl, scanPublicRepo } from "./checks/repo.js";
import { findSecrets, type SecretHit } from "./checks/secrets.js";
import { LIMITS, PROBE_ORIGIN } from "./core/constants.js";
import { type AreaId, type Finding, type Report, type Stack, ToolError, type ToolName } from "./core/types.js";
import { CallLimiter, type HostRateLimiter } from "./net/rate-limit.js";
import { createFetcher, type Fetcher, type FetcherOptions, type FetchOutcome, isLegacyTls, withTimeout } from "./net/safe-fetch.js";
import { bareHost, defaultResolver, isBlockedIp, normalizeTargetUrl, resolvePublic } from "./net/target.js";
import { buildReport } from "./report/build.js";
import { detectStack } from "./report/stack.js";

export type { ToolName };

export interface Deps {
  limiter: HostRateLimiter;
  fetcherOptions?: Partial<FetcherOptions>;
  now?: () => number;
  githubToken?: string;
}

const STACKS: readonly Stack[] = ["nextjs", "vercel", "nginx", "cloudflare", "express"];
const AREA_ORDER: readonly AreaId[] = ["transport", "exposure", "secrets", "legal"];
const PLANNED_REQUESTS: Record<"run_preflight" | "inspect_http_security" | "scan_exposed_assets" | "check_legal_compliance", number> = {
  run_preflight: 10,
  scan_exposed_assets: 10,
  inspect_http_security: 5,
  check_legal_compliance: 4,
};
const TOOL_AREAS: Record<keyof typeof PLANNED_REQUESTS, AreaId[]> = {
  run_preflight: ["transport", "exposure", "secrets", "legal"],
  inspect_http_security: ["transport"],
  scan_exposed_assets: ["exposure", "secrets"],
  check_legal_compliance: ["legal"],
};
const CONCURRENT_REQUESTS = 4;
const TLS_FATAL: Record<string, true> = { "tls-cert": true, "tls-protocol": true, "tls-handshake": true };

function str(args: Record<string, unknown>, key: string): string {
  const v = args[key];
  return typeof v === "string" ? v : "";
}

function areasOf(findings: Finding[]): AreaId[] {
  return AREA_ORDER.filter((a) => findings.some((f) => f.area === a));
}

function cause(evidence: string): Finding {
  return {
    id: "reach.main",
    area: "transport",
    title: "메인 페이지 측정",
    status: "warn",
    severity: "low",
    value: null,
    evidence,
    recommendation: "설정 파일(next.config.js·nginx.conf) 내용으로 점검하거나 잠시 후 다시 시도하세요.",
    fixKeys: [],
  };
}

function unmeasuredArea(area: AreaId, why: string): Finding {
  return { id: `${area}.unmeasured`, area, title: "측정 생략", status: "info", severity: "low", value: null, evidence: why, recommendation: null, fixKeys: [] };
}

async function mapLimit<T, R>(items: readonly T[], limit: number, fn: (item: T) => Promise<R>): Promise<R[]> {
  const results: R[] = new Array(items.length);
  let next = 0;
  const workers = Array.from({ length: Math.min(limit, items.length) }, async () => {
    while (next < items.length) {
      const i = next++;
      results[i] = await fn(items[i]!);
    }
  });
  await Promise.all(workers);
  return results;
}

function describe(o: FetchOutcome): string {
  if (o.status !== null) return o.error ? `HTTP ${o.status}, ${o.error.message}` : `HTTP ${o.status}`;
  if (o.skipped) return "요청 한도로 생략";
  return o.error?.message ?? "응답 없음";
}

function scriptLabel(url: string): string {
  const last = new URL(url).pathname.split("/").filter(Boolean).at(-1) ?? url;
  return last.length > 60 ? `${last.slice(0, 57)}…` : last;
}

interface MainStage {
  /** "https": judge HTTPS response; "http": HTTP response stands in; "none": TLS fatal and HTTP unusable. */
  mode: "https" | "http" | "none";
  main: FetchOutcome;
  probe: FetchOutcome;
  gradeCap: "F" | null;
}

/** design §9 main-stage table, rows 1–6 in order. Returns a cause string when unmeasurable. */
function decide(main: FetchOutcome, probe: FetchOutcome): MainStage | string {
  if (main.status !== null && isBotChallenge(main)) return `봇 차단(챌린지) 응답: HTTP ${main.status}`;
  // D-006: TLS 1.1 or lower — on the final hop or any redirect before it — is as fatal as a failed handshake.
  const legacyCap = isLegacyTls(main.tls?.protocol) || main.legacyTlsHop ? "F" : null;
  if (main.status !== null) return { mode: "https", main, probe, gradeCap: legacyCap };
  const kind = main.error?.kind ?? "";
  const probeUsable = probe.status !== null && !isBotChallenge(probe);
  const probe2xx = probeUsable && probe.status! >= 200 && probe.status! < 300;
  // A measured legacy hop is a definitive TLS failure even when the destination then fails.
  if (TLS_FATAL[kind] || main.legacyTlsHop) return { mode: probeUsable ? "http" : "none", main, probe, gradeCap: "F" };
  if (kind === "refused" && probe2xx) return { mode: "http", main, probe, gradeCap: "F" };
  if ((kind === "timeout" || kind === "reset" || kind === "other") && probe2xx) return { mode: "http", main, probe, gradeCap: null };
  if (kind === "dns") return "도메인을 찾을 수 없음(DNS)";
  return `HTTPS: ${describe(main)} / HTTP: ${describe(probe)}`;
}

function skippedOutcome(url: string): FetchOutcome {
  return { requestedUrl: url, finalUrl: url, redirects: [], status: null, headers: {}, setCookies: [], body: "", truncated: false, tls: null, error: null, skipped: "budget" };
}

async function exposureFindings(fetcher: Fetcher, source: FetchOutcome): Promise<{ findings: Finding[]; extra: Record<string, unknown> }> {
  const origin = new URL(source.finalUrl).origin;
  const scripts = extractScriptSrcs(source.body, source.finalUrl).slice(0, 3);
  // Deterministic budget split before any request: paths first, then scripts in document order.
  const budget = fetcher.remaining();
  const paths = SENSITIVE_PATHS.slice(0, budget);
  const fetchScripts = scripts.slice(0, Math.max(0, budget - paths.length));
  const jobs = [
    ...paths.map((p) => () => fetcher.get(new URL(p, origin).href, { maxBytes: LIMITS.smallBytes, followRedirects: 0 })),
    // One request per script: redirect hops would race for the last budget slots and make results order-dependent.
    ...fetchScripts.map((s) => () => fetcher.get(s, { maxBytes: LIMITS.scriptBytes, followRedirects: 0 })),
  ];
  const results = await mapLimit(jobs, CONCURRENT_REQUESTS, (job) => job());
  const pathResults = results.slice(0, paths.length);
  const scriptResults = results.slice(paths.length);

  const findings: Finding[] = [];
  const pathStatus: Record<string, number | null> = {};
  for (const p of SENSITIVE_PATHS) {
    const i = paths.indexOf(p);
    const o = i === -1 ? skippedOutcome(new URL(p, origin).href) : pathResults[i]!;
    pathStatus[p] = o.status;
    findings.push(judgePathResponse(p, o));
  }

  const hits: SecretHit[] = source.error ? [] : findSecrets(source.body, "index.html");
  let scanned = source.error ? 0 : 1;
  let scriptsScanned = 0;
  let mapUrl: string | null = null;
  const failed: string[] = [];
  for (const [i, o] of scriptResults.entries()) {
    const label = scriptLabel(fetchScripts[i]!);
    if (o.status !== 200 || o.error) {
      failed.push(`${label}(${describe(o)})`);
      continue;
    }
    scanned++;
    scriptsScanned++;
    hits.push(...findSecrets(o.body, label));
    mapUrl ??= findSourceMapUrl(o.body, o.finalUrl);
  }
  const skippedScripts = scripts.slice(fetchScripts.length);
  if (skippedScripts.length) {
    const labels = skippedScripts.map(scriptLabel).join(", ");
    findings.push({ ...unmeasuredArea("secrets", `요청 한도 10회로 스크립트 ${skippedScripts.length}개 생략`), id: "secret.skipped", value: labels });
  }
  if (failed.length) {
    findings.push({ ...unmeasuredArea("secrets", `받지 못한 스크립트 ${failed.length}개(점검 제외)`), id: "secret.unfetched", value: failed.join(", ") });
  }

  if (mapUrl === null) findings.push(sourceMapNotReferenced(scriptsScanned));
  else if (mapUrl.startsWith("data:") || fetcher.remaining() === 0) findings.push(judgeSourceMap(skippedOutcome(mapUrl), mapUrl));
  else findings.push(judgeSourceMap(await fetcher.get(mapUrl, { maxBytes: LIMITS.smallBytes, followRedirects: 1 }), mapUrl));

  findings.push(...secretFindings(hits, scanned));
  return { findings, extra: { paths: pathStatus, scripts } };
}

async function runUrlTool(name: keyof typeof PLANNED_REQUESTS, args: Record<string, unknown>, deps: Deps, startedAt: number, now: () => number): Promise<Report> {
  const url = normalizeTargetUrl(str(args, "url"));
  const host = bareHost(url.hostname);
  const requestedStack = STACKS.find((s) => s === args.stack);
  const planned = PLANNED_REQUESTS[name];
  const areas = TOOL_AREAS[name];
  const report = (findings: Finding[], verdict: Report["verdict"], used: number, extra: Record<string, unknown>, gradeCap: "F" | null = null, detected: Stack | null = null) =>
    buildReport({ tool: name, target: url.href, findings, areas, verdict, gradeCap, detected, requested: requestedStack, requests: { used, limit: planned }, startedAt, now: now(), extra });

  // R7.1 ⑤ before any request; DNS failure (or a lookup that never answers) is a measurement result, not an error.
  const resolved = await withTimeout(resolvePublic(host, deps.fetcherOptions?.resolve ?? defaultResolver, deps.fetcherOptions?.blocked ?? isBlockedIp), LIMITS.timeoutMs);
  if (resolved === "timeout") return report([cause("DNS 응답 시간 초과")], "unmeasurable", 0, {});
  if (!resolved.ok) return report([cause("도메인을 찾을 수 없음(DNS)")], "unmeasurable", 0, {});
  if (!deps.limiter.reserve(host, planned)) {
    throw new ToolError("RATE_LIMITED", "같은 도메인을 너무 자주 점검했습니다. 1분 뒤 다시 시도해 주세요.");
  }
  // Test overrides (resolver, ports, CA, timeout) may not widen the per-call budget, deadline or limiter.
  const fetcher = createFetcher({
    timeoutMs: LIMITS.timeoutMs,
    ...deps.fetcherOptions,
    limit: planned,
    deadline: startedAt + LIMITS.callDeadlineMs,
    limiter: new CallLimiter(deps.limiter, host),
  });
  const httpsUrl = new URL(url.href);
  httpsUrl.protocol = "https:";
  httpsUrl.port = "";
  const httpUrl = new URL(url.href);
  httpUrl.protocol = "http:";
  httpUrl.port = "";

  if (name === "check_legal_compliance") {
    const main = await fetcher.get(httpsUrl.href, { maxBytes: LIMITS.htmlBytes, followRedirects: LIMITS.maxRedirects });
    if (main.status === null || main.error || isBotChallenge(main)) {
      const why = isBotChallenge(main) ? `봇 차단(챌린지) 응답: HTTP ${main.status}` : TLS_FATAL[main.error?.kind ?? ""] ? `${describe(main)} — HTTPS 상태는 HTTP 보안 점검 결과에서 확인` : describe(main);
      return report([cause(why)], "unmeasurable", fetcher.used(), {});
    }
    const legal = evaluateLegal(main.body, main.finalUrl);
    return report(legal.findings, "graded", fetcher.used(), { finalUrl: main.finalUrl, links: legal.links }, null, detectStack(main.headers));
  }

  const [main, probe] = await Promise.all([
    fetcher.get(httpsUrl.href, { maxBytes: LIMITS.htmlBytes, followRedirects: LIMITS.maxRedirects, headers: { Origin: PROBE_ORIGIN } }),
    fetcher.get(httpUrl.href, { maxBytes: LIMITS.htmlBytes, followRedirects: 0 }),
  ]);
  const stage = decide(main, probe);
  if (typeof stage === "string") return report([cause(stage)], "unmeasurable", fetcher.used(), {});

  const source = stage.mode === "https" ? main : stage.mode === "http" ? probe : null;
  const findings: Finding[] = [];
  const extra: Record<string, unknown> = { finalUrl: source?.finalUrl ?? null, redirects: main.redirects };
  if (areas.includes("transport")) findings.push(...evaluateHttpSecurity(main, probe, stage.mode === "http" ? "http-fallback" : stage.mode));
  if (areas.includes("exposure")) {
    if (source) {
      const exposure = await exposureFindings(fetcher, source);
      findings.push(...exposure.findings);
      Object.assign(extra, exposure.extra);
    } else {
      findings.push(unmeasuredArea("exposure", "HTTPS 사용 불가로 미측정"), unmeasuredArea("secrets", "HTTPS 사용 불가로 미측정"));
    }
  }
  if (areas.includes("legal")) {
    if (source && !source.error) {
      const legal = evaluateLegal(source.body, source.finalUrl);
      findings.push(...legal.findings);
      extra.links = legal.links;
    } else {
      findings.push(unmeasuredArea("legal", source ? "본문을 끝까지 받지 못해 미측정" : "HTTPS 사용 불가로 미측정"));
    }
  }
  return report(findings, "graded", fetcher.used(), extra, stage.gradeCap, source ? detectStack(source.headers) : null);
}

/** IF-007: one entry point for all six tools. ToolError propagates to the MCP layer. */
export async function runTool(name: ToolName, args: Record<string, unknown>, deps: Deps): Promise<Report> {
  const now = deps.now ?? Date.now;
  const startedAt = now();
  if (name === "analyze_config") {
    const kindArg = args.kind === "nextjs" || args.kind === "nginx" ? args.kind : undefined;
    const filename = str(args, "filename") || undefined;
    const { kind, findings } = analyzeConfig(str(args, "content"), kindArg, filename ?? "config");
    return buildReport({
      tool: name,
      target: `config:${kind}`,
      findings,
      areas: areasOf(findings),
      verdict: "graded",
      gradeCap: null,
      detected: null,
      requested: kind,
      requests: { used: 0, limit: 0 },
      startedAt,
      now: now(),
    });
  }
  if (name === "scan_public_repo") {
    const { owner, repo } = parseGithubUrl(str(args, "github_url"));
    const fetcher = createFetcher({
      timeoutMs: LIMITS.timeoutMs,
      ...deps.fetcherOptions,
      limit: LIMITS.githubRequests,
      deadline: startedAt + LIMITS.callDeadlineMs,
      limiter: deps.limiter,
    });
    const { findings, extra, unmeasurable, configKind } = await scanPublicRepo(fetcher, `https://github.com/${owner}/${repo}`, deps.githubToken);
    return buildReport({
      tool: name,
      target: `https://github.com/${owner}/${repo}`,
      findings,
      areas: areasOf(findings),
      verdict: unmeasurable ? "unmeasurable" : "graded",
      gradeCap: null,
      detected: null,
      requested: configKind ?? undefined,
      requests: { used: fetcher.used(), limit: LIMITS.githubRequests },
      startedAt,
      now: now(),
      extra,
    });
  }
  return runUrlTool(name, args, deps, startedAt, now);
}
