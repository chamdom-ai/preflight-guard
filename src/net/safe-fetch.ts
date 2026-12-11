import http from "node:http";
import https from "node:https";
import { isIP } from "node:net";
import type { TLSSocket } from "node:tls";
import zlib from "node:zlib";
import { USER_AGENT } from "../core/constants.js";
import { ToolError } from "../core/types.js";
import type { HostRateLimiter } from "./rate-limit.js";
import {
  bareHost,
  defaultResolver,
  isBlockedIp,
  normalizeTargetUrl,
  resolvePublic,
  type ResolveResult,
  type Resolver,
} from "./target.js";

export interface TlsInfo {
  protocol: string | null;
  validTo: string | null;
  daysRemaining: number | null;
  authorizationError: string | null;
}

export type FetchErrorKind =
  | "timeout"
  | "refused"
  | "reset"
  | "dns"
  | "tls-cert"
  | "tls-protocol"
  | "tls-handshake"
  | "blocked"
  | "too-large"
  | "other";

export interface FetchOutcome {
  requestedUrl: string;
  finalUrl: string;
  redirects: string[];
  status: number | null;
  headers: Record<string, string>;
  setCookies: string[];
  body: string;
  truncated: boolean;
  tls: TlsInfo | null;
  error: { kind: FetchErrorKind; message: string } | null;
  skipped: "budget" | null;
  /** Set when an earlier redirect hop negotiated TLS 1.1 or lower (the final hop's `tls` may look modern). */
  legacyTlsHop?: { url: string; protocol: string };
}

const MODERN_TLS: Record<string, true> = { "TLSv1.2": true, "TLSv1.3": true };

/** True for a negotiated protocol older than TLS 1.2. */
export function isLegacyTls(protocol: string | null | undefined): boolean {
  return Boolean(protocol) && !MODERN_TLS[protocol!];
}

export interface Fetcher {
  readonly limit: number;
  used(): number;
  remaining(): number;
  get(url: string, opts: { maxBytes: number; followRedirects: number; headers?: Record<string, string> }): Promise<FetchOutcome>;
}

export interface FetcherOptions {
  limit: number;
  timeoutMs: number;
  deadline: number;
  limiter: HostRateLimiter;
  resolve?: Resolver;
  blocked?: (ip: string) => boolean;
  portMap?: Record<number, number>;
  ca?: string | Buffer;
}

const CERT_ERROR_CODES: Record<string, true> = {
  CERT_HAS_EXPIRED: true,
  CERT_NOT_YET_VALID: true,
  ERR_TLS_CERT_ALTNAME_INVALID: true,
  UNABLE_TO_VERIFY_LEAF_SIGNATURE: true,
  DEPTH_ZERO_SELF_SIGNED_CERT: true,
  SELF_SIGNED_CERT_IN_CHAIN: true,
  UNABLE_TO_GET_ISSUER_CERT_LOCALLY: true,
  UNABLE_TO_GET_ISSUER_CERT: true,
  CERT_REVOKED: true,
  CERT_UNTRUSTED: true,
  CERT_SIGNATURE_FAILURE: true,
  HOSTNAME_MISMATCH: true,
};

const REDIRECT_STATUSES: Record<number, true> = { 301: true, 302: true, 303: true, 307: true, 308: true };

function classifyError(err: NodeJS.ErrnoException, timedOut: boolean): { kind: FetchErrorKind; message: string } {
  const code = err.code ?? "";
  const msg = err.message ?? String(err);
  if (timedOut) return { kind: "timeout", message: "응답 시간 초과" };
  if (CERT_ERROR_CODES[code]) return { kind: "tls-cert", message: `인증서 오류: ${code}` };
  if (code === "ERR_SSL_UNSUPPORTED_PROTOCOL" || /unsupported protocol|protocol version|no protocols available/i.test(msg)) {
    return { kind: "tls-protocol", message: "TLS 1.1 이하만 지원" };
  }
  if (code.startsWith("ERR_SSL_") || code === "EPROTO" || /ssl|tls/i.test(code)) {
    return { kind: "tls-handshake", message: "443에서 TLS 협상 불가" };
  }
  if (code === "ECONNREFUSED") return { kind: "refused", message: "연결 거부" };
  if (code === "ECONNRESET" || code === "EPIPE" || /socket hang up/i.test(msg)) return { kind: "reset", message: "연결이 끊어짐" };
  if (code === "ENOTFOUND" || code === "EAI_AGAIN") return { kind: "dns", message: "도메인을 찾을 수 없음" };
  return { kind: "other", message: code ? `네트워크 오류: ${code}` : "네트워크 오류" };
}

function withoutCredentials(headers: Record<string, string>): Record<string, string> {
  return Object.fromEntries(Object.entries(headers).filter(([k]) => !/^(authorization|cookie)$/i.test(k)));
}

/** Resolves to "timeout" instead of waiting past `ms`; the late result is ignored. */
export async function withTimeout<T>(p: Promise<T>, ms: number): Promise<T | "timeout"> {
  const { promise, resolve } = Promise.withResolvers<"timeout">();
  const timer = setTimeout(() => resolve("timeout"), ms);
  try {
    return await Promise.race([p, promise]);
  } finally {
    clearTimeout(timer);
  }
}

function emptyOutcome(requestedUrl: string, redirects: string[], finalUrl = requestedUrl): FetchOutcome {
  return {
    requestedUrl,
    finalUrl,
    redirects,
    status: null,
    headers: {},
    setCookies: [],
    body: "",
    truncated: false,
    tls: null,
    error: null,
    skipped: null,
  };
}

function tlsInfoOf(socket: TLSSocket): TlsInfo {
  const cert = socket.getPeerCertificate();
  const validTo = cert && cert.valid_to ? new Date(cert.valid_to) : null;
  const valid = validTo && !Number.isNaN(validTo.getTime()) ? validTo : null;
  return {
    protocol: socket.getProtocol() ?? null,
    validTo: valid ? valid.toISOString() : null,
    daysRemaining: valid ? Math.floor((valid.getTime() - Date.now()) / 86_400_000) : null,
    authorizationError: socket.authorizationError ? String(socket.authorizationError) : null,
  };
}

function decoderFor(encoding: string | undefined): zlib.Gunzip | zlib.Inflate | zlib.BrotliDecompress | null {
  switch ((encoding ?? "").trim().toLowerCase()) {
    case "gzip":
    case "x-gzip":
      return zlib.createGunzip();
    case "deflate":
      return zlib.createInflate();
    case "br":
      return zlib.createBrotliDecompress();
    default:
      return null;
  }
}

export function createFetcher(o: FetcherOptions): Fetcher {
  let used = 0;
  const resolve = o.resolve ?? defaultResolver;
  const blocked = o.blocked ?? isBlockedIp;

  async function single(
    url: URL,
    requestedUrl: string,
    redirects: string[],
    maxBytes: number,
    extraHeaders: Record<string, string> | undefined,
  ): Promise<FetchOutcome> {
    const out = emptyOutcome(requestedUrl, redirects, url.href);
    const remainingMs = o.deadline - Date.now();
    if (remainingMs <= 0) {
      out.error = { kind: "timeout", message: "호출 전체 시간 한도 초과" };
      return out;
    }
    // Claim the budget slot before any await so concurrent calls cannot overshoot the limit.
    if (used >= o.limit) {
      out.skipped = "budget";
      return out;
    }
    used++;
    const host = bareHost(url.hostname);
    if (!o.limiter.reserve(host, 1)) {
      used--;
      out.error = { kind: "blocked", message: "같은 호스트 요청 한도(60초 30회) 초과로 생략" };
      return out;
    }
    const startedAt = Date.now();
    const lookupMs = Math.min(o.timeoutMs, remainingMs);
    let resolved: ResolveResult | "timeout";
    try {
      resolved = await withTimeout(resolvePublic(host, resolve, blocked), lookupMs);
    } catch (e) {
      used--;
      out.error = { kind: "blocked", message: e instanceof ToolError ? e.message : "차단된 주소" };
      return out;
    }
    if (resolved === "timeout") {
      used--;
      out.error = { kind: "timeout", message: "DNS 응답 시간 초과" };
      return out;
    }
    if (!resolved.ok) {
      used--;
      out.error = { kind: "dns", message: "도메인을 찾을 수 없음" };
      return out;
    }
    // The per-request timeout covers DNS too, and the call deadline is rechecked before connecting.
    const timeoutMs = Math.min(o.timeoutMs - (Date.now() - startedAt), o.deadline - Date.now());
    if (timeoutMs <= 0) {
      used--;
      out.error = { kind: "timeout", message: "요청 시간 한도 초과" };
      return out;
    }

    const isHttps = url.protocol === "https:";
    const defaultPort = isHttps ? 443 : 80;
    const port = url.port ? Number(url.port) : defaultPort;
    const connectPort = o.portMap?.[port] ?? port;
    const headers: Record<string, string> = {
      Host: url.host,
      "User-Agent": USER_AGENT,
      Accept: "text/html,application/xhtml+xml,*/*;q=0.8",
      "Accept-Encoding": "gzip, deflate, br",
      "Accept-Language": "ko,en;q=0.8",
      ...extraHeaders,
    };

    const { promise, resolve: resolveOutcome } = Promise.withResolvers<FetchOutcome>();
    let timedOut = false;
    let settled = false;
    const finish = (patch: Partial<FetchOutcome>) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolveOutcome({ ...out, ...patch });
    };
    const options: https.RequestOptions = {
      host: resolved.ip,
      port: connectPort,
      method: "GET",
      path: `${url.pathname}${url.search}`,
      headers,
      agent: false,
    };
    if (isHttps) {
      Object.assign(options, {
        servername: isIP(host) ? undefined : host,
        minVersion: "TLSv1",
        rejectUnauthorized: true,
        ca: o.ca,
      });
    }
    const req = (isHttps ? https : http).request(options, (res) => {
      const tls = isHttps ? tlsInfoOf(res.socket as TLSSocket) : null;
      const flat: Record<string, string> = {};
      for (const [k, v] of Object.entries(res.headers)) {
        if (k === "set-cookie" || v === undefined) continue;
        flat[k] = Array.isArray(v) ? v.join(", ") : v;
      }
      const base = { status: res.statusCode ?? null, headers: flat, setCookies: res.headers["set-cookie"] ?? [], tls };
      if (base.status !== null && REDIRECT_STATUSES[base.status] && flat.location) {
        res.destroy();
        finish(base);
        return;
      }
      const encoding = (res.headers["content-encoding"] ?? "").trim().toLowerCase();
      const decoder = decoderFor(encoding);
      if (encoding && encoding !== "identity" && !decoder) {
        finish({ ...base, body: "", truncated: false, error: { kind: "other", message: `지원하지 않는 압축 형식(${encoding.slice(0, 40)})` } });
        res.destroy();
        return;
      }
      const stream: NodeJS.ReadableStream = decoder ? res.pipe(decoder) : res;
      const chunks: Buffer[] = [];
      let size = 0;
      const done = (truncated: boolean) => finish({ ...base, body: Buffer.concat(chunks).toString("utf8"), truncated });
      // A broken stream (bad compression, reset mid-body) keeps status and headers but no body to judge.
      const broken = () => finish({ ...base, body: "", truncated: false, error: { kind: "other", message: "응답 본문을 끝까지 받지 못함" } });
      stream.on("data", (chunk: Buffer) => {
        if (settled) return;
        const room = maxBytes - size;
        if (chunk.length > room) {
          chunks.push(chunk.subarray(0, room));
          // Settle first: destroying the response can emit "aborted" synchronously.
          done(true);
          res.destroy();
          decoder?.destroy();
          return;
        }
        chunks.push(chunk);
        size += chunk.length;
      });
      stream.on("end", () => done(false));
      stream.on("error", broken);
      res.on("error", broken);
      res.on("aborted", broken);
    });
    const timer = setTimeout(() => {
      timedOut = true;
      req.destroy(new Error("timeout"));
    }, timeoutMs);
    req.on("error", (err: NodeJS.ErrnoException) => finish({ error: classifyError(err, timedOut) }));
    req.end();
    return promise;
  }

  return {
    limit: o.limit,
    used: () => used,
    remaining: () => Math.max(0, o.limit - used),
    async get(rawUrl, opts) {
      const redirects: string[] = [];
      let current = rawUrl;
      let headers = opts.headers;
      let origin: string | null = null;
      let legacy: FetchOutcome["legacyTlsHop"];
      const finalize = (out: FetchOutcome): FetchOutcome => (legacy && out.legacyTlsHop === undefined ? { ...out, legacyTlsHop: legacy } : out);
      for (let hop = 0; ; hop++) {
        let url: URL;
        try {
          url = normalizeTargetUrl(current);
        } catch (e) {
          const out = emptyOutcome(rawUrl, redirects, current);
          out.error = { kind: "blocked", message: e instanceof ToolError ? e.message : "허용되지 않는 주소" };
          return finalize(out);
        }
        origin ??= url.origin;
        // Credentials never follow a redirect to another origin; the CORS probe Origin header may.
        if (headers && url.origin !== origin) headers = withoutCredentials(headers);
        const canFollow = hop < opts.followRedirects;
        const out = await single(url, rawUrl, [...redirects], opts.maxBytes, headers);
        const location = out.headers.location;
        if (!canFollow || out.status === null || !REDIRECT_STATUSES[out.status] || !location) return finalize(out);
        if (!legacy && isLegacyTls(out.tls?.protocol)) legacy = { url: url.href, protocol: out.tls!.protocol! };
        let next: string;
        try {
          next = new URL(location, url).href;
        } catch {
          return finalize(out);
        }
        redirects.push(url.href);
        current = next;
      }
    },
  };
}
