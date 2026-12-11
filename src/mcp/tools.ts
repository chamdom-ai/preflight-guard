import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import { LIMITS, VERSION } from "../core/constants.js";
import { type ErrorCode, ToolError, type ToolName } from "../core/types.js";
import { type Deps, runTool } from "../preflight.js";
import { renderError, renderMarkdown } from "../report/render.js";

/** D-007 allowlist: the only fields any request log line may carry. */
export interface LogLine {
  tool: string;
  origin: string;
  ms: number;
  outcome: string;
}
export type LogFn = (line: LogLine) => void;

/** Process-wide concurrency gate: `concurrency` running, `queueMax` waiting, the rest rejected with BUSY. */
class Gate {
  #running = 0;
  #queue: (() => void)[] = [];
  constructor(
    private readonly concurrency: number,
    private readonly queueMax: number,
  ) {}

  async run<T>(fn: () => Promise<T>): Promise<T> {
    if (this.#running >= this.concurrency) {
      if (this.#queue.length >= this.queueMax) throw new ToolError("BUSY", "지금 점검 요청이 많습니다. 잠시 후 다시 시도해 주세요.");
      const { promise, resolve } = Promise.withResolvers<void>();
      this.#queue.push(resolve);
      await promise;
    } else {
      this.#running++;
    }
    try {
      return await fn();
    } finally {
      const next = this.#queue.shift();
      if (next) next();
      else this.#running--;
    }
  }
}

const gate = new Gate(LIMITS.concurrency, LIMITS.queueMax);

const URL_ARG = z.string().describe("점검할 공개 웹서비스 URL 또는 도메인 (예: https://example.com, example.com)");
const STACK_ARG = z
  .enum(["nextjs", "vercel", "nginx", "cloudflare", "express"])
  .optional()
  .describe("수정 코드를 받을 스택. 생략하면 응답 헤더로 추정하고, 추정하지 못하면 nginx·Next.js 둘 다 제공");
const READ_ONLY = { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true } as const;

const TOOLS = {
  run_preflight: {
    title: "런칭 전 종합 점검",
    description:
      "공개 웹서비스 URL 하나를 1분 안에 비침습 점검합니다: 보안 헤더·TLS·쿠키·CORS, .env/.git 등 민감 경로 노출, JS 번들 속 API 키, 개인정보처리방침·이용약관·사업자 정보 고지. 종합 등급(A~F), 영역별 요약, 우선순위 Top 3, 스택별 수정 코드를 돌려줍니다. 대상에는 GET 요청만 최대 10회 보내며 사설·내부 주소는 점검하지 않습니다.",
    inputSchema: { url: URL_ARG, stack: STACK_ARG },
    annotations: READ_ONLY,
  },
  inspect_http_security: {
    title: "HTTP 보안 점검",
    description:
      "HTTPS 강제·HSTS·CSP·클릭재킹·X-Content-Type-Options·Referrer-Policy·Permissions-Policy, TLS 버전·인증서 만료, 쿠키 Secure/HttpOnly/SameSite, CORS, 버전 정보 노출만 점검합니다. GET 최대 5회.",
    inputSchema: { url: URL_ARG, stack: STACK_ARG },
    annotations: READ_ONLY,
  },
  scan_exposed_assets: {
    title: "노출 자산 점검",
    description:
      "/.env, /.git/HEAD 같은 민감 경로 노출, 공개 소스맵, 메인 페이지 HTML과 스크립트 최대 3개 속 API 키·토큰 패턴만 점검합니다. 키는 앞 4자리만 보이게 가립니다. GET 최대 10회.",
    inputSchema: { url: URL_ARG, stack: STACK_ARG },
    annotations: READ_ONLY,
  },
  check_legal_compliance: {
    title: "법적 고지 점검",
    description:
      "한국 서비스 기준 개인정보처리방침 링크(정확한 명칭)·이용약관·사업자 정보·연락처, 개인정보 입력 폼 유무를 메인 페이지에서 확인합니다. 법률 자문이 아닌 고지 누락 점검입니다. GET 최대 4회.",
    inputSchema: { url: URL_ARG },
    annotations: READ_ONLY,
  },
  scan_public_repo: {
    title: "공개 GitHub 레포 위생 점검",
    description:
      "공개 GitHub 레포의 루트 파일만 보고 .env 커밋, .gitignore의 환경 파일 제외, .env.example 존재, 루트 next.config.*·nginx.conf 설정을 점검합니다. 비공개 레포는 다루지 않습니다. GitHub 요청 최대 5회.",
    inputSchema: { github_url: z.string().describe("공개 GitHub 레포 주소 (예: https://github.com/vercel/next.js)") },
    annotations: READ_ONLY,
  },
  analyze_config: {
    title: "설정 코드 점검",
    description:
      "사용자가 붙여 넣은 next.config.js 또는 nginx.conf 내용을 네트워크 요청 없이 정적 분석해 보안 헤더 누락, 이미지 원격 호스트 와일드카드, 디렉터리 목록, 설정 속 시크릿을 찾고 수정 코드를 제안합니다.",
    inputSchema: {
      content: z.string().describe("설정 파일 전체 내용 (UTF-8 100,000바이트 이하)"),
      kind: z.enum(["nextjs", "nginx"]).optional().describe("설정 종류. 생략하면 내용으로 판별"),
      filename: z.string().optional().describe("원래 파일 이름 (예: next.config.js)"),
    },
    annotations: READ_ONLY,
  },
} as const satisfies Record<ToolName, object>;

export const isToolName = (name: string): name is ToolName => Object.hasOwn(TOOLS, name);

function originOf(name: ToolName, args: Record<string, unknown>): string {
  if (name === "analyze_config") return "config";
  const raw = name === "scan_public_repo" ? args.github_url : args.url;
  if (typeof raw !== "string") return "-";
  try {
    return new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(raw) ? raw : `https://${raw}`).origin;
  } catch {
    return "-";
  }
}

async function callTool(name: ToolName, args: Record<string, unknown>, deps: Deps, log: LogFn): Promise<CallToolResult> {
  const started = Date.now();
  let outcome = "error:INTERNAL";
  try {
    const report = await gate.run(() => runTool(name, args, deps));
    outcome = report.verdict === "graded" ? `grade:${report.grade}` : "unmeasurable";
    return { content: [{ type: "text", text: renderMarkdown(report) }], structuredContent: report as unknown as Record<string, unknown> };
  } catch (e) {
    const error = e instanceof ToolError ? e : new ToolError("INTERNAL", "점검 중 내부 오류가 발생했습니다. 잠시 후 다시 시도해 주세요.");
    outcome = e instanceof ToolError ? `error:${error.code}` : `error:INTERNAL:${e instanceof Error ? e.name : "unknown"}`;
    return {
      isError: true,
      content: [{ type: "text", text: renderError(error) }],
      structuredContent: { error: { code: error.code satisfies ErrorCode, message: error.message } },
    };
  } finally {
    // D-007: exactly tool, origin, duration and outcome — never bodies, headers, cookies or query strings.
    log({ tool: name, origin: originOf(name, args), ms: Date.now() - started, outcome });
  }
}

export function createMcpServer(deps: Deps, log: LogFn = () => {}): McpServer {
  const server = new McpServer({ name: "preflight-guard-mcp", version: VERSION });
  for (const name of Object.keys(TOOLS) as ToolName[]) {
    const { title, description, inputSchema, annotations } = TOOLS[name];
    server.registerTool(name, { title, description, inputSchema, annotations }, (args: Record<string, unknown>) => callTool(name, args, deps, log));
  }
  return server;
}
