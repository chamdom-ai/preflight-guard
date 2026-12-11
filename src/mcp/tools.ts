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

const URL_ARG = z.string().describe("점검할 공개 웹서비스 URL");
const STACK_ARG = z.enum(["nextjs", "vercel", "nginx", "cloudflare", "express"]).optional().describe("수정 코드 스택");
const READ_ONLY = { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true } as const;

const TOOLS = {
  run_preflight: {
    title: "런칭 전 종합 점검",
    description:
      "공개 웹서비스 URL의 보안 헤더·TLS·쿠키, 민감 경로 노출, 번들 속 API 키, 개인정보처리방침·약관 고지를 한 번에 점검해 등급, 우선순위, 수정 코드를 돌려줍니다.",
    inputSchema: { url: URL_ARG, stack: STACK_ARG },
    annotations: READ_ONLY,
  },
  inspect_http_security: {
    title: "HTTP 보안 점검",
    description:
      "공개 웹서비스 URL의 HTTPS 강제, 보안 헤더, TLS 버전·인증서, 쿠키 속성, CORS 설정을 점검합니다.",
    inputSchema: { url: URL_ARG, stack: STACK_ARG },
    annotations: READ_ONLY,
  },
  scan_exposed_assets: {
    title: "노출 자산 점검",
    description:
      "공개 웹서비스 URL의 민감 경로 노출, 공개 소스맵, 페이지·스크립트 속 API 키 패턴을 점검합니다.",
    inputSchema: { url: URL_ARG, stack: STACK_ARG },
    annotations: READ_ONLY,
  },
  check_legal_compliance: {
    title: "법적 고지 점검",
    description:
      "공개 웹서비스 메인 페이지의 개인정보처리방침·이용약관·사업자 정보·연락처 고지를 점검합니다.",
    inputSchema: { url: URL_ARG },
    annotations: READ_ONLY,
  },
  scan_public_repo: {
    title: "공개 GitHub 레포 위생 점검",
    description:
      "공개 GitHub 레포 루트의 환경 파일 커밋, .gitignore, 설정 파일을 점검합니다.",
    inputSchema: { github_url: z.string().describe("공개 GitHub 레포 URL") },
    annotations: READ_ONLY,
  },
  analyze_config: {
    title: "설정 코드 점검",
    description:
      "next.config.js 또는 nginx.conf 내용을 정적 분석해 보안 설정 누락과 수정 코드를 돌려줍니다.",
    inputSchema: {
      content: z.string().describe("설정 파일 내용"),
      kind: z.enum(["nextjs", "nginx"]).optional().describe("설정 종류"),
      filename: z.string().optional().describe("파일 이름"),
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
