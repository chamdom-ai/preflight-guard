import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { VERSION } from "../core/constants.js";
import type { Deps } from "../preflight.js";
import { createMcpServer, isToolName, type LogFn, type LogLine } from "./tools.js";

const BODY_MAX = 1_000_000;

const SECURITY_HEADERS: Record<string, string> = {
  "strict-transport-security": "max-age=31536000; includeSubDomains",
  "content-security-policy": "default-src 'none'; frame-ancestors 'none'",
  "x-frame-options": "DENY",
  "x-content-type-options": "nosniff",
  "referrer-policy": "no-referrer",
  "permissions-policy": "camera=(), microphone=(), geolocation=()",
};

const CORS_HEADERS: Record<string, string> = {
  "access-control-allow-origin": "*",
  "access-control-allow-methods": "POST, OPTIONS",
  "access-control-allow-headers": "content-type, accept, authorization, mcp-protocol-version, mcp-session-id",
  "access-control-expose-headers": "mcp-session-id",
};

const INTRO = [
  "PreFlight Guard MCP — 런칭 전 1분 비침습 보안·컴플라이언스 점검",
  "",
  "MCP endpoint: POST /mcp (Streamable HTTP, stateless)",
  "Tools: run_preflight, inspect_http_security, scan_exposed_assets, check_legal_compliance, scan_public_repo, analyze_config",
  "",
  "점검 결과는 자동 점검 결과이며 법률 자문이나 침투 테스트를 대체하지 않습니다.",
].join("\n");

function send(res: ServerResponse, status: number, type: string, body: string, extra: Record<string, string> = {}): void {
  res.writeHead(status, { "content-type": type, ...extra });
  res.end(body);
}

function jsonRpcError(res: ServerResponse, status: number, code: number, message: string): void {
  send(res, status, "application/json", JSON.stringify({ jsonrpc: "2.0", error: { code, message }, id: null }));
}

type Parsed = { ok: true; body: object } | { ok: false };

/** Parses a JSON-RPC message (object or batch array); on failure it has already answered 413/400. */
async function readJson(req: IncomingMessage, res: ServerResponse): Promise<Parsed> {
  const declared = Number(req.headers["content-length"] ?? 0);
  if (declared > BODY_MAX) {
    jsonRpcError(res, 413, -32600, "Request body too large");
    req.resume();
    return { ok: false };
  }
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of req as AsyncIterable<Buffer>) {
    size += chunk.length;
    if (size > BODY_MAX) {
      jsonRpcError(res, 413, -32600, "Request body too large");
      req.destroy();
      return { ok: false };
    }
    chunks.push(chunk);
  }
  let body: unknown;
  try {
    body = JSON.parse(Buffer.concat(chunks).toString("utf8"));
  } catch {
    jsonRpcError(res, 400, -32700, "Parse error");
    return { ok: false };
  }
  if (typeof body !== "object" || body === null) {
    jsonRpcError(res, 400, -32600, "Invalid Request");
    return { ok: false };
  }
  return { ok: true, body };
}

/** The SDK's "Tool <name> not found" error repeats the caller's text; unknown names get a fixed error instead. */
function callsUnknownTool(body: unknown): boolean {
  const messages: unknown[] = Array.isArray(body) ? body : [body];
  return messages.some((m) => {
    if (typeof m !== "object" || m === null || !("method" in m) || m.method !== "tools/call") return false;
    const params = "params" in m && typeof m.params === "object" && m.params !== null ? m.params : null;
    const name = params && "name" in params ? params.name : null;
    return typeof name !== "string" || !isToolName(name);
  });
}

export function createHttpServer(deps: Deps, opts: { log?: LogFn } = {}): Server {
  const log = opts.log ?? ((line: LogLine) => console.log(JSON.stringify(line)));
  return createServer(async (req, res) => {
    for (const [k, v] of Object.entries(SECURITY_HEADERS)) res.setHeader(k, v);
    const path = (req.url ?? "/").split("?")[0];
    try {
      if (path === "/healthz" && req.method === "GET") {
        return send(res, 200, "application/json", JSON.stringify({ ok: true, name: "preflight-guard-mcp", version: VERSION }));
      }
      if (path === "/" && req.method === "GET") return send(res, 200, "text/plain; charset=utf-8", INTRO);
      if (path !== "/mcp") return send(res, 404, "text/plain; charset=utf-8", "Not Found");

      for (const [k, v] of Object.entries(CORS_HEADERS)) res.setHeader(k, v);
      if (req.method === "OPTIONS") return send(res, 204, "text/plain", "");
      if (req.method !== "POST") return jsonRpcError(res, 405, -32000, "Method not allowed. Use POST /mcp (stateless).");

      const parsed = await readJson(req, res);
      if (!parsed.ok) return;
      if (callsUnknownTool(parsed.body)) {
        const id = !Array.isArray(parsed.body) && "id" in parsed.body ? parsed.body.id : null;
        return send(res, 200, "application/json", JSON.stringify({ jsonrpc: "2.0", id, error: { code: -32602, message: "Unknown tool" } }));
      }
      const server = createMcpServer(deps, log);
      const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined, enableJsonResponse: true });
      res.on("close", () => {
        void transport.close();
        void server.close();
      });
      await server.connect(transport);
      await transport.handleRequest(req, res, parsed.body);
    } catch (e) {
      log({ tool: "http", origin: "-", ms: 0, outcome: `error:${e instanceof Error ? e.name : "unknown"}` });
      if (!res.headersSent) jsonRpcError(res, 500, -32603, "Internal error");
      else res.end();
    }
  });
}
