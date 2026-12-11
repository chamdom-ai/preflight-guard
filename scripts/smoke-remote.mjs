// R8.3–R8.4: external smoke test of a running MCP server. Usage: node scripts/smoke-remote.mjs http://127.0.0.1:8000
const base = (process.argv[2] ?? "").replace(/\/+$/, "");
if (!/^https?:\/\//.test(base)) {
  console.error("usage: node scripts/smoke-remote.mjs <base-url>");
  process.exit(2);
}

const DISCLAIMER = "> ⚠️ 본 결과는 공개 응답 기반의 런칭 전 기초 점검이며";
const TOOLS = ["analyze_config", "check_legal_compliance", "inspect_http_security", "run_preflight", "scan_exposed_assets", "scan_public_repo"];
let id = 0;
const failures = [];
const check = (name, ok, detail = "") => {
  console.log(`${ok ? "ok  " : "FAIL"} ${name}${detail ? ` — ${detail}` : ""}`);
  if (!ok) failures.push(name);
};

async function rpc(method, params) {
  const res = await fetch(`${base}/mcp`, {
    method: "POST",
    headers: { "content-type": "application/json", accept: "application/json, text/event-stream" },
    body: JSON.stringify({ jsonrpc: "2.0", id: ++id, method, params }),
    signal: AbortSignal.timeout(90_000),
  });
  const body = await res.json();
  if (body.error) throw new Error(`${method}: ${body.error.message}`);
  return body.result;
}

const health = await fetch(`${base}/healthz`);
const healthBody = await health.json().catch(() => null);
check("GET /healthz", health.status === 200 && healthBody?.ok === true, `${health.status} ${JSON.stringify(healthBody)}`);
check("security headers", (health.headers.get("content-security-policy") ?? "").includes("default-src 'none'"));
check("GET /mcp → 405", (await fetch(`${base}/mcp`)).status === 405);
check("unknown path → 404", (await fetch(`${base}/nope`)).status === 404);

const init = await rpc("initialize", { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "smoke-remote", version: "1" } });
check("initialize", init?.serverInfo?.name === "preflight-guard-mcp", JSON.stringify(init?.serverInfo));

const { tools } = await rpc("tools/list", {});
const names = tools.map((t) => t.name).sort();
check("tools/list = 6 tools", JSON.stringify(names) === JSON.stringify(TOOLS), names.join(", "));

const started = Date.now();
const run = await rpc("tools/call", { name: "run_preflight", arguments: { url: "https://example.com" } });
const text = run.content?.[0]?.text ?? "";
check(
  "run_preflight example.com",
  !run.isError && text.startsWith(DISCLAIMER) && ["graded", "unmeasurable"].includes(run.structuredContent?.verdict),
  `${run.structuredContent?.verdict} ${run.structuredContent?.grade ?? ""} ${run.structuredContent?.score ?? ""} in ${Date.now() - started}ms, ${run.structuredContent?.requests?.used} requests`,
);

const blocked = await rpc("tools/call", { name: "run_preflight", arguments: { url: "http://127.0.0.1:8080" } });
check("BLOCKED_TARGET for 127.0.0.1", blocked.isError === true && blocked.structuredContent?.error?.code === "BLOCKED_TARGET");

if (failures.length) {
  console.error(`\n${failures.length} check(s) failed`);
  process.exit(1);
}
console.log("\nall remote checks passed");
