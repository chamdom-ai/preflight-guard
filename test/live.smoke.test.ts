import { describe, expect, it } from "vitest";
import type { Report } from "../src/core/types.js";
import { HostRateLimiter } from "../src/net/rate-limit.js";
import { type Deps, runTool } from "../src/preflight.js";
import { renderMarkdown } from "../src/report/render.js";

// Real network (pnpm test:live). Excluded from `pnpm test`.
const deps = (): Deps => ({ limiter: new HostRateLimiter(60_000, 30) });
const verdictOf = (r: Report) => ({
  verdict: r.verdict,
  grade: r.grade,
  score: r.score,
  top3: r.top3,
  statuses: r.findings.map((f) => `${f.id}:${f.status}`),
});

describe("live smoke", { timeout: 90_000 }, () => {
  it("example.com twice gives the same result within 10 requests (scenario A, R5.4)", async () => {
    const a = await runTool("run_preflight", { url: "https://example.com" }, deps());
    const b = await runTool("run_preflight", { url: "https://example.com" }, deps());
    expect(a.verdict).toBe("graded");
    expect(verdictOf(a)).toEqual(verdictOf(b));
    expect(a.requests.used).toBeLessThanOrEqual(10);
    expect(a.durationMs).toBeLessThan(60_000);
    console.log(renderMarkdown(a).split("\n").slice(0, 12).join("\n"));
  });

  it("class.chamdom.ai legal + headers (scenario B)", async () => {
    const r = await runTool("run_preflight", { url: "https://class.chamdom.ai" }, deps());
    expect(["graded", "unmeasurable"]).toContain(r.verdict);
    if (r.verdict === "graded") expect(r.findings.some((f) => f.id === "legal.privacy")).toBe(true);
    console.log(`class.chamdom.ai → ${r.verdict} ${r.grade ?? ""} ${r.score ?? ""} (${r.requests.used} requests)`);
  });

  it("scan_public_repo on a public repository stays within 5 GitHub requests", async () => {
    const r = await runTool("scan_public_repo", { github_url: "https://github.com/vercel/next.js" }, deps());
    expect(r.requests.used).toBeLessThanOrEqual(5);
    expect(r.findings.some((f) => f.id === "repo.env_committed" || f.id === "reach.github")).toBe(true);
  });
});
