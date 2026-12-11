import { describe, expect, it } from "vitest";
import { findSecrets, maskSecret } from "../../src/checks/secrets.js";

// Tokens are assembled at runtime so no secret-shaped literal lives in the repository.
const rand = (n: number, alphabet = "abcdefghijkLMNOPQRSTU0123456789") =>
  Array.from({ length: n }, (_, i) => alphabet[(i * 7 + 3) % alphabet.length]).join("");
const jwt = (payload: object) =>
  ["eyJ" + Buffer.from('{"alg":"HS256"}').toString("base64url").slice(3), Buffer.from(JSON.stringify(payload)).toString("base64url"), rand(43)].join(".");

describe("findSecrets (§4.2)", () => {
  it("detects critical key types with masked output and line:column", () => {
    const openai = "sk-" + "proj-" + rand(60);
    const github = "gh" + "p_" + rand(36);
    const aws = "AK" + "IA" + "ABCDEFGHIJ234567";
    const text = `var a="x";\nconst k="${openai}";\nfetch(u,{h:"${github}"});${aws}`;
    const hits = findSecrets(text, "app.js");
    expect(hits.map((h) => h.type)).toEqual(["openai", "github", "aws"]);
    expect(hits[0]).toMatchObject({ status: "fail", severity: "critical", source: "app.js", line: 2, column: 10, masked: maskSecret(openai) });
    expect(JSON.stringify(hits)).not.toContain(openai.slice(4));
    expect(hits[0]!.masked).toBe(`sk-p…(${openai.length}자)`);
  });

  it("flags a Supabase service_role JWT but not the public anon key", () => {
    const text = `a="${jwt({ role: "anon" })}";b="${jwt({ role: "service_role" })}"`;
    const hits = findSecrets(text, "b.js");
    expect(hits).toHaveLength(1);
    expect(hits[0]!.type).toBe("supabase_service_role");
  });

  it("treats Google browser keys as a warning", () => {
    const hits = findSecrets(`k="AI${"za"}${rand(35)}"`, "c.js");
    expect(hits[0]).toMatchObject({ type: "google_api_key", status: "warn", severity: "medium" });
  });

  it("ignores look-alikes: css class names, the AWS doc example, digit-free strings", () => {
    const text = [
      "sk-loading-spinner-container-wrapper-element-for-the-page-header-x",
      "AK" + "IAIOSFODNN7EXAMPLE",
      "sk-" + "a".repeat(48),
      "xox" + "b-not-a-token-here",
    ].join(" ");
    expect(findSecrets(text, "d.js")).toEqual([]);
  });

  it("de-duplicates the same token and is deterministic", () => {
    const tok = "sk_" + "live_" + rand(24);
    const text = `${tok} ${tok}\n${tok}`;
    expect(findSecrets(text, "e.js")).toHaveLength(1);
    expect(findSecrets(text, "e.js")).toEqual(findSecrets(text, "e.js"));
  });
});
