import { LIMITS } from "../core/constants.js";
import { type Finding, type Severity, type Status, ToolError } from "../core/types.js";
import type { Fetcher, FetchOutcome } from "../net/safe-fetch.js";
import { analyzeConfig, type ConfigAnalysis, type ConfigKind } from "./config.js";

function mk(id: string, title: string, status: Status, severity: Severity, value: string | null, evidence: string, recommendation: string | null, fixKeys: string[] = []): Finding {
  const actionable = status === "fail" || status === "warn";
  return { id, area: "exposure", title, status, severity, value, evidence, recommendation: actionable ? recommendation : null, fixKeys: actionable ? fixKeys : [] };
}

export function parseGithubUrl(input: string): { owner: string; repo: string } {
  const invalid = () => new ToolError("INVALID_URL", "https://github.com/<owner>/<repo> 형식의 공개 레포 URL만 점검합니다.");
  if (input.length > LIMITS.urlChars) throw invalid();
  const raw = input.trim();
  if (!raw) throw new ToolError("INVALID_URL", "GitHub 레포 URL을 입력해 주세요(예: https://github.com/owner/repo).");
  let url: URL;
  try {
    url = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(raw) ? raw : `https://${raw}`);
  } catch {
    throw invalid();
  }
  const host = url.hostname.toLowerCase();
  // Exactly /<owner>/<repo>, optionally ending in ".git" or "/"; no query, fragment or deeper path.
  const m = /^\/([A-Za-z0-9-]{1,39})\/([A-Za-z0-9._-]{1,100}?)(?:\.git)?\/?$/.exec(url.pathname);
  if (url.protocol !== "https:" || url.username || url.password || (host !== "github.com" && host !== "www.github.com") || url.port || url.search || url.hash || !m) throw invalid();
  return { owner: m[1]!, repo: m[2]! };
}

const ENV_TEMPLATES: Record<string, true> = { ".env.example": true, ".env.sample": true, ".env.template": true };
const CONFIG_FILES: ReadonlyArray<readonly [string, ConfigKind]> = [
  ["next.config.js", "nextjs"],
  ["next.config.mjs", "nextjs"],
  ["next.config.ts", "nextjs"],
  ["nginx.conf", "nginx"],
];
const NOTABLE_ROOT = /^(next\.config\.(js|mjs|ts)|nginx\.conf|vercel\.json|netlify\.toml|_headers|wrangler\.(toml|jsonc?)|Dockerfile|docker-compose\.ya?ml|firebase\.json|vite\.config\.(js|ts|mjs))$/;

function globToRegExp(glob: string): RegExp {
  const body = glob.replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*\*?/g, ".*").replace(/\?/g, ".");
  return new RegExp(`^${body}$`);
}

/** True when a .gitignore (last matching rule wins, negations honored) ignores a root `.env`. */
export function gitignoreCoversEnv(gitignore: string): boolean {
  let ignored = false;
  for (const rawLine of gitignore.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;
    const negated = line.startsWith("!");
    const pattern = (negated ? line.slice(1) : line).replace(/^\//, "").replace(/\/$/, "");
    if (pattern.includes("/") && !pattern.startsWith("**/")) continue;
    if (globToRegExp(pattern.replace(/^\*\*\//, "")).test(".env")) ignored = !negated;
  }
  return ignored;
}

function githubError(o: FetchOutcome): ToolError | null {
  if (o.status === 404 || o.status === 451) return new ToolError("REPO_NOT_FOUND", "레포를 찾을 수 없거나 비공개입니다. 공개 레포만 점검할 수 있습니다.");
  if ((o.status === 403 || o.status === 429) && (o.headers["x-ratelimit-remaining"] === "0" || o.status === 429)) {
    return new ToolError("GITHUB_RATE_LIMITED", "GitHub API 요청 한도에 걸렸습니다. 잠시 후 다시 시도해 주세요.");
  }
  return null;
}

function json<T>(o: FetchOutcome): T | null {
  try {
    return JSON.parse(o.body) as T;
  } catch {
    return null;
  }
}

export interface RepoScan {
  findings: Finding[];
  extra: Record<string, unknown>;
  /** GitHub could not be reached; the caller reports `verdict: "unmeasurable"`. */
  unmeasurable: boolean;
  /** Kind of the analysed root config, used to pick fix snippets. */
  configKind: ConfigKind | null;
}

/** R4: GitHub REST API + raw host only, ≤5 requests (fetcher limit). */
export async function scanPublicRepo(fetcher: Fetcher, url: string, token?: string): Promise<RepoScan> {
  const { owner, repo } = parseGithubUrl(url);
  const apiHeaders: Record<string, string> = { Accept: "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28" };
  if (token) apiHeaders.Authorization = `Bearer ${token}`;
  const api = (path: string) => fetcher.get(`https://api.github.com/repos/${owner}/${repo}${path}`, { maxBytes: LIMITS.htmlBytes, followRedirects: 1, headers: apiHeaders });
  const raw = (ref: string, file: string) =>
    fetcher.get(`https://raw.githubusercontent.com/${owner}/${repo}/${encodeURIComponent(ref)}/${file}`, { maxBytes: LIMITS.configBytes, followRedirects: 1 });

  const meta = await api("");
  const metaError = githubError(meta);
  if (metaError) throw metaError;
  const info = meta.status === 200 ? json<{ default_branch?: string; private?: boolean; full_name?: string }>(meta) : null;
  // Only public repositories are scanned, even when a token could read private ones.
  if (info && info.private !== false) throw new ToolError("REPO_NOT_FOUND", "레포를 찾을 수 없거나 비공개입니다. 공개 레포만 점검할 수 있습니다.");
  const unreachable = (o: FetchOutcome, what: string): RepoScan => ({
    findings: [mk("reach.github", "GitHub 연결", "warn", "low", o.status === null ? null : `HTTP ${o.status}`, `${what}(${o.error?.message ?? `HTTP ${o.status}`})`, "잠시 후 다시 시도하세요.")],
    extra: {},
    unmeasurable: true,
    configKind: null,
  });
  if (!info?.default_branch) return unreachable(meta, "GitHub API 응답을 받지 못함");
  const branch = info.default_branch;
  const listing = await api(`/contents/?ref=${encodeURIComponent(branch)}`);
  const listError = githubError(listing);
  if (listError) throw listError;
  // Absence of .env is only inferred from a complete, successful root listing.
  const parsed: unknown = listing.status === 200 && !listing.truncated && !listing.error ? json<unknown>(listing) : null;
  if (!Array.isArray(parsed)) return unreachable(listing, "루트 파일 목록을 받지 못함");
  // The Contents API lists at most 1,000 entries; at the cap, absence of .env cannot be proven.
  if (parsed.length >= 1000) return unreachable(listing, "루트 항목이 1,000개 이상이라 목록이 잘렸을 수 있음");
  const entries = parsed.filter((e): e is { name: string; type?: string } => typeof e === "object" && e !== null && typeof e.name === "string");
  const files = entries.filter((e) => e.type === "file").map((e) => e.name).sort();
  const has = (name: string) => files.includes(name);

  const envFiles = files.filter((f) => /^\.env(\..+)?$/.test(f) && !ENV_TEMPLATES[f]);
  const findings: Finding[] = [
    envFiles.length
      ? mk("repo.env_committed", ".env 파일 커밋", "fail", "critical", envFiles.join(", "), `루트에 환경 파일이 커밋됨: ${envFiles.join(", ")}`, "레포에서 .env를 지우고(히스토리 포함) 들어 있던 키를 모두 교체하세요.", ["secret.rotate", "repo.gitignore"])
      : mk("repo.env_committed", ".env 파일 커밋", "pass", "critical", null, "루트에 커밋된 .env 없음", null),
  ];

  let gitignore: string | null = null;
  if (has(".gitignore")) {
    const g = await raw(branch, ".gitignore");
    gitignore = g.status === 200 && !g.error && !g.truncated ? g.body : null;
  }
  if (!has(".gitignore")) {
    findings.push(mk("repo.gitignore", ".gitignore", "warn", "medium", null, ".gitignore 없음", ".gitignore를 추가하세요.", ["repo.gitignore"]));
    findings.push(mk("repo.gitignore_env", ".gitignore의 .env 무시", "fail", "high", null, ".gitignore가 없어 .env가 무시되지 않음", ".gitignore에 .env와 .env*.local을 추가하세요.", ["repo.gitignore"]));
  } else if (gitignore === null) {
    findings.push(mk("repo.gitignore", ".gitignore", "pass", "medium", null, ".gitignore 있음", null));
    findings.push(mk("repo.gitignore_env", ".gitignore의 .env 무시", "info", "high", null, ".gitignore 내용을 받지 못함(요청 한도 또는 오류)", null));
  } else {
    findings.push(mk("repo.gitignore", ".gitignore", "pass", "medium", null, ".gitignore 있음", null));
    findings.push(
      gitignoreCoversEnv(gitignore)
        ? mk("repo.gitignore_env", ".gitignore의 .env 무시", "pass", "high", null, ".env가 무시됨", null)
        : mk("repo.gitignore_env", ".gitignore의 .env 무시", "fail", "high", null, ".gitignore가 .env를 무시하지 않음", ".gitignore에 .env와 .env*.local을 추가하세요.", ["repo.gitignore"]),
    );
  }
  findings.push(
    has(".env.example") || has(".env.sample") || has(".env.template")
      ? mk("repo.env_example", ".env.example", "pass", "low", null, "환경변수 예시 파일 있음", null)
      : mk("repo.env_example", ".env.example", "warn", "low", null, "환경변수 예시 파일 없음", "값 없이 키 이름만 적은 .env.example을 두면 실수로 .env를 커밋하는 일이 줄어듭니다.", ["repo.env_example"]),
  );
  const notable = files.filter((f) => NOTABLE_ROOT.test(f));
  findings.push(mk("repo.root_configs", "루트 설정 파일", "info", "low", notable.join(", ") || null, notable.length ? `설정 파일 ${notable.length}개` : "알려진 설정 파일 없음", null));

  const extra: Record<string, unknown> = { repository: `${owner}/${repo}`, defaultBranch: branch, rootFiles: files.slice(0, 100) };
  let configKind: ConfigKind | null = null;
  const configFile = CONFIG_FILES.find(([name]) => has(name));
  if (configFile) {
    const [name, kind] = configFile;
    const c = await raw(branch, name);
    const result = c.status === 200 && !c.truncated ? tryAnalyze(c.body, kind, name) : null;
    if (result) {
      findings.push(...result.findings.map((f) => ({ ...f, title: `${name}: ${f.title}` })));
      extra.config = { file: name, kind };
      configKind = kind;
    } else {
      extra.config = { file: name, kind, error: c.truncated ? "파일이 100KB를 넘어 분석하지 않음" : (c.error?.message ?? `HTTP ${c.status}`) };
    }
  }
  return { findings, extra, unmeasurable: false, configKind };
}

function tryAnalyze(content: string, kind: ConfigKind, name: string): ConfigAnalysis | null {
  try {
    return analyzeConfig(content, kind, name);
  } catch {
    return null;
  }
}
