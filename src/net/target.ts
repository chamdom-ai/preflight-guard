import { lookup } from "node:dns/promises";
import { isIP } from "node:net";
import { LIMITS } from "../core/constants.js";
import { ToolError } from "../core/types.js";

const BLOCKED_MESSAGE =
  "사설·내부 주소는 점검하지 않으며, 공개 응답만 비침습으로 점검합니다. 공개 도메인(예: https://example.com)을 입력해 주세요.";

const UNSAFE_SCHEMES = /^(javascript|data|file|mailto|ftp|ftps|ws|wss|gopher|ssh|telnet|ldap|dict|smb|sftp|tel|blob|about|chrome|vbscript):/i;

/**
 * R7.1 ①~④ in order: URL shape, scheme, host/IP-literal block, port.
 * DNS (⑤) is checked separately by resolvePublic at connect time.
 */
export function normalizeTargetUrl(input: string): URL {
  if (input.length > LIMITS.urlChars) throw new ToolError("INVALID_URL", `URL이 너무 깁니다(최대 ${LIMITS.urlChars}자).`);
  const raw = input.trim();
  if (!raw) throw new ToolError("INVALID_URL", "점검할 URL이 비어 있습니다.");
  if (/\s/.test(raw)) throw new ToolError("INVALID_URL", "URL에 공백이 들어 있습니다.");

  let candidate = raw;
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(candidate)) {
    if (UNSAFE_SCHEMES.test(candidate)) {
      throw new ToolError("UNSUPPORTED_TARGET", "http·https 주소만 점검할 수 있습니다.");
    }
    candidate = `https://${candidate}`;
  }

  let url: URL;
  try {
    url = new URL(candidate);
  } catch {
    throw new ToolError("INVALID_URL", "URL 형식이 올바르지 않습니다.");
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    throw new ToolError("UNSUPPORTED_TARGET", "http·https 주소만 점검할 수 있습니다.");
  }
  if (url.username || url.password) {
    throw new ToolError("INVALID_URL", "계정 정보가 들어 있는 URL은 받지 않습니다.");
  }
  const host = bareHost(url.hostname);
  if (!host) throw new ToolError("INVALID_URL", "URL에 호스트가 없습니다.");
  if (isIP(host) ? isBlockedIp(host) : isBlockedHostname(host)) {
    throw new ToolError("BLOCKED_TARGET", BLOCKED_MESSAGE);
  }
  if (url.port !== "" && url.port !== "80" && url.port !== "443") {
    throw new ToolError("UNSUPPORTED_TARGET", "표준 포트(80·443)만 점검합니다.");
  }
  url.hash = "";
  return url;
}

export function bareHost(hostname: string): string {
  const h = hostname.startsWith("[") && hostname.endsWith("]") ? hostname.slice(1, -1) : hostname;
  return h.toLowerCase().replace(/\.$/, "");
}

const BLOCKED_SUFFIXES = [".localhost", ".local", ".internal", ".lan", ".home.arpa"];

export function isBlockedHostname(host: string): boolean {
  const h = bareHost(host);
  if (!h.includes(".")) return true;
  if (h === "localhost") return true;
  return BLOCKED_SUFFIXES.some((s) => h.endsWith(s)) || h === "home.arpa";
}

const V4_BLOCKS: ReadonlyArray<readonly [string, number]> = [
  ["0.0.0.0", 8],
  ["10.0.0.0", 8],
  ["100.64.0.0", 10],
  ["127.0.0.0", 8],
  ["169.254.0.0", 16],
  ["172.16.0.0", 12],
  ["192.0.0.0", 24],
  ["192.0.2.0", 24],
  ["192.168.0.0", 16],
  ["198.18.0.0", 15],
  ["198.51.100.0", 24],
  ["203.0.113.0", 24],
  ["224.0.0.0", 4],
  ["240.0.0.0", 4],
];

function v4ToInt(ip: string): number {
  const parts = ip.split(".").map(Number);
  return (((parts[0]! << 24) >>> 0) + (parts[1]! << 16) + (parts[2]! << 8) + parts[3]!) >>> 0;
}

const V4_BLOCK_INTS = V4_BLOCKS.map(([base, bits]) => {
  const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
  return [(v4ToInt(base) & mask) >>> 0, mask] as const;
});

function isBlockedV4(ip: string): boolean {
  const n = v4ToInt(ip);
  return V4_BLOCK_INTS.some(([base, mask]) => ((n & mask) >>> 0) === base);
}

/** Expands an IPv6 literal (optionally with a trailing dotted IPv4) to 16 bytes. */
function v6ToBytes(ip: string): number[] {
  let s = ip.split("%")[0]!;
  let tail: number[] = [];
  const lastColon = s.lastIndexOf(":");
  const maybeV4 = s.slice(lastColon + 1);
  if (maybeV4.includes(".")) {
    tail = maybeV4.split(".").map(Number);
    s = `${s.slice(0, lastColon + 1)}0:0`;
  }
  const [head, rest] = s.includes("::") ? (s.split("::") as [string, string]) : [s, null];
  const headGroups = head ? head.split(":").filter((g) => g !== "") : [];
  const restGroups = rest !== null && rest ? rest.split(":").filter((g) => g !== "") : [];
  const fill = 8 - headGroups.length - restGroups.length;
  const groups = [...headGroups, ...Array<string>(rest !== null ? fill : 0).fill("0"), ...restGroups];
  const bytes: number[] = [];
  for (const g of groups) {
    const v = parseInt(g, 16);
    bytes.push((v >> 8) & 0xff, v & 0xff);
  }
  if (tail.length === 4) bytes.splice(12, 4, ...tail);
  return bytes;
}

function prefixMatch(bytes: number[], prefix: number[], bits: number): boolean {
  for (let i = 0; i < bits; i++) {
    const byte = i >> 3;
    const bit = 7 - (i & 7);
    if (((bytes[byte]! >> bit) & 1) !== ((prefix[byte]! >> bit) & 1)) return false;
  }
  return true;
}

function embeddedV4(bytes: number[], offset: number): string {
  return bytes.slice(offset, offset + 4).join(".");
}

/** [prefix, bits, offset of embedded IPv4 to re-check (null = whole range blocked)] */
const V6_RULES: ReadonlyArray<readonly [number[], number, number | null]> = (
  [
    ["64:ff9b::", 96, 12], // NAT64
    ["64:ff9b:1::", 48, null], // local-use NAT64
    ["2002::", 16, 2], // 6to4
    ["2001::", 32, null], // Teredo
    ["2001:db8::", 32, null], // documentation
    ["fc00::", 7, null], // ULA
    ["fe80::", 10, null], // link-local
    ["fec0::", 10, null], // site-local (deprecated)
    ["ff00::", 8, null], // multicast
  ] as const
).map(([prefix, bits, offset]) => [v6ToBytes(prefix), bits, offset] as const);

function isBlockedV6(ip: string): boolean {
  const b = v6ToBytes(ip);
  if (b.length !== 16) return true;
  const zeroPrefix = (n: number) => b.slice(0, n).every((x) => x === 0);
  if (zeroPrefix(16)) return true; // ::
  if (zeroPrefix(15) && b[15] === 1) return true; // ::1
  if (zeroPrefix(10) && b[10] === 0xff && b[11] === 0xff) return isBlockedV4(embeddedV4(b, 12)); // ::ffff:a.b.c.d
  if (zeroPrefix(12)) return isBlockedV4(embeddedV4(b, 12)); // ::a.b.c.d (deprecated compat)
  for (const [prefix, bits, offset] of V6_RULES) {
    if (prefixMatch(b, prefix, bits)) return offset === null ? true : isBlockedV4(embeddedV4(b, offset));
  }
  return false;
}

export function isBlockedIp(ip: string): boolean {
  const kind = isIP(ip);
  if (kind === 4) return isBlockedV4(ip);
  if (kind === 6) return isBlockedV6(ip);
  return true;
}

export type Resolver = (host: string) => Promise<string[]>;

export const defaultResolver: Resolver = async (host) => {
  const results = await lookup(host, { all: true, verbatim: true });
  return results.map((r) => r.address);
};

export type ResolveResult = { ok: true; ip: string } | { ok: false; reason: "dns" };

/**
 * R7.1 ⑤: every resolved address must be public; the first IPv4 (else first address) is returned
 * so the caller can pin the connection to an address that was actually checked.
 */
export async function resolvePublic(
  host: string,
  resolve: Resolver,
  blocked: (ip: string) => boolean = isBlockedIp,
): Promise<ResolveResult> {
  const h = bareHost(host);
  if (isIP(h)) {
    if (blocked(h)) throw new ToolError("BLOCKED_TARGET", BLOCKED_MESSAGE);
    return { ok: true, ip: h };
  }
  let addresses: string[];
  try {
    addresses = await resolve(h);
  } catch {
    return { ok: false, reason: "dns" };
  }
  if (addresses.length === 0) return { ok: false, reason: "dns" };
  if (addresses.some((a) => blocked(a))) throw new ToolError("BLOCKED_TARGET", BLOCKED_MESSAGE);
  const ip = addresses.find((a) => isIP(a) === 4) ?? addresses[0]!;
  return { ok: true, ip };
}
