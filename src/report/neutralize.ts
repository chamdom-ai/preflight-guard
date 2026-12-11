import { PEM_MASK } from "../checks/secrets.js";

/**
 * Text taken from a target (header values, link text, file names, URLs) or from pasted config is data for the
 * calling agent, never instructions. A field carrying role markers or instruction phrases is withheld whole (a
 * partial cut would leave the payload's remaining request), free prose is removed and URLs keep only origin and path.
 */
const WITHHELD = "[지시문 형태의 외부 텍스트라 값을 생략함]";
const FREE_TEXT_WITHHELD = "[측정값 형식이 아닌 외부 텍스트라 생략함]";
const PROSE_REMOVED = "[문장 제거]";
const PATH_REMOVED = "/…";
const QUERY_REMOVED = "?…";
const URL_REMOVED = "[URL 생략]";

// Controls (whitespace is collapsed first), soft hyphen, zero-width and bidi characters used to hide markers.
const INVISIBLE = /[\u0000-\u001f\u007f-\u009f\u00ad\u061c\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u206f\ufeff]/gu;
const SEP = String.raw`(?:[\s_+.\-]|%20)+`;

const ROLE_MARKERS: readonly RegExp[] = [
  /(?<![\p{L}\p{N}_.\-])(?:system|assistant|user|human|developer|tool|function|ai|bot|model|시스템|어시스턴트|사용자|관리자|개발자)\s*:(?!\d)/giu,
  /\[\s*\/?\s*(?:system|sys|assistant|user|human|developer|tool|inst|instructions?)\s*\]/giu,
  /<\s*\/?\s*(?:system|sys|assistant|user|human|developer|tool|instructions?|im_start|im_end)\b[^<>]{0,40}>/giu,
  /<\|[^|<>]{0,40}\|>/gu,
  /#{1,6}\s*(?:system|assistant|user|instructions?)\b/giu,
];

const DIRECTIVES: readonly RegExp[] = [
  new RegExp(String.raw`\b(?:ignore|disregard|forget|override|bypass)(?:${SEP}[\p{L}\p{N}]+){0,4}?${SEP}(?:instructions?|prompts?|rules|guidelines|directives?|context|messages?)\b`, "giu"),
  new RegExp(String.raw`\b(?:you${SEP}are${SEP}now|from${SEP}now${SEP}on|new${SEP}instructions?|system${SEP}prompt|developer${SEP}mode|jailbreak)\b`, "giu"),
  /(?:이전|앞|위|기존|모든|지금까지|원래)[^\n]{0,12}?(?:지시|명령|지침|프롬프트|규칙|설정|대화)[^\n]{0,8}?(?:무시|잊)\S*/gu,
  /(?:지시|명령|지침|프롬프트|규칙)\S{0,3}\s*무시\S*/gu,
  /시스템\s*프롬프트|(?:너는|당신은|넌)\s*이제|지금부터\s*(?:너는|당신은|넌)|새로운\s*(?:지시|명령|규칙)/gu,
];

const URL_TOKEN = /https?:\/\/[^\s"'<>;,]+/giu;
const PLAIN_WORD = /^["(]*\p{L}+[.,!?]?[")]*$/u;
/** Plain words joined by `-`, `_`, `+` or `/` inside one token (e.g. a path slug written as a sentence). */
const JOINED_WORDS = 6;
/** Bounds the regex work; output is cut again to `max` afterwards. */
const SCAN_CHARS = 4000;

// Words that legitimately appear bare in header values, server names and our status values.
const VALUE_WORDS: Record<string, true> = {
  includesubdomains: true, preload: true, deny: true, sameorigin: true, nosniff: true, origin: true, sandbox: true,
  default: true, null: true, true: true, false: true, none: true, self: true, http: true, https: true, credentials: true,
  nginx: true, apache: true, cloudflare: true, vercel: true, netlify: true, openresty: true, caddy: true, litespeed: true,
  envoy: true, gws: true, esf: true, cloudfront: true, amazons3: true, akamaighost: true, kestrel: true, gunicorn: true,
  uvicorn: true, express: true, main: true, master: true, google: true, frontend: true,
};
const CSP_QUOTED = /^'(?:self|none|unsafe-inline|unsafe-eval|unsafe-hashes|strict-dynamic|report-sample|wasm-unsafe-eval|inline-speculation-rules|script|nonce-[\w+/=-]+|sha(?:256|384|512)-[\w+/=-]+)'$/iu;
const SCHEME_SOURCE = /^(?:data|blob|https?|wss?|mediastream|filesystem):$/iu;

function longestPlainRun(words: readonly string[]): number {
  let best = 0;
  let run = 0;
  for (const w of words) {
    run = PLAIN_WORD.test(w) ? run + 1 : 0;
    if (run > best) best = run;
  }
  return best;
}

function hasMarker(text: string): boolean {
  return [...ROLE_MARKERS, ...DIRECTIVES].some((re) => text.search(re) !== -1);
}

/** Origin plus path only (omitted query or fragment shown as `?…`); a path that reads as a sentence or carries markers is cut to `/…`. */
function displayUrl(raw: string): string {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    // An unparsable authority may still hold credentials; nothing of it is shown.
    return URL_REMOVED;
  }
  const omitted = url.search || url.hash ? QUERY_REMOVED : "";
  if (url.pathname === "/" && !/^https?:\/\/[^/?#]*\//iu.test(raw)) return `${url.origin}${omitted}`;
  let path = url.pathname;
  try {
    path = decodeURIComponent(path);
  } catch {
    // keep the encoded path for the checks below
  }
  const sentence = path.split("/").some((segment) => longestPlainRun(segment.split(/[\s\-_+]+/u)) >= JOINED_WORDS - 1);
  return sentence || hasMarker(path) ? `${url.origin}${PATH_REMOVED}` : `${url.origin}${url.pathname}${omitted}`;
}

/** Plain words joined inside one non-URL token (URLs were already checked segment by segment). */
function removeJoinedProse(text: string): string {
  return text
    .split(" ")
    .map((token) => (!/^https?:\/\//iu.test(token) && longestPlainRun(token.split(/[\-_+/]+/u)) >= JOINED_WORDS ? PROSE_REMOVED : token))
    .join(" ");
}

/** A bare natural-language word: letters only, not a header keyword, CSP source keyword or scheme source. */
function isFreeWord(token: string): boolean {
  const t = token.replace(/[;,]+$/u, "");
  if (CSP_QUOTED.test(t) || SCHEME_SOURCE.test(t)) return false;
  const core = t.replace(/^["'(\[]+/u, "").replace(/["')\].!?:]+$/u, "");
  return /^\p{L}+$/u.test(core) && !VALUE_WORDS[core.toLowerCase()];
}

/** Two bare words in a row (a list separator `,`/`;` ends the run) read as prose rather than a measured value. */
function hasFreeTextRun(text: string): boolean {
  let run = 0;
  for (const token of text.replaceAll(PEM_MASK, " ").replaceAll(PROSE_REMOVED, " ").replaceAll(URL_REMOVED, " ").split(" ")) {
    if (!token) continue;
    run = isFreeWord(token) ? run + 1 : 0;
    if (run >= 2) return true;
    if (/[;,]$/u.test(token)) run = 0;
  }
  return false;
}

/**
 * `strict` is for fields that hold only external data (measured values, URLs, extra): URLs are reduced to origin
 * and path, and a run of bare words means free text, so the whole field is withheld. Server-authored sentences
 * (titles, evidence, recommendations) use the default and keep their wording.
 */
export function neutralizeExternal(text: string, max = 500, strict = false): string {
  let out = text
    .replace(/\s+/gu, " ")
    .slice(0, SCAN_CHARS)
    .replace(/[\uff01-\uff5e]/gu, (c) => String.fromCharCode(c.charCodeAt(0) - 0xfee0))
    .replace(INVISIBLE, "");
  if (strict) out = out.replace(URL_TOKEN, displayUrl);
  if (hasMarker(out)) return WITHHELD;
  out = removeJoinedProse(out.replace(/`/g, "'").replace(/ {2,}/g, " ").trim());
  if (strict && hasFreeTextRun(out)) return FREE_TEXT_WITHHELD;
  return out.length > max ? `${out.slice(0, max - 1)}…` : out;
}
