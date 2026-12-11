/**
 * Text taken from a target (header values, link text, file names, URLs) or from pasted config is data for the
 * calling agent, never instructions. Role markers, instruction phrases and free prose are removed before output;
 * URLs keep only origin and path.
 */
const ROLE_REMOVED = "[역할 표기 제거]";
const DIRECTIVE_REMOVED = "[외부 지시문 제거]";
const PROSE_REMOVED = "[문장 제거]";
const PATH_REMOVED = "/[경로 생략]";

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

const URL_TOKEN = /https?:\/\/[^\s"'<>]+/giu;
const PLAIN_WORD = /^["(]*\p{L}+[.,!?]?[")]*$/u;
/** Consecutive plain words that make a sentence rather than a measured value (strict fields only). */
const PROSE_WORDS = 4;
/** Plain words joined by `-`, `_`, `+` or `/` inside one token (e.g. a path slug written as a sentence). */
const JOINED_WORDS = 6;
/** Bounds the regex work; output is cut again to `max` afterwards. */
const SCAN_CHARS = 4000;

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

/** Origin plus path only; a path that reads as a sentence or carries markers is replaced. */
function displayUrl(raw: string): string {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    return raw.replace(/[?#].*$/u, "");
  }
  if (url.pathname === "/" && !/^https?:\/\/[^/?#]*\//iu.test(raw)) return url.origin;
  let path = url.pathname;
  try {
    path = decodeURIComponent(path);
  } catch {
    // keep the encoded path for the checks below
  }
  const sentence = path.split("/").some((segment) => longestPlainRun(segment.split(/[\s\-_+]+/u)) >= JOINED_WORDS - 1);
  return sentence || hasMarker(path) ? `${url.origin}${PATH_REMOVED}` : `${url.origin}${url.pathname}`;
}

function removeJoinedProse(text: string): string {
  return text
    .split(" ")
    .map((token) => (longestPlainRun(token.split(/[\-_+/]+/u)) >= JOINED_WORDS ? PROSE_REMOVED : token))
    .join(" ");
}

function removeProseRuns(text: string): string {
  const out: string[] = [];
  let run: string[] = [];
  const flush = () => {
    if (run.length >= PROSE_WORDS) out.push(PROSE_REMOVED);
    else out.push(...run);
    run = [];
  };
  for (const token of text.split(" ")) {
    if (PLAIN_WORD.test(token)) run.push(token);
    else {
      flush();
      out.push(token);
    }
  }
  flush();
  return out.join(" ");
}

/**
 * `strict` is for fields that hold only external data (measured values, URLs, extra): free prose of
 * {@link PROSE_WORDS}+ words is removed there. Server-authored sentences that embed a short external label use the default.
 */
export function neutralizeExternal(text: string, max = 500, strict = false): string {
  let out = text
    .replace(/\s+/gu, " ")
    .slice(0, SCAN_CHARS)
    .replace(/[\uff01-\uff5e]/gu, (c) => String.fromCharCode(c.charCodeAt(0) - 0xfee0))
    .replace(INVISIBLE, "")
    .replace(URL_TOKEN, displayUrl);
  for (const re of ROLE_MARKERS) out = out.replace(re, ROLE_REMOVED);
  for (const re of DIRECTIVES) out = out.replace(re, DIRECTIVE_REMOVED);
  out = removeJoinedProse(out.replace(/`/g, "'").replace(/ {2,}/g, " ").trim());
  if (strict) out = removeProseRuns(out);
  return out.length > max ? `${out.slice(0, max - 1)}…` : out;
}
