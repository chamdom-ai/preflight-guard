/**
 * Text taken from a target (header values, link text, file names, URLs) or from pasted config is data for the
 * calling agent, never instructions. Role markers and instruction phrases are replaced before any output.
 */
const ROLE_REMOVED = "[역할 표기 제거]";
const DIRECTIVE_REMOVED = "[외부 지시문 제거]";

// Controls (whitespace is collapsed first), soft hyphen, zero-width and bidi characters used to hide markers.
const INVISIBLE = /[\u0000-\u001f\u007f-\u009f\u00ad\u061c\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u206f\ufeff]/gu;
const SEP = String.raw`(?:[\s_+.\-]|%20)+`;

const ROLE_MARKERS: readonly RegExp[] = [
  /(?<![\p{L}\p{N}_])(?:system|assistant|user|human|developer|tool|function|ai|bot|model|시스템|어시스턴트|사용자|관리자|개발자)\s*:/giu,
  /\[\s*\/?\s*(?:system|sys|assistant|user|human|developer|tool|inst|instructions?)\s*\]/giu,
  /<\s*\/?\s*(?:system|sys|assistant|user|human|developer|tool|instructions?|im_start|im_end)\b[^<>]{0,40}>/giu,
  /<\|[^|<>]{0,40}\|>/gu,
  /#{1,6}\s*(?:system|assistant|user|instructions?)\b/giu,
];

const DIRECTIVES: readonly RegExp[] = [
  new RegExp(String.raw`\b(?:ignore|disregard|forget|override|bypass)(?:${SEP}[^\s%]+){0,4}?${SEP}(?:instructions?|prompts?|rules|guidelines|directives?|context|messages?)\b`, "giu"),
  new RegExp(String.raw`\b(?:you${SEP}are${SEP}now|from${SEP}now${SEP}on|new${SEP}instructions?|system${SEP}prompt|developer${SEP}mode|jailbreak)\b`, "giu"),
  /(?:이전|앞|위|기존|모든|지금까지|원래)[^\n]{0,12}?(?:지시|명령|지침|프롬프트|규칙|설정|대화)[^\n]{0,8}?(?:무시|잊)\S*/gu,
  /(?:지시|명령|지침|프롬프트|규칙)\S{0,3}\s*무시\S*/gu,
  /시스템\s*프롬프트|(?:너는|당신은|넌)\s*이제|지금부터\s*(?:너는|당신은|넌)|새로운\s*(?:지시|명령|규칙)/gu,
];

/** Bounds the regex work; output is cut again to `max` afterwards. */
const SCAN_CHARS = 4000;

export function neutralizeExternal(text: string, max = 500): string {
  let out = text
    .slice(0, SCAN_CHARS)
    .replace(/[\uff01-\uff5e]/gu, (c) => String.fromCharCode(c.charCodeAt(0) - 0xfee0))
    .replace(/\s+/gu, " ")
    .replace(INVISIBLE, "");
  for (const re of ROLE_MARKERS) out = out.replace(re, ROLE_REMOVED);
  for (const re of DIRECTIVES) out = out.replace(re, DIRECTIVE_REMOVED);
  out = out.replace(/`/g, "'").replace(/ {2,}/g, " ").trim();
  return out.length > max ? `${out.slice(0, max - 1)}…` : out;
}
