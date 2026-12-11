// Every scan here must stay linear on hostile input (up to 1.5MB of attacker-controlled HTML):
// tag patterns use [^<>]* so a stray "<" cannot make the engine rescan the rest of the document.

const ENTITY: Record<string, string> = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'", nbsp: " " };

export function decodeEntities(s: string): string {
  return s.replace(/&(#x[0-9a-f]{1,6}|#\d{1,7}|[a-z]{2,6});/gi, (m, name: string) => {
    const lower = name.toLowerCase();
    if (!lower.startsWith("#")) return ENTITY[lower] ?? m;
    const code = lower.startsWith("#x") ? parseInt(lower.slice(2), 16) : Number(lower.slice(1));
    return code > 0 && code <= 0x10ffff ? String.fromCodePoint(code) : m;
  });
}

// Lookbehind keeps `name=` from matching inside `data-name=`.
const ATTR = (name: string) => new RegExp(`(?<![\\w-])${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s>]+))`, "i");
const SRC_ATTR = ATTR("src");
const HREF_ATTR = ATTR("href");
const TYPE_ATTR = ATTR("type");
const NAME_ATTRS = [ATTR("name"), ATTR("id"), ATTR("autocomplete")];
const HTTP_EQUIV_ATTR = ATTR("http-equiv");
const META_NAME_ATTR = ATTR("name");
const CONTENT_ATTR = ATTR("content");
const LABEL_ATTRS = [ATTR("aria-label"), ATTR("title")];
const LINK_TEXT_MAX = 2000;

function attr(tag: string, re: RegExp): string | null {
  const m = re.exec(tag);
  return m ? decodeEntities(m[1] ?? m[2] ?? m[3] ?? "") : null;
}

function absolute(raw: string, base: string): URL | null {
  try {
    const u = new URL(raw.trim(), base);
    if (u.protocol !== "http:" && u.protocol !== "https:") return null;
    u.hash = "";
    return u;
  } catch {
    return null;
  }
}

/** External script URLs in document order, de-duplicated, http(s) only. */
export function extractScriptSrcs(html: string, base: string): string[] {
  const seen = new Set<string>();
  for (const m of html.matchAll(/<script\b[^<>]*>/gi)) {
    const src = attr(m[0], SRC_ATTR);
    const u = src ? absolute(src, base) : null;
    if (u) seen.add(u.href);
  }
  return [...seen];
}

function stripTags(s: string): string {
  return decodeEntities(s.replace(/<[^<>]*>/g, " ")).replace(/\s+/g, " ").trim();
}

export function extractLinks(html: string, base: string): { href: string; text: string }[] {
  const links: { href: string; text: string }[] = [];
  const lower = html.toLowerCase();
  let pos = 0;
  let nextClose = -1;
  let closeKnown = false;
  for (;;) {
    const open = lower.indexOf("<a", pos);
    if (open === -1) break;
    const after = lower.charCodeAt(open + 2);
    pos = open + 2;
    // only <a>, <a ...> — not <abbr>, <area>, <aside>
    if (!(after === 62 || after === 32 || after === 9 || after === 10 || after === 13 || after === 47)) continue;
    const tagEnd = lower.indexOf(">", open);
    if (tagEnd === -1) break;
    const tag = html.slice(open + 2, tagEnd);
    pos = tagEnd + 1;
    const href = attr(tag, HREF_ATTR);
    if (href === null) continue;
    // The next "</a" is computed once per stretch (and once when none remain), keeping the scan linear.
    if (closeKnown && nextClose !== -1 && nextClose < tagEnd) closeKnown = false;
    if (!closeKnown) {
      nextClose = lower.indexOf("</a", tagEnd);
      closeKnown = true;
    }
    const innerEnd = nextClose === -1 ? tagEnd + 1 : Math.min(nextClose, tagEnd + 1 + LINK_TEXT_MAX);
    const trimmed = href.trim();
    const lowerHref = trimmed.toLowerCase();
    const u = lowerHref.startsWith("mailto:") || lowerHref.startsWith("tel:") ? null : absolute(trimmed, base);
    const label = LABEL_ATTRS.map((re) => attr(tag, re)).filter(Boolean).join(" ");
    links.push({ href: u ? u.href : trimmed, text: `${stripTags(html.slice(tagEnd + 1, innerEnd))} ${label}`.trim() });
  }
  return links;
}

const HIDDEN_BLOCKS: ReadonlyArray<readonly [string, string]> = [
  ["<!--", "-->"],
  ["<head", "</head"],
  ["<script", "</script"],
  ["<style", "</style"],
  ["<noscript", "</noscript"],
  ["<template", "</template"],
  ["<svg", "</svg"],
];

function isTagBoundary(code: number): boolean {
  return Number.isNaN(code) || code === 62 || code === 47 || code === 32 || code === 9 || code === 10 || code === 12 || code === 13;
}

/** Next `tag` at or after `from` whose name ends there (`<head` must not match `<header`). */
function indexOfTag(lower: string, tag: string, from: number): number {
  const exact = tag === "<!--" || tag === "-->";
  for (let i = lower.indexOf(tag, from); i !== -1; i = lower.indexOf(tag, i + 1)) {
    if (exact || isTagBoundary(lower.charCodeAt(i + tag.length))) return i;
  }
  return -1;
}

/** Removes `open…close>` blocks with indexOf only; an unclosed block drops the rest of the input. */
function removeBlocks(src: string, open: string, close: string): string {
  const lower = src.toLowerCase();
  let out = "";
  let pos = 0;
  for (;;) {
    const start = indexOfTag(lower, open, pos);
    if (start === -1) return out + src.slice(pos);
    out += `${src.slice(pos, start)} `;
    const end = indexOfTag(lower, close, start + open.length);
    if (end === -1) return out;
    const gt = close === "-->" ? end + 2 : lower.indexOf(">", end);
    if (gt === -1) return out;
    pos = gt + 1;
  }
}

export function visibleText(html: string): string {
  let s = html;
  for (const [open, close] of HIDDEN_BLOCKS) s = removeBlocks(s, open, close);
  return stripTags(s);
}

export function isKoreanPage(html: string): boolean {
  const htmlTag = /<html\b[^<>]*>/i.exec(html)?.[0] ?? "";
  if (/\blang\s*=\s*["']?ko/i.test(htmlTag)) return true;
  const hangul = visibleText(html).match(/[\uac00-\ud7a3]/g);
  return (hangul?.length ?? 0) >= 20;
}

export function hasPersonalDataInputs(html: string): boolean {
  for (const m of html.matchAll(/<input\b[^<>]*>/gi)) {
    const tag = m[0];
    const type = (attr(tag, TYPE_ATTR) ?? "").toLowerCase();
    if (type === "email" || type === "tel" || type === "password") return true;
    const name = NAME_ATTRS.map((re) => attr(tag, re) ?? "").join(" ").toLowerCase();
    if (/(^|[^a-z])(name|phone|email|mobile|tel)([^a-z]|$)/.test(name)) return true;
  }
  return false;
}

/** Content of <meta http-equiv="..."> or <meta name="..."> (case-insensitive), first match. */
export function metaContent(html: string, key: string): string | null {
  const wanted = key.toLowerCase();
  for (const m of html.matchAll(/<meta\b[^<>]*>/gi)) {
    const tag = m[0];
    const k = (attr(tag, HTTP_EQUIV_ATTR) ?? attr(tag, META_NAME_ATTR) ?? "").toLowerCase();
    if (k === wanted) return attr(tag, CONTENT_ATTR);
  }
  return null;
}
