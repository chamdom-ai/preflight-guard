import type { Finding, Severity, Status } from "../core/types.js";
import { extractLinks, hasPersonalDataInputs, isKoreanPage, visibleText } from "./html.js";

function mk(id: string, title: string, status: Status, severity: Severity, value: string | null, evidence: string, recommendation: string | null): Finding {
  const actionable = status === "fail" || status === "warn";
  return { id, area: "legal", title, status, severity, value, evidence, recommendation: actionable ? recommendation : null, fixKeys: actionable ? [id] : [] };
}

const PRIVACY_TEXT = /개인\s*정보\s*(처리\s*방침|보호\s*정책|취급\s*방침)|privacy/i;
const PRIVACY_HREF = /privacy|개인정보/i;
const TERMS_TEXT = /이용\s*약관|서비스\s*약관|약관|terms|\btos\b/i;
const TERMS_HREF = /terms|\btos\b|약관/i;
const BIZ_NUMBER = /\b\d{3}-\d{2}-\d{5}\b/;
const MAIL_ORDER = /통신\s*판매\s*업\s*신고/;
// Bounded quantifiers keep the scan linear on long runs of address-like characters.
const EMAIL = /[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){0,8}\.[A-Za-z]{2,24}/;
const PHONE = /\b(0\d{1,2}-\d{3,4}-\d{4}|1[5-9]\d{2}-\d{4})\b/;
const CSR_TEXT_MIN = 200;

export function evaluateLegal(html: string, baseUrl: string): { findings: Finding[]; links: Record<string, string | null> } {
  const links = extractLinks(html, baseUrl);
  const text = visibleText(html);
  const csr = text.length < CSR_TEXT_MIN;
  const personal = hasPersonalDataInputs(html);
  const korean = isKoreanPage(html);

  const privacy = links.find((l) => PRIVACY_TEXT.test(l.text)) ?? links.find((l) => PRIVACY_HREF.test(l.href));
  const terms = links.find((l) => TERMS_TEXT.test(l.text) && !PRIVACY_TEXT.test(l.text)) ?? links.find((l) => TERMS_HREF.test(l.href));
  const contactLink = links.find((l) => /^(mailto|tel):/i.test(l.href));
  // R3.1: the NNN-NN-NNNNN number itself is the evidence; no separate label is required.
  const bizNumber = BIZ_NUMBER.test(text);
  const mailOrder = MAIL_ORDER.test(text);
  const email = EMAIL.exec(text)?.[0] ?? null;
  const phone = PHONE.exec(text)?.[0] ?? null;

  const csrNote = "정적 HTML에서 확인 불가(본문 200자 미만, 클라이언트 렌더링일 수 있음) — 브라우저에서 직접 확인하세요";
  const missing = (sev: Severity, evidence: string, rec: string, id: string, title: string) =>
    csr ? mk(id, title, "warn", "low", null, csrNote, rec) : mk(id, title, "warn", sev, null, evidence, rec);

  const privacyRec = "푸터에 '개인정보처리방침' 링크를 눈에 띄게 두세요(개인정보 보호법 제30조).";
  const privacyFinding = privacy
    ? mk("legal.privacy", "개인정보처리방침", "pass", "high", privacy.href, "방침 링크 발견", privacyRec)
    : csr
      ? mk("legal.privacy", "개인정보처리방침", "warn", "low", null, csrNote, privacyRec)
      : personal
        ? mk("legal.privacy", "개인정보처리방침", "fail", "high", null, "개인정보 입력 필드가 있는데 방침 링크가 없음", privacyRec)
        : mk("legal.privacy", "개인정보처리방침", "warn", "medium", null, "방침 링크를 찾지 못함", privacyRec);

  const exactName = privacy ? /개인정보\s*처리\s*방침/.test(privacy.text) : false;
  const nameFinding = !privacy
    ? mk("legal.privacy_name", "방침 명칭", "info", "low", null, "방침 링크가 없어 해당 없음", null)
    : korean && !exactName
      ? mk("legal.privacy_name", "방침 명칭", "warn", "low", null, "한국어 페이지인데 법정 명칭 '개인정보처리방침'이 아님", "링크 문구를 '개인정보처리방침'으로 바꾸세요.")
      : mk("legal.privacy_name", "방침 명칭", "pass", "low", null, korean ? "법정 명칭 사용" : "한국어 페이지 아님", null);

  const termsFinding = terms
    ? mk("legal.terms", "이용약관", "pass", "low", terms.href, "이용약관 링크 발견", null)
    : missing("low", "이용약관 링크를 찾지 못함", "푸터에 이용약관 링크를 두세요.", "legal.terms", "이용약관");

  const bizFinding =
    bizNumber || mailOrder
      ? mk("legal.business", "사업자 정보", "pass", "low", null, `${[bizNumber && "사업자등록번호", mailOrder && "통신판매업 신고"].filter(Boolean).join("·")} 표기 확인`, null)
      : missing("low", "사업자등록번호·통신판매업 신고 표기를 찾지 못함", "판매·결제가 있다면 상호·대표자·사업자등록번호·통신판매업 신고번호·주소·연락처를 푸터에 표기하세요(전자상거래법 제10조).", "legal.business", "사업자 정보");

  // A mailto link may carry subject/body text from the page; only the address is kept.
  const contact = (contactLink?.href ?? email ?? phone)?.split("?")[0] ?? null;
  const contactFinding = contact
    ? mk("legal.contact", "연락처", "pass", "low", contact.replace(/^(mailto|tel):/i, ""), "연락처 표기 확인", null)
    : missing("low", "이메일·전화 연락처를 찾지 못함", "이메일 또는 전화번호 같은 연락처를 표기하세요.", "legal.contact", "연락처");

  return {
    findings: [privacyFinding, nameFinding, termsFinding, bizFinding, contactFinding],
    links: { privacy: privacy?.href ?? null, terms: terms?.href ?? null, contact: contact ?? null },
  };
}
