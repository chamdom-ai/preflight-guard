# PreFlight Guard — 빌더 등록 정보

## 이름

PreFlight Guard — 런칭 전 1분 보안·컴플라이언스 점검

## 한 줄 소개

바이브코딩으로 만든 웹서비스, 출시 전에 URL 하나로 보안 헤더·노출된 .env·번들 속 API 키·개인정보처리방침 누락을 1분 안에 점검하고 바로 붙일 수정 코드를 드립니다.

## 시작 메시지(대화 예시)

1. `https://example.com 런칭 전 보안 점검해줘`
2. `https://class.chamdom.ai 개인정보 고지랑 보안 헤더 같이 봐줘`
3. 이 next.config.js 괜찮은지 봐줘

   ```js
   module.exports = {
     images: { remotePatterns: [{ protocol: "https", hostname: "**" }] },
   };
   ```

4. `https://github.com/vercel/next.js 레포에 .env 같은 거 올라가 있는지 봐줘`

## 사용 안내(빌더 설명란)

- 공개된 웹서비스 주소, 공개 GitHub 레포 주소, 또는 `next.config.js`·`nginx.conf` 내용을 주세요.
- 대상 서버에는 GET 요청만 최대 10회 보냅니다. 로그인·폼 제출·공격성 요청은 하지 않습니다.
- localhost·사설망 주소는 점검하지 않습니다.
- 결과는 공개 응답 기반의 기초 점검이며 정식 모의해킹이나 법률 자문을 대체하지 않습니다.
