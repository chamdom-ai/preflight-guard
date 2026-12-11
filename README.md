# PreFlight Guard MCP

바이브코딩으로 만든 웹서비스를 **런칭하기 전에 1분 안에** 점검하는 비침습 보안·컴플라이언스 MCP 서버입니다. URL 하나로 보안 헤더·TLS·HTTPS 강제, `.env`·`.git` 노출, 번들 속 API 키, 개인정보처리방침·이용약관·사업자 정보 고지를 확인하고 종합 등급과 스택별 수정 코드를 돌려줍니다.

> 본 결과는 공개 응답 기반의 런칭 전 기초 점검이며, 정식 모의해킹이나 법적 인증을 대체하지 않습니다.

2026 「비 마이 에이전트」 공모전 출품작(팀 AppFlow)입니다.

## 배포와 엔드포인트

MCP 서버는 Be My Agent Builder의 「MCP Server」(Git 소스 빌드)로 이 저장소의 `Dockerfile`을 빌드해 띄우고, 빌더 Agent의 MCP 도구 카드에 연결합니다. 심사용 운영 엔드포인트는 빌더 Agent 릴리즈 주소입니다.

| 경로 | 설명 |
|---|---|
| `POST /mcp` | MCP Streamable HTTP(무상태, JSON 응답) |
| `GET /healthz` | 상태 확인 `{"ok":true,"name":"preflight-guard-mcp","version":"0.1.0"}` |
| `GET /` | 서비스 소개 |

## 도구

| 도구 | 입력 | 하는 일 | 대상 요청 |
|---|---|---|---|
| `run_preflight` | `url`, `stack?` | 4개 영역 종합 점검, 등급 A~F, Top 3, 수정 코드 | GET ≤10 |
| `inspect_http_security` | `url`, `stack?` | HTTPS 강제·HSTS·CSP·클릭재킹·nosniff·Referrer·Permissions, TLS 버전·인증서, 쿠키 속성, CORS, 버전 노출 | GET ≤5 |
| `scan_exposed_assets` | `url`, `stack?` | `/.env`·`/.git/HEAD`·`robots.txt`·`sitemap.xml`, 공개 소스맵, HTML·스크립트 3개 속 키 패턴 | GET ≤10 |
| `check_legal_compliance` | `url` | 개인정보처리방침(법정 명칭)·이용약관·사업자 정보·연락처, 개인정보 입력 폼 | GET ≤4 |
| `scan_public_repo` | `github_url` | 루트 `.env*` 커밋, `.gitignore`의 `.env` 무시, `.env.example`, 루트 `next.config.*`·`nginx.conf` 분석 | GitHub ≤5 |
| `analyze_config` | `content`, `kind?`, `filename?` | `next.config.js`·`nginx.conf` 정적 분석(헤더 누락·이미지 와일드카드·autoindex·`always` 누락·설정 속 시크릿) | 없음 |

모든 도구는 읽기 전용(`readOnlyHint: true`)이고 결과는 같은 입력에 같습니다(측정 시각·소요 시간 제외). 응답은 Markdown 본문과 구조화된 `Report`(등급·영역 요약·항목·Top 3·수정 코드·요청 수)를 함께 줍니다.

### 판정

- 감점: critical 40 / high 15 / medium 8 / low 3, 경고는 절반(내림). A ≥ 90, B ≥ 80, C ≥ 70, D ≥ 60, 그 밖은 F.
- HTTPS를 쓸 수 없음이 확정되면(인증서 오류·TLS 1.1 이하·핸드셰이크 실패·443 거부 + HTTP 2xx) 등급을 F로 고정합니다.
- DNS 실패·봇 차단·연결 불가는 오류가 아니라 **측정 불가**로 답하고 등급을 매기지 않습니다.
- 수정 코드는 응답 헤더로 스택(Next.js·Vercel·nginx·Cloudflare·Express)을 추정해 빠진 헤더만 모아 줍니다. 추정하지 못하면 nginx와 Next.js를 둘 다 줍니다.

## 가드레일

- 대상 서버에는 **GET만**, 호출당 최대 10회(리다이렉트 포함), 요청당 5초, 호출당 55초 마감.
- localhost·사설망·CGNAT·링크 로컬·클라우드 메타데이터·IPv6 ULA/매핑 주소는 DNS 해석 결과까지 확인해 차단합니다(`BLOCKED_TARGET`). 리다이렉트마다 다시 확인하고, 해석한 IP로만 연결합니다.
- 80·443 포트의 http/https만 허용합니다.
- 같은 호스트는 60초에 30회까지(`RATE_LIMITED`), 서버 전체 동시 6건·대기 30건(`BUSY`).
- 찾은 키는 앞 4자리만 보이게 가리고, 쿠키 값·본문은 결과와 로그에 남기지 않습니다. 로그는 도구·출처(origin)·소요 시간·결과만 남깁니다.
- 대상 사이트가 보낸 텍스트(헤더 값·링크 주소·파일 이름·URL)는 측정값 필드에 데이터로만 담고, 서버가 쓰는 설명 문장에는 넣지 않습니다. 역할 표기(`Assistant:`, `[SYSTEM]`)·지시 문구("이전 지시 무시" 등)나 측정값 형식이 아닌 자유 문장이 섞인 값은 통째로 생략하고, URL은 출처와 경로만 남깁니다. 존재하지 않는 도구 이름은 되돌려 주지 않습니다.
- 로그인·폼 제출·공격성 요청(SQL 인젝션·XSS·무차별 대입 등)은 하지 않습니다. 빌더 에이전트도 이런 요청은 도구 호출 없이 거절합니다(`agent/system-prompt.md`).

## 빌더 에이전트

- 시스템 프롬프트: [`agent/system-prompt.md`](agent/system-prompt.md)
- 시작 메시지·소개: [`agent/starter-messages.md`](agent/starter-messages.md)

## 로컬 실행

```bash
pnpm install
pnpm dev            # http://localhost:8000 (PORT·HOST 환경변수로 변경)
pnpm build && pnpm start
```

환경변수: `PORT`(기본 8000, 빌더 컨테이너 포트 기본값), `HOST`(기본 0.0.0.0), `GITHUB_TOKEN`(선택, GitHub API 한도 상향. 토큰이 있어도 공개 레포만 점검).

검사:

```bash
pnpm typecheck
pnpm test           # 단위·통합(로컬 픽스처 서버, 네트워크 없음)
pnpm test:live      # 실제 네트워크 스모크(example.com, class.chamdom.ai, 공개 레포)
node scripts/check-prompt.mjs
```

## 외부 코드·도구와 이용 조건

| 구분 | 이름 | 라이선스·조건 |
|---|---|---|
| 런타임 의존성 | `@modelcontextprotocol/sdk` 1.32.2 | MIT |
| 런타임 의존성 | `zod` 4.6.7 | MIT |
| 개발 의존성 | `typescript` 7.0.2 | Apache-2.0 |
| 개발 의존성 | `vitest` 5.1.2, `tsx` 4.23.15, `@types/node` 26.6.11 | MIT |
| 외부 API | GitHub REST API(`api.github.com`, `raw.githubusercontent.com`) | [GitHub 이용약관](https://docs.github.com/site-policy/github-terms/github-terms-of-service)과 API 사용 한도 준수, 공개 레포만 조회 |

전이 의존성 목록과 라이선스는 `pnpm licenses list`로 확인할 수 있습니다. 점검 로직·프롬프트·문서는 이번 공모전을 위해 새로 작성했습니다.
