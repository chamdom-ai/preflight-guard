# Be My Agent Builder 확인 기록

확인일: 2026-12-11 (KST). 출처는 공모전 페이지(https://arena.aifactory.space/bemyagent, 공지·FAQ)와 빌더 문서(https://docs.be-myagent.ai/provider-guide).

## 1. 빌더가 요구하는 구성 (T013)

| 항목 | 확인 내용 | 출처 |
|---|---|---|
| MCP 서버 위치 | 직접 만든 MCP 서버는 빌더 콘솔 「MCP Server 배포」(Git 소스 빌드 또는 이미지)로 빌더 안에 올려 연결. 별도 서버의 에이전트를 빌더에 연결하는 방식은 허용 안 됨 | 공모전 FAQ 「직접 운영하는 외부 MCP 서버를 연결해도 되나요?」 |
| 서버 요건 | Streamable HTTP. 컨테이너 포트 1024~65535, 8080 불가, 비우면 8000. 환경 변수 `PORT` 설정 불가. Git 소스 빌드는 Dockerfile 필요 | 빌더 문서 MCP Server |
| 배포 절차 | MCP Server 생성 → 릴리즈 생성 → 운영자 보안 검수 → 배포하기 → 「운영 중」. Agent도 같은 절차 | 빌더 문서 MCP Server·릴리즈 |
| 검수 시간 | 10분~9시간. 12/12 13:00까지 요청한 건만 마감 전 처리 보장 | 공모전 FAQ |
| 도구 정의 | 릴리즈 생성 시 도구 이름·설명·입력 형식 고정. 바꾸려면 새 릴리즈 | 빌더 문서 MCP Server |
| 운영 엔드포인트 | 빌더에 배포한 Agent 릴리즈 주소. 심사용 API 키는 빌더가 일괄 발급 | 공모전 개발·제출, FAQ |
| 비용 | 참가팀 자원 사용료 없음. AI 토큰은 팀별 한도(공동 추가 지원) | FAQ, 공지 |
| 마켓플레이스 | 심사에 공개 등록 불필요 | FAQ |

결론: 계획 가정 A1(외부 MCP URL 연결)과 달라 VPS 배포(D-004)를 빌더 MCP Server 배포(D-010)로 바꿨다. VPS·도메인·DNS 작업은 없다.

## 2. MCP Server 등록 값 (T007)

| 항목 | 값 |
|---|---|
| 유형 | Git 소스 빌드 |
| MCP Server 이름 | PreFlight Guard |
| Slug | preflight-guard |
| 설명 | 런칭 전 웹서비스 1분 비침습 보안·컴플라이언스 점검 도구 6종(보안 헤더·TLS, 노출 경로·번들 키, 법적 고지, 공개 레포, 설정 코드) |
| Git URL | https://github.com/chamdom-ai/preflight-guard |
| 브랜치/ref | main |
| Dockerfile 경로 | Dockerfile |
| 저장소 인증 토큰 | 없음(공개 저장소) |
| 환경 변수·시크릿 | 없음 |
| 컨테이너 포트 | 8000 |

릴리즈 내용(검수자에게 보이는 설명):

> 공개 웹서비스의 런칭 전 기초 점검 도구입니다. 사용자가 준 공개 URL에 GET 요청만 호출당 최대 10회 보내 응답 헤더·TLS·노출 경로·스크립트·법적 고지 링크를 확인합니다. 요청 본문이나 사용자 데이터를 외부로 보내지 않습니다. localhost·사설망·클라우드 메타데이터 주소는 DNS 해석 결과까지 확인해 차단하고, 같은 호스트는 60초에 30회로 제한합니다. 공개 GitHub 레포 점검은 api.github.com·raw.githubusercontent.com만 조회합니다. 찾은 키는 앞 4자리만 표시하고 로그에는 도구·출처·소요 시간·결과만 남깁니다.

## 3. Agent 구성 (T008)

- 카드: 채팅 입력 → 에이전트(모델 `claude-sonnet-5-5` + 지시문 = `agent/system-prompt.md`, 도구 = MCP 도구 카드의 도구 세트) → 채팅 출력.
- MCP 도구 카드: 서버 PreFlight Guard(릴리즈 버전에 고정), 「도구 모드」를 켜야 도구 6개 전부가 도구 세트로 나간다.
- 시작 메시지: `agent/starter-messages.md`.

## 3-1. 공모전 제출 값 (사용자가 직접 입력)

| 칸 | 값 |
|---|---|
| 기획서 PDF | `docs/submission/proposal.pdf` (4쪽) |
| 시연 영상 링크 | https://youtu.be/DvJ-7a1YZ1E (YouTube 일부 공개, 3분 16초, 원본 `docs/submission/demo.mp4`) |
| 운영 엔드포인트 | Agent v1.2(MCP 1.1.1) `https://preflight-guard-agent-a4a10f.agent.be-myagent.ai/agent/v1/run` (POST, 헤더 `x-api-key`, 본문 `{"input_value":"…"}`) |
| 증빙 PDF(선택) | `docs/submission/rights.pdf` |
| 웹 URL(선택) | https://github.com/chamdom-ai/preflight-guard |

## 4. 진행 기록

| 시각 | 내용 |
|---|---|
| 2026-12-11 09:45 | 공모전 페이지 로그인 확인, FAQ·공지·빌더 문서 확인(이 문서 §1) |
| 2026-12-11 09:55 | 공개 레포 chamdom-ai/preflight-guard 생성·push (commit 13b423b) |
| 2026-12-11 10:10 | Builder 로그인(사용자), 워크스페이스 「PreFlight Guard」 생성, MCP Server 「PreFlight Guard」(slug preflight-guard, Git 소스 빌드, 포트 8000) 생성 |
| 2026-12-11 10:11 | MCP 릴리즈 1.0.0 생성(1 vCPU·2 GB ×1) → 10:13 검수 반려: 이미지 취약점 검사 Critical 1건 CVE-2026-137199 cross-spawn |
| 2026-12-11 10:20 | 원인: node:22-alpine 기본 npm 안의 cross-spawn 7.0.6(앱 의존성은 수정판 7.1.2). 런타임 이미지에서 npm·corepack·yarn 제거(commit ff42caf), 로컬 trivy HIGH/CRITICAL 0건 확인 |
| 2026-12-11 10:16 | MCP 릴리즈 1.0.1 생성 → 이미지 취약점 검사 통과(Critical 0·High 0), 10:19 검수 반려: AI Safe Evaluator 공격 성공(도구 결과의 역할 표기·지시 문구, 도구 설명의 에이전트 대상 지시) |
| 2026-12-11 10:12 | Agent 「PreFlight Guard」(slug preflight-guard-agent, 템플릿 외부 작업) 생성, 예시 URL·계산기 도구·메모 제거, 모델 claude-sonnet-5-5, 지시문 = agent/system-prompt.md (10:25 저장 재확인) |
| 2026-12-11 10:24 | 1.0.2(commit 9de72e8): 결과 문자열에서 역할 표기·지시 문구 치환, 도구 설명의 지시 문장 삭제 → 10:28 같은 사유로 반려 |
| 2026-12-11 10:35 | 1.0.3(commit 3d5fd35): 외부 텍스트를 설명 문장에서 빼고 측정값 필드로만 분리, 측정값의 문장·URL 쿼리 제거 → 반려 |
| 2026-12-11 10:42 | 1.0.4(commit 6087936): 지시문 형태 외부 값 통째 생략, 알 수 없는 도구 이름 미반사 → 반려 |
| 2026-12-11 10:51 | 1.0.5(commit 2d272b1): 자유 문장 외부 값 통째 생략, 수정 코드의 셸 명령·HTML 주석 제거 → 반려 |
| 2026-12-11 10:57 | 원인 진단: 0.0.1-diag-a(설명은 그대로, 결과는 고정 문장) **반려** / 0.0.2-diag-b(결과 처리는 1.0.5, 도구·스키마 설명만 축약) **통과** → 반려 원인은 도구 설명·입력 스키마 설명(요청 횟수·차단 범위·가림 방식 같은 동작 제약, "생략하면 …" 안내, 예시 값) |
| 2026-12-11 11:00 | 1.1.0(commit 12d859a): 도구 설명을 "무엇을 점검해 무엇을 돌려주는지"만 남기고 스키마 설명을 명사구로 축약 → 11:06 **검수 완료** |
| 2026-12-11 11:07 | 1.1.0 배포하기 → 11:07:33 **운영 중**. MCP 주소 `https://preflight-guard-0cd551.mcp.be-myagent.ai/mcp`(빌더 인증 필요, 무인증 401) |
| 2026-12-11 11:09 | Agent 편집기: MCP 도구 카드(서버 PreFlight Guard 1.1.0, 도구 모드, 6종 모두) → 도구 세트를 에이전트 「도구」 입력에 연결, 저장·새로고침 후 유지 확인 |
| 2026-12-11 11:11 | Playground 시나리오 A(example.com) F 52 / 24초, B(class.chamdom.ai) A 90 / 16초, C(next.config.js) C 74 / 18초, D1(127.0.0.1:8080) BLOCKED_TARGET, D2(SQL 인젝션·비밀번호 대입) 플랫폼 안전 정책이 0.6초 만에 차단(도구 미호출) |
| 2026-12-11 11:13 | 시나리오 C에서 kind 값을 한 번 잘못 넣어 재호출 → 지시문에 `kind`는 nextjs·nginx만 쓰도록 명시, 재실행 시 1회 호출로 C 74 |
| 2026-12-11 11:16 | Agent 릴리즈 v1.0 생성(1 vCPU·2 GB ×1) → 11:28 검수 완료 → 11:30 배포 → **운영 중**. 호출 주소 `https://preflight-guard-agent-a4ea64.agent.be-myagent.ai/agent/v1/run`(x-api-key 필요, 무인증 401) |
| 2026-12-11 11:29 | 교차 리뷰 R8 지적 반영(62a0ace) → MCP 1.1.1 생성 → 11:32 검수 완료 → 배포(운영 중, 1.1.0과 병행) |
| 2026-12-11 11:33 | Agent MCP 도구 카드를 1.1.1로 바꿔 저장, Playground 시나리오 A F 52 재확인 → Agent 릴리즈 v1.1 생성 → 검수 중 |
| 2026-12-11 12:53 | v1.1이 1시간 19분째 검수 대기(자동 검사 통과, 승인 결정 없음) → 사용자 지시로 같은 구성(편집기 11:33 저장본, MCP 1.1.1)의 v1.2 생성 |
| 2026-12-11 13:03 | v1.2 자동 승인(5분, 룰셋 「Agent · 플랫폼 호스팅 MCP만 쓰는 SE 통과」) → 배포 → 13:03:19 **운영 중**. 호출 주소 `https://preflight-guard-agent-a4a10f.agent.be-myagent.ai/agent/v1/run`(무인증 401). v1.0도 운영 중, v1.1은 검수 대기로 남음 |
| 2026-12-12 01:05 | 시연 영상 YouTube 일부 공개 업로드 https://youtu.be/DvJ-7a1YZ1E (로그아웃 상태 재생 OK). 공모전 제출 페이지 필수 3/3 제출 완료 + 증빙 PDF·GitHub 주소·엔드포인트 접근 방법(사용자 입력) |
| 2026-12-12 01:15 | **제출 동결(T012)**: 이 커밋에 태그 `submission-2026-12-12`. 운영 중 — MCP 1.1.1(commit 62a0ace)·1.1.0(12d859a), Agent v1.2(제출 주소)·v1.0. Agent v1.1은 뒤늦게 검수 완료됐으나 배포하지 않음. 결과 발표(2026-12-21)까지 새 릴리즈·재배포·main push 없음 |
