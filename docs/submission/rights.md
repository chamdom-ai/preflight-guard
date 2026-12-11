# 외부 코드·도구 권리와 이용 조건 — PreFlight Guard (팀 AppFlow, 접수번호 0189)

## 1. 작품의 신규성

PreFlight Guard의 MCP 서버 코드(점검·판정·리포트·수정 코드 생성), 빌더 Agent 지시문, 기획서와 문서는 이번 공모전을 위해 2026년 12월에 새로 작성했다. 다른 공모전·경진대회에 출품한 적이 없고, 기존 작품을 개선한 것이 아니다. 소스는 공개 저장소 https://github.com/chamdom-ai/preflight-guard 에 있다.

## 2. 사용한 오픈소스 (런타임)

| 패키지 | 버전 | 라이선스 | 용도 |
|---|---|---|---|
| @modelcontextprotocol/sdk | 1.32.2 | MIT | MCP 서버(Streamable HTTP) |
| zod | 4.6.7 | MIT | 도구 입력 스키마 |

위 두 패키지가 가져오는 전이 의존성은 모두 허용적 라이선스다(`pnpm licenses list --prod` 기준): MIT 81개, ISC 7개, BSD-3-Clause 2개(fast-uri, qs), BSD-2-Clause 1개(json-schema-typed). 카피레프트(GPL 계열) 라이선스는 없다.

## 3. 개발 도구 (배포물에 포함되지 않음)

| 도구 | 버전 | 라이선스 |
|---|---|---|
| typescript | 7.0.2 | Apache-2.0 |
| vitest | 5.1.2 | MIT |
| tsx | 4.23.15 | MIT |
| @types/node | 26.6.11 | MIT |
| Node.js 런타임(컨테이너 node:22-alpine) | 22 | MIT 및 구성 요소별 라이선스 |

## 4. 외부 서비스·데이터

| 대상 | 이용 방식 | 조건 |
|---|---|---|
| 사용자가 입력한 공개 웹서비스 | GET 요청만 호출당 최대 10회, 응답 헤더·공개 경로·HTML·스크립트 확인 | 비침습 읽기 전용, 사설망 차단, 로그인·폼 제출·공격성 요청 없음 |
| GitHub REST API(api.github.com), raw.githubusercontent.com | 공개 레포 루트 목록과 설정 파일 조회(호출당 최대 5회, 무인증) | GitHub 이용약관·API 사용 한도 준수, 공개 레포만 |
| Be My Agent Builder | Agent·MCP Server 배포, 기본 제공 LLM 사용 | 공모전 빌더 이용 조건 |

외부 데이터셋·학습 데이터·타인의 저작물(이미지·폰트 등)은 사용하지 않았다.
