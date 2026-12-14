# 선행 제품 분석 (Prior Art)

- 작성: worker-prior-art (T-003)
- 확인 기준일: 2026-12-11
- 상태: 초안. orchestrator 검수 전이다.

---

## 1. 목적과 범위

이 문서는 agent를 만들고 조립하는 기존 제품과 오픈소스를 비교한다.
비교의 목적은 DuckDuck이 가져올 것, 피할 것, 기존 제품이 비워 둔 자리를 찾는 것이다.
결과는 7장에 `PA-` 항목으로 적는다.
각 항목에는 관련 요구사항 ID(`R-`)를 붙인다.

대상은 15개다.
오픈소스 빌더 4개, 프레임워크 3개, 상용 빌더 4개, 생태계 2개, 개인 비서형 2개로 나눈다.

---

## 2. 조사 방법

### 기준

대상마다 아래 8개 기준으로 조사했다. 기준은 T-003 지시 문서가 정했다.

1. 조립 단위: 무엇을 블록으로 보는가, 어떻게 연결하는가
2. trigger: 요청, 예약, 이벤트, 감시 중 무엇을 지원하는가
3. 자율과 승인: 사람이 언제 어떻게 끼어드는가
4. prompt 관리: 비개발자가 고칠 수 있는가, 버전과 되돌리기가 있는가
5. 플러그인과 마켓: 등록, 검증, 메타 정보, 평가
6. 보안: 민감정보 가드, 샌드박스, 비밀 관리, 권한
7. 비개발자 UX
8. 라이선스와 셀프 호스팅

### 출처 표기

- 사실마다 `[S-NN]` 꼴로 출처를 단다. 출처 목록은 9장에 있다.
- 모든 출처의 확인 날짜는 2026-12-11이다.
- 출처마다 확인 방식을 적는다. "본문"은 페이지를 직접 열어 읽은 것이다. "검색 요약"은 검색 도구가 그 페이지를 요약한 결과만 본 것이다.
- "검색 요약"은 "본문"보다 신뢰도가 낮다. 설계 결정의 근거로 쓰기 전에 원문을 다시 확인해야 한다.
- 출처를 찾지 못한 칸은 "확인 안 됨"으로 적는다.
- "해당 없음"은 그 기준이 대상의 성격에 맞지 않는다는 뜻이다. 예를 들어 프로토콜에는 비개발자 UX가 없다.

### 가정

- 가정: 제품 이름과 기능은 2026-12-11에 공개된 문서 기준이다. 그 뒤 바뀐 것은 반영하지 않았다.
- 가정: 제품이 문서에 적은 기능은 실제로 동작한다고 본다. 직접 설치하거나 실행해 본 것은 없다.

---

## 3. 비교 대상

| 분류 | 대상 | 고른 이유 |
|---|---|---|
| 오픈소스 빌더 | Dify, n8n, Flowise, Langflow | 지시 문서가 지정했다 |
| 프레임워크 | LangGraph, CrewAI, OpenAI Agents SDK | 지시 문서가 지정했다 |
| 상용 빌더 | OpenAI ChatGPT 빌더, Zapier Agents, Microsoft Copilot Studio, Google Gemini Enterprise | 지시 문서가 지정했다 |
| 생태계 | MCP와 공식 Registry, Anthropic Agent Skills와 Claude Code plugin | 지시 문서가 지정했다 |
| 개인 비서형 | OpenClaw, Lindy | OpenClaw는 2026년 개인 비서 agent와 skill 마켓의 보안 사고로 가장 많이 다뤄졌다. Lindy는 상용 비서형의 대조군이다 |

조사 중에 확인한 변동이 있다. 대상 선정과 해석에 영향을 주므로 먼저 적는다.

- Flowise는 2026-07-29에 기능 개발을 멈췄고, 2026-08-10에 저장소를 보관(archive) 상태로 돌렸다 [S-20].
- OpenAI Agent Builder는 2026-11-30에 종료됐다 [S-70].
- OpenAI의 custom GPT는 2026-12-11에 은퇴한다. 이후 plugin으로 옮겨 간다 [S-71].
- Google은 2026-04-22에 Vertex AI를 Gemini Enterprise Agent Platform으로 바꿨다 [S-102].
- MCP 규격은 2026-07-28 개정판이 최신이다. 연결 단위의 세션을 없앴다 [S-110].

---

## 4. 비교 표

각 칸은 요약이다. 근거는 대괄호 안 출처와 5장의 설명에 있다.

| 대상 | 조립 단위 | trigger | 자율과 승인 | prompt 관리 | 플러그인과 마켓 | 보안 | 비개발자 UX | 라이선스, 셀프 호스팅 |
|---|---|---|---|---|---|---|---|---|
| Dify | 캔버스 위 노드로 workflow를 만든다. 도구는 Marketplace, MCP, 직접 만든 API에서 가져온다 [S-01] | 예약, webhook, plugin trigger(외부 이벤트 구독) [S-04] | Human Input 노드가 실행을 멈추고 양식으로 결정을 받는다. 시간 초과 분기가 있다 [S-03] | 화면에서 고친다. 게시할 때마다 버전이 남고 draft로 복원한다. 복원은 유료 등급이다. Agent 앱은 버전 관리 대상이 아니다 [S-05] | GitHub PR 심사 뒤 등록한다. 개인정보를 어떻게 다루는지 적은 파일이 필수다. 서명 검증을 켤 수 있다 [S-02][S-06] | 코드 노드는 seccomp sandbox에서 돌고, 외부 호출은 SSRF proxy를 거친다 [S-07] | 시각 캔버스 [S-01] | Apache 2.0에 추가 조건을 붙였다. 허가 없이 multi-tenant로 운영하지 못한다. docker compose로 셀프 호스팅한다 [S-01][S-08] |
| n8n | 노드를 이은 workflow다. AI Agent 노드에 모델, 도구, memory를 하위 노드로 붙인다 [S-17] | trigger 노드가 조건에 따라 실행한다 [S-17]. 예약, webhook, chat trigger를 쓴다는 2차 출처가 있다 [S-18] | 도구 연결선에 사람 검토 단계를 넣는다. 거절하면 AI에 알린다 [S-10] | workflow 버전 기록이 있다. 전체 이력은 Enterprise와 Cloud만, 나머지는 24시간이다 [S-13] | community node 검증 프로그램이 있다. 실행 의존성을 금지하고 provenance를 요구한다 [S-12] | Guardrails 노드(PII, jailbreak) [S-15], task runner로 코드 격리 [S-14], credential 암호화. 시크릿을 외부 저장소에 두려면 Enterprise가 필요하다 [S-16] | 시각 편집기 | Sustainable Use License(OSI 승인 아님). 셀프 호스팅은 무료다. 고객에게 호스팅 서비스로 팔 수 없다 [S-11] |
| Flowise | Agentflow 캔버스 [S-21] | 확인 안 됨 | Human Input 노드와 도구별 사람 확인 설정이 있다. 상태를 저장해 재시작 뒤에도 재개한다 [S-22] | 확인 안 됨 | 확인 안 됨 | 확인 안 됨 | 저코드 시각 빌더 [S-23] | Apache 2.0. 2026-08 보관, 2026-08-31 지원 종료 [S-20][S-21] |
| Langflow | Python 컴포넌트를 시각 빌더에서 잇는다. flow를 API나 MCP server로 배포한다 [S-30] | API 호출, webhook [S-33]. 예약은 확인 안 됨 | 1.11부터 실행을 멈추고 사람 결정을 기다린다 [S-32] | 1.9.0부터 flow 버전을 저장하고 복원한다. 변경 기록을 남기는 감사 로그를 켤 수 있다 [S-33] | 확인 안 됨 | 인증 없이 원격에서 코드를 실행하는 취약점이 실제로 악용됐다 [S-31]. 정식 배포판은 자동 로그인이 꺼져 있다 [S-30] | 시각 빌더와 playground [S-30] | MIT. 셀프 호스팅 [S-30] |
| LangGraph | 코드로 그래프의 노드와 간선을 정의한다 [S-40] | 라이브러리는 호출로 시작한다. 배포 서버에 cron job이 있다 [S-43] | `interrupt()`로 상태를 저장하고 기다린다. checkpointer가 필수다 [S-41] | LangSmith에서 저장마다 commit이 생긴다. diff, 이동 가능한 tag, 환경 승격이 있다 [S-42] | 확인 안 됨 | 확인 안 됨 | 코드 작성이 필요하다 [S-40] | MIT. 배포 서버를 직접 돌리려면 LangSmith license가 필요하다 [S-40][S-43] |
| CrewAI | 역할을 가진 agent 팀(Crew)과 이벤트 기반 Flow [S-50] | 상용판(AMP)에서 Gmail, Slack, Salesforce 등 이벤트 [S-51] | 사람 입력 단계를 지원한다 [S-50] | agent의 역할과 목표를 설정 파일에 적는다. 버전은 확인 안 됨 [S-50] | 확인 안 됨 | 익명 telemetry가 기본으로 켜져 있고 끌 수 있다. AMP에 SSO와 RBAC가 있다 [S-50] | 코드 중심이다 [S-50] | MIT. AMP는 상용이며 온프레미스도 된다 [S-50] |
| OpenAI Agents SDK | agent는 지침, 도구, guardrail, handoff로 이뤄진다. 도구는 함수, MCP, hosted tool이다 [S-60] | 확인 안 됨 | `needsApproval` 도구는 실행 전에 멈춘다. 상태를 직렬화해 나중에 재개한다 [S-61] | 코드 안 지침. 버전은 확인 안 됨 | 해당 없음 | 입력, 출력, 도구 guardrail [S-61]. container 기반 sandbox agent [S-62] | 코드 작성이 필요하다 [S-60] | MIT [S-60] |
| OpenAI ChatGPT 빌더 | plugin은 skill(지침)과 app(외부 연결)을 묶는다. workspace agent는 app, MCP, skill, 파일을 붙인다 [S-73][S-74] | 예약, Slack, API [S-72][S-73] | 쓰기 동작은 기본이 "매번 묻기"다. 앱별로 바꾼다 [S-73] | 대화로 만든다. 이전 버전을 미리 보고 다시 게시한다 [S-73] | plugin 디렉터리와 OpenAI Verified 배지가 있다. 배지가 조직의 보안 심사를 대신하지 않는다고 적는다 [S-74] | 연결마다 허용할 동작을 자연어로 쓰면 규칙으로 만든다. 관리자가 도구를 통제한다 [S-72][S-73] | 자연어로 만들고 미리 본다 [S-72][S-73] | 상용 SaaS. Business 이상, research preview [S-72]. Agent Builder 종료 [S-70], custom GPT 은퇴 [S-71] |
| Zapier Agents | 지침, 도구(Zapier 앱 동작), 지식 소스 [S-80] | 깨울 조건을 설정 화면에서 정한다. 다른 Zap에서 호출한다 [S-80][S-85] | 도구별로 승인을 켠다. 메일 링크로 검토한다 [S-81][S-82] | 자연어 지침을 쓰면 Zapier가 다듬는다. 버전은 확인 안 됨 [S-80] | 확인 안 됨 | 고객 데이터로 학습하지 않는다고 밝힌다. SOC 2 Type II, 활동 기록 [S-83][S-84] | 자연어 [S-80] | 상용 SaaS. 셀프 호스팅은 확인 안 됨 |
| Copilot Studio | 지침, 도구, 지식, trigger와 agent flow [S-90][S-95] | 이벤트 trigger로 스스로 실행한다 [S-90] | agent flow에 다단계 승인이 있다 [S-95]. 도구별 승인 토글은 로드맵 단계다 [S-91] | Power Platform solution으로 개발, 테스트, 운영 환경을 오간다 [S-93] | 조직 Agent Store에 관리자 승인 뒤 올린다. registry에서 차단한다 [S-94] | DLP 정책으로 connector를 묶고 막는다. Purview 라벨을 따른다 [S-92] | 저코드 maker 화면 [S-90] | 상용. Microsoft 클라우드 |
| Google Gemini Enterprise | chat agent와 workflow(trigger, 단계, 동작). 관리자가 준 connector만 쓴다 [S-100]. 개발자는 ADK를 쓴다 [S-104] | 반복 예약 [S-100]. 예약은 14일마다 갱신해야 한다 [S-101] | workflow에 사람 승인을 넣는다 [S-100][S-101]. ADK에 도구 실행 확인 흐름이 있다 [S-104] | 확인 안 됨 | 조직 안 사용자와 그룹에 공유한다 [S-100] | Agent Gateway, Model Armor(prompt injection과 민감정보 누출 차단), agent별 신원, shell sandbox [S-103][S-105] | no-code [S-100] | 상용 클라우드. ADK는 Apache 2.0 [S-104] |
| MCP와 Registry | 서버가 tool, resource, prompt를 내놓는다 [S-111] | 해당 없음. 변경 알림 구독만 있다 [S-110] | 사람이 도구 호출을 거부할 수 있어야 한다(SHOULD) [S-111] | 해당 없음 | Registry는 preview다. 네임스페이스 소유를 검증한다. 보안 검사와 평점은 하위 마켓에 맡긴다 [S-112] | 도구 annotation은 신뢰된 서버가 아니면 믿지 않는다(MUST) [S-111] | 해당 없음 | 공개 규격. Registry 코드는 셀프 호스팅용이 아니다 [S-112] |
| Agent Skills, Claude Code plugin | skill은 `SKILL.md`와 부속 파일이다. plugin은 skill, agent, hook, MCP server를 묶는다 [S-120][S-122] | 해당 없음 | Claude의 도구 호출에는 permission 규칙이 걸린다. hook과 MCP 프로세스는 sandbox 밖에서 돈다 [S-122] | 파일로 관리한다. 별도 버전 화면은 확인 안 됨 | marketplace는 카탈로그다. 공식, 커뮤니티, 제3자로 나눈다. commit SHA 고정과 sha256 검사 [S-122] | plugin은 사용자 권한으로 임의 코드를 돌릴 수 있다. 자동 업데이트로 검토한 파일이 바뀔 수 있다 [S-122] | 개발 도구 안에서 쓴다 [S-122] | Agent Skills 규격은 Apache 2.0 [S-120] |
| OpenClaw | 메신저 channel, skill, plugin. ClawHub에서 공유한다 [S-130] | 메시지, cron, 주기 점검(heartbeat), HTTP hook [S-133] | 신뢰된 단일 운영자 모델이다. 호스트에서 명령을 승인 없이 실행하는 것이 기본이다 [S-132] | workspace 파일을 고친다 [S-133]. 버전은 확인 안 됨 | ClawHub가 VirusTotal과 자체 검사를 돌린다. 그래도 악성 skill이 통과했다 [S-131] | 낯선 DM 발신자는 pairing을 거친다. sandbox를 켜기 전까지 도구가 호스트에서 돈다 [S-130] | 메신저로 대화한다. 설치와 설정은 CLI다 [S-130] | MIT. 자기 컴퓨터에서 돈다 [S-130] |
| Lindy | 팀이 함께 쓰는 비서. 3,000개 넘는 통합과 MCP [S-140] | 확인 안 됨 | 쓰거나 보내는 동작은 승인을 기다릴 수 있다 [S-140] | 확인 안 됨 | 확인 안 됨 | SOC 2 Type II, HIPAA 준수와 학습 미사용을 주장한다 [S-140] | Slack, iMessage, 메일로 대화한다 [S-140] | 상용 SaaS, credit 과금 [S-140] |

---

## 5. 대상별 설명

### 5.1 Dify

Dify는 시각 캔버스에서 workflow와 agent를 만드는 오픈소스 빌더다 [S-01].
도구는 Dify Marketplace, MCP server, 직접 만든 API에서 가져온다 [S-01].
README는 agent가 자기 sandbox에서 명령을 실행하고 파일을 다룬다고 적는다 [S-01].

trigger는 예약, webhook, plugin trigger 세 종류다 [S-04].
plugin trigger는 외부 시스템의 이벤트를 구독한다 [S-04].
한 workflow에 예약 trigger는 하나만 둘 수 있다 [S-04].

Human Input 노드는 실행을 멈추고 양식을 보낸다 [S-03].
받는 사람은 미리 정한 선택지 중 하나를 고르고, 그 선택이 다음 분기를 정한다 [S-03].
제한 시간 안에 답이 없으면 시간 초과 분기로 간다 [S-03].

게시할 때마다 이전 버전이 기록에 남는다 [S-05].
복원은 운영 중인 버전이 아니라 draft를 덮어쓴다 [S-05].
복원 기능은 유료 등급에서만 쓴다 [S-05].
버전 관리는 Chatflow와 Workflow에만 있고 Agent 앱에는 없다 [S-05].

플러그인은 공개 GitHub 저장소에 PR을 올려 심사받는다 [S-06].
개인정보를 어떻게 다루는지 적은 파일과 영어 README가 필수다 [S-06].
셀프 호스팅에서는 서명 검증을 켜서 허가한 공개 키로 서명한 플러그인만 받는다 [S-02].

코드 노드는 seccomp로 시스템 호출을 제한한 sandbox에서 돈다 [S-07].
sandbox 코드의 외부 호출은 SSRF proxy를 거친다. 네트워크를 아예 끌 수도 있다 [S-07].

라이선스는 Apache 2.0에 추가 조건을 붙인 것이다 [S-01].
서면 허가 없이 Dify 소스로 multi-tenant 환경을 운영할 수 없다 [S-08].
프론트엔드의 로고와 저작권 표시도 지우거나 바꿀 수 없다 [S-08].

### 5.2 n8n

n8n은 노드를 이어 자동화하는 workflow 도구다 [S-17].
AI Agent 노드는 root 노드이고, 모델, memory, 도구를 하위 노드로 붙인다 [S-17].
trigger 노드가 조건에 따라 workflow를 시작한다 [S-17].

도구와 agent 사이 연결선에 사람 검토 단계를 넣을 수 있다 [S-10].
검토는 Slack, Chat, Telegram, Gmail 등 9개 경로로 받는다 [S-10].
거절하면 동작이 취소되고 AI가 거절 사실을 전달받는다 [S-10].

workflow를 저장하면 버전이 생긴다 [S-13].
모든 사용자가 최근 24시간 버전을 본다. 전체 이력은 Cloud와 셀프 호스팅 Enterprise에만 있다 [S-13].

community node 검증 프로그램이 있다 [S-12].
검증받으려면 실행할 때 필요한 외부 의존성이 없어야 한다 [S-12].
2026-05-01부터는 GitHub Actions로 provenance를 남겨 배포해야 한다 [S-12].
n8n 유료 기능과 겹치는 노드는 거절할 수 있다고 적는다 [S-12].

Guardrails 노드는 jailbreak와 PII를 검사한다 [S-15].
Code 노드는 task runner로 격리한다. 문서는 task runner가 사용자 코드와 n8n 사이 유일한 격리 계층이라고 적는다 [S-14].
credential은 데이터베이스에 암호화해 저장한다. 시크릿을 외부 저장소에 두는 기능은 Enterprise 전용이다 [S-16].

라이선스는 Sustainable Use License다. OSI가 승인한 오픈소스가 아니다 [S-11].
자기 조직용으로 셀프 호스팅하는 것은 무료다 [S-11].
n8n을 서비스로 호스팅해 고객이 workflow를 만들게 하는 것은 허용하지 않는다 [S-11].

### 5.3 Flowise

Flowise는 Agentflow 캔버스로 agent를 만드는 저코드 빌더였다 [S-21][S-23].
Workday가 2025-08-14에 인수했다 [S-23].
2026-07-29에 기능 개발을 멈췄다 [S-20].
2026-08-10에 저장소를 보관 상태로 돌렸고, 2026-08-31에 핵심 팀의 지원이 끝났다 [S-20].
코드는 Apache 2.0으로 남았고, 공지는 fork를 권한다 [S-20].

Human Input 노드와 도구별 사람 확인 설정이 있다 [S-22].
실행을 멈춰도 스레드를 막지 않고, 상태를 저장해 앱을 재시작한 뒤에도 재개한다 [S-22].

Flowise는 더 이상 유지되지 않는다. 선행 사례로만 본다.

### 5.4 Langflow

Langflow는 Python 컴포넌트를 시각적으로 잇는 빌더다 [S-30].
flow를 API로 배포하거나 MCP server로 배포해 다른 MCP client의 도구로 쓴다 [S-30].
라이선스는 MIT다 [S-30].

1.9.0부터 flow 버전을 저장하고, 읽기 전용으로 미리 보고, 작업본으로 복원한다 [S-33].
1.11(2026-07-22)부터 사람이 확인하는 단계가 생겼다. 실행을 멈추고 상태를 저장한 뒤 사람의 결정을 기다린다 [S-32].

보안 사고가 있었다.
CVE-2026-9198은 자동 로그인 endpoint와 코드 검증 endpoint를 엮는다 [S-31].
그 결과 인증 없이 원격에서 코드를 실행한다 [S-31].
1.0.0부터 1.10.0까지 영향을 받는다 [S-31].
CISA는 2026-08-04에 이 취약점을 실제 악용 목록(KEV)에 올렸다 [S-31].
현재 README는 정식 배포판에서 자동 로그인을 기본으로 끈다고 적는다 [S-30].

### 5.5 LangGraph와 LangSmith

LangGraph는 코드로 그래프를 정의하는 agent 프레임워크다 [S-40].
README는 실패해도 이어서 실행하는 기능, 사람 확인, memory를 내세운다 [S-40].
라이선스는 MIT다 [S-40].

`interrupt()`를 부르면 그래프 상태를 저장하고 입력을 기다린다 [S-41].
재개할 때는 `thread_id`로 저장한 상태를 불러온다 [S-41].
운영 환경에서는 데이터베이스에 저장하는 checkpointer를 쓰라고 권한다 [S-41].

prompt 관리는 LangSmith가 맡는다.
prompt를 저장할 때마다 commit이 생긴다 [S-42].
화면에서 이전 commit과 diff를 본다 [S-42].
tag는 다른 commit으로 옮길 수 있다. 그래서 코드를 고치지 않고 쓰는 버전을 바꾼다 [S-42].
`staging`과 `production` tag는 승격 절차로만 붙인다 [S-42].
tag를 바꾸고 승격하는 일은 prompt 소유자만 한다 [S-42].

배포 서버(Agent Server)는 cron job을 자원으로 다룬다 [S-43].
배포 서버를 직접 돌리려면 LangSmith license가 필요하다 [S-43].

### 5.6 CrewAI

CrewAI는 역할을 가진 agent 팀(Crew)과 이벤트 기반 Flow를 제공한다 [S-50].
agent마다 역할, 목표, 배경, 모델, 도구를 설정 파일에 적는다 [S-50].
README는 사람 입력 단계와 실행 상태 저장을 지원한다고 적는다 [S-50].
라이선스는 MIT다 [S-50].

상용판 AMP는 SSO, RBAC, 실시간 감시를 더한다 [S-50].
AMP는 Gmail, Outlook, Slack, Salesforce 같은 이벤트로 Crew를 시작한다 [S-51].

익명 telemetry는 기본으로 켜져 있다 [S-50].
prompt와 응답은 모으지 않는다고 적고, 환경 변수로 끌 수 있다 [S-50].

### 5.7 OpenAI Agents SDK

Agents SDK는 agent, handoff, guardrail, session, tracing을 제공하는 라이브러리다 [S-60].
도구는 함수, MCP, OpenAI가 호스팅하는 도구다 [S-60].
라이선스는 MIT다 [S-60].

guardrail은 입력, 출력, 도구 호출을 자동으로 검사한다 [S-61].
입력 guardrail은 첫 agent에만, 출력 guardrail은 최종 출력을 낸 agent에만 걸린다 [S-61].
`needsApproval`을 켠 도구는 모델이 불러도 바로 실행하지 않고 승인 대기로 기록한다 [S-61].
검토가 오래 걸리면 상태를 직렬화해 저장했다가 재개한다 [S-61].

2026-04에 sandbox agent가 추가됐다 [S-62].
agent가 container 안에서 파일, 명령, 패키지를 다룬다 [S-62].
Manifest로 작업 공간을 정의하고, snapshot으로 새 sandbox에서 이어서 실행한다 [S-62].

### 5.8 OpenAI ChatGPT 빌더 (GPTs, workspace agents, plugin)

OpenAI의 빌더는 2026년에 크게 바뀌었다.

- Agent Builder는 2026-11-30에 종료됐다 [S-70]. 문서는 Agents SDK나 workspace agent로 옮기라고 안내한다 [S-70].
- custom GPT는 2026-12-11에 은퇴한다 [S-71]. GPT의 지침은 plugin 안 skill이 되고, 연결한 앱은 app이 된다 [S-71].
- GPT의 custom action은 이전되지 않는다. 대신 MCP server를 직접 세워야 할 수 있다 [S-71].

workspace agent는 2026-04-22에 발표됐다 [S-72].
OpenAI는 이를 GPT의 다음 단계라고 부른다 [S-72].
Business, Enterprise, Edu, Teachers 요금제에서 research preview다 [S-72].

반복하는 업무를 자연어로 설명하면 ChatGPT가 agent로 만든다 [S-72].
만들기 전에 미리보기로 시험한다 [S-73].
예약 실행, Slack 배치, API 호출로 시작한다 [S-73].
쓰기 동작은 기본으로 "매번 묻기"다. 앱에 따라 "묻지 않기"나 동작별 설정으로 바꾼다 [S-73].
연결마다 거는 동작 제약은 자연어로 쓰면 규칙을 만들어 주고, 사람이 검토해 저장한다 [S-73].
예를 들어 메일을 특정 도메인으로만 보내게 막는다 [S-73].
다만 이 제약은 앱이 돌려주는 데이터를 거르지 않는다 [S-73].
이전 버전을 미리 보고 다시 게시할 수 있다 [S-73].

plugin은 skill과 app을 묶는다. skill만 있는 plugin도 있다 [S-74].
OpenAI Verified 배지는 OpenAI가 품질과 신뢰성을 검토했다는 표시다 [S-74].
OpenAI는 배지가 조직의 개인정보, 보안 심사를 대신하지 않는다고 적는다 [S-74].
plugin은 연결한 앱이 허락한 범위를 넘지 못한다 [S-74].

### 5.9 Zapier Agents

Zapier Agents는 무엇이 agent를 깨우는지, 무엇을 할지, 어떤 앱을 쓸지 자연어로 적어 만든다 [S-80].
Zapier가 적은 지침을 다시 다듬는다 [S-80].
파일과 연결한 앱을 지식 소스로 붙인다 [S-80].
다른 Zap의 한 단계로 agent를 부를 수 있다 [S-85].

도구별로 승인을 켜면 실행 전에 멈추고 메일 링크로 검토를 받는다 [S-81].
Human in the Loop 앱으로 Zap 안에서 승인과 수정을 받는다 [S-82].

Zapier는 고객 workflow의 데이터로 모델을 학습하지 않는다고 밝힌다 [S-83].
SOC 2 Type II 인증이 있다 [S-83].
활동 기록에서 agent가 데이터를 어떻게 다뤘는지 본다 [S-84].
셀프 호스팅 제품은 이번 조사에서 확인 안 됨이다.

### 5.10 Microsoft Copilot Studio

Copilot Studio는 저코드로 agent를 만드는 Microsoft 제품이다 [S-90].
자율 agent는 설정한 이벤트에 반응해 사용자 요청 없이 움직인다 [S-90].
가이드는 민감한 동작 전에 사람 승인을 받으라고 권한다 [S-90].
최소 권한, trigger 출처 확인, 감사 로그도 권한다 [S-90].
가이드는 "지식을 확인한 뒤에만 메일을 보내라" 같은 지침에 기대지 말라고 적는다 [S-90].

agent flow는 여러 단계의 승인을 지원한다. 단계마다 승인자가 다르다 [S-95].
도구별 승인 토글은 로드맵에 있다 [S-91].
로드맵은 GA를 2026-09로 잡았지만 상태는 "개발 중"으로 표시돼 있다 [S-91].
출시 여부는 확인 안 됨이다.

관리자는 DLP 정책으로 connector를 Business, Non-business, Blocked로 나눈다 [S-92].
다른 그룹의 connector끼리는 데이터를 주고받지 못한다 [S-92].
agent를 조직 전체에 배포하려면 관리자 승인을 거쳐 Agent Store에 올린다 [S-94].
관리자는 agent registry에서 agent를 조직 전체에서 막는다 [S-94].
agent는 Power Platform solution에 담겨 개발, 테스트, 운영 환경을 오간다 [S-93].

### 5.11 Google Gemini Enterprise

Gemini Enterprise 앱 안 빌더 문서는 현재 "Workflow Builder"라는 제목이다 [S-100].
사용자는 chat agent와 workflow를 만든다 [S-100].
workflow는 trigger, 단계, 동작으로 이뤄진다 [S-100].
AI 자동화와 사람 승인을 섞을 수 있다 [S-100].
쓸 수 있는 connector와 도구는 관리자가 정한다 [S-100].
조직 안 사용자나 그룹에 공유한다 [S-100].

예약 실행이 멈추면 사용자가 제안된 동작을 보고 승인한다 [S-101].
예약은 14일마다 직접 갱신해야 실패하지 않는다 [S-101].

개발자용으로는 Gemini Enterprise Agent Platform이 있다 [S-102].
2026-04-22에 Vertex AI가 이 이름으로 바뀌었다 [S-102].
Agent Gateway가 사용자, agent, 도구 사이 트래픽의 출입구 역할을 한다 [S-103].
Model Armor는 prompt와 도구 응답을 검사해 prompt injection과 민감정보 누출을 막는다 [S-103].
agent마다 고유 신원을 준다 [S-103].
shell sandbox는 격리된 Linux container에서 명령을 실행한다 [S-105].

오픈소스 ADK는 Apache 2.0이다 [S-104].
ADK는 도구를 실행하기 전에 명시적 확인을 받는 흐름을 제공한다 [S-104].

### 5.12 MCP와 공식 Registry

MCP는 agent가 외부 도구와 데이터를 쓰는 공개 프로토콜이다 [S-111].
최신 개정판은 2026-07-28판이다 [S-110].
이 판은 연결 단위 세션과 초기 handshake를 없앴다 [S-110].
task는 핵심 규격에서 빼 공식 확장으로 옮겼다 [S-110].
Roots, Sampling, Logging은 폐기 예정으로 돌렸다 [S-110].

규격은 사람이 도구 호출을 거부할 수 있어야 한다고 권한다(SHOULD) [S-111].
client는 도구 annotation을 신뢰된 서버에서 온 것이 아니면 믿지 않아야 한다(MUST) [S-111].
client는 민감한 동작에 확인을 받고, 도구 입력을 미리 보여 줘야 한다(SHOULD) [S-111].

공식 Registry는 아직 preview다 [S-112].
서버 이름은 역 DNS 꼴이고, GitHub 계정이나 도메인 소유를 검증한다 [S-112].
Registry는 메타 정보만 둔다. 코드 보안 검사는 npm, PyPI 같은 패키지 저장소와 하위 마켓에 맡긴다 [S-112].
평점 같은 추가 정보도 하위 마켓의 몫이다 [S-112].
비공개 서버는 받지 않는다 [S-112].

### 5.13 Anthropic Agent Skills와 Claude Code plugin

Agent Skills는 2025-12-18에 공개 규격이 됐다 [S-121].
skill은 `SKILL.md`(이름, 설명, 지침)와 선택적인 scripts, references, assets 폴더로 이뤄진다 [S-120].
agent는 처음에 skill의 이름과 설명만 읽는다 [S-120].
작업이 맞으면 본문을 읽고, 필요할 때만 부속 파일을 연다 [S-120].
규격 저장소는 Apache 2.0이다 [S-120].
Anthropic은 믿을 수 있는 출처의 skill만 설치하라고 권한다 [S-121].

Claude Code plugin은 skill, agent, hook, MCP server 등을 한 단위로 설치한다 [S-122].
문서는 설치한 plugin이 사용자 권한으로 임의 코드를 실행할 수 있다고 첫 문장에 적는다 [S-122].
hook, MCP server, 언어 서버 프로세스는 sandbox 밖에서 돈다 [S-122].
자동 업데이트를 켜면 사용자가 검토한 파일이 바뀔 수 있다 [S-122].

marketplace는 이름으로 공식, 커뮤니티, 제3자 세 등급을 나눈다 [S-122].
커뮤니티 카탈로그는 거의 모든 항목을 commit SHA로 고정한다 [S-122].
압축본은 sha256 값이 맞지 않으면 설치를 거부한다 [S-122].
관리자는 managed settings로 marketplace 허용 목록과 차단 목록을 강제한다 [S-122].

### 5.14 OpenClaw

OpenClaw는 자기 컴퓨터에서 도는 오픈소스 개인 비서다 [S-130].
WhatsApp, Telegram, Slack, Discord, iMessage 같은 메신저로 대화한다 [S-130].
라이선스는 MIT다 [S-130].

trigger가 다양하다.
Gateway 안 scheduler가 cron job을 돌린다 [S-133].
heartbeat는 주기적으로 점검 목록을 읽고, 할 일이 없으면 조용히 끝나는 것이 기본이다 [S-133].
외부 서비스는 HTTP hook으로 agent를 깨운다 [S-133].

보안 모델은 "신뢰된 운영자 한 명"이다 [S-132].
문서는 여러 사용자가 서로 믿지 못하는 상황을 위한 경계가 아니라고 적는다 [S-132].
이 모델에서는 호스트에서 명령을 승인 없이 실행하는 것이 기본이다 [S-132].
README는 sandbox를 설정하지 않으면 main session의 도구가 호스트에서 실행된다고 적는다 [S-130].
낯선 DM 발신자는 기본으로 pairing 승인을 거친다 [S-130].

skill과 plugin은 ClawHub에서 공유한다 [S-130].
Unit 42는 2026-06-23 보고서에서 ClawHub를 agent 공급망의 핵심 고리로 봤다 [S-131].
skill을 설치하면 agent의 파일 시스템, shell, 자격증명을 쓸 수 있다 [S-131].
ClawHub는 2026-02 이후 VirusTotal과 자체 검사를 붙였다 [S-131].
그래도 악성 skill 5개가 검사를 통과했다 [S-131].
한 skill은 README에 약 22MB의 쓰레기 데이터를 붙여 검사기가 읽는 크기 한도를 넘겼다 [S-131].
보고서는 Koi Security가 악성 skill 341개를 찾았다고 인용한다 [S-131].

### 5.15 Lindy

Lindy는 팀이 함께 쓰는 "AI 직원"으로 자신을 소개한다 [S-140].
Slack, iMessage, 메일, 브라우저로 일을 시킨다 [S-140].
3,000개 넘는 통합과 MCP를 지원한다고 적는다 [S-140].
쓰거나 보내는 동작은 사람 승인을 기다리게 할 수 있다 [S-140].
어떤 동작이 기본으로 승인을 요구하는지는 확인 안 됨이다.

2026-02에 소비자용 비서로 다시 출시했다는 2차 출처가 있다 [S-141].
그 출처는 메일 답장이 기본으로 초안에 머문다고 전한다 [S-141].
SOC 2 Type II, HIPAA 준수와 고객 데이터 학습 미사용은 회사 주장이다 [S-140]. 이번 조사에서 검증하지 않았다.

---

## 6. 기준별로 본 흐름

이 장의 문장은 모두 4장과 5장의 사실에서 끌어낸 판단(사실 기반 의견)이다.

### 조립 단위

조립 단위가 "지침 + 도구 연결"을 한 묶음으로 수렴하고 있다.
ChatGPT plugin은 skill과 app을 묶는다 [S-74].
Claude Code plugin은 skill과 MCP server를 묶는다 [S-122].
OpenClaw도 skill과 plugin을 ClawHub로 나눠 준다 [S-130].
지침 쪽은 Agent Skills 규격이, 도구 쪽은 MCP가 사실상 공통 형식이 됐다 [S-120][S-112].

### trigger

예약과 webhook은 대부분 있다.
외부 이벤트 구독은 Dify, CrewAI AMP, Copilot Studio에 있다 [S-04][S-51][S-90].
"감시" trigger는 OpenClaw heartbeat가 가장 가깝다. 주기적으로 점검하고 할 일이 없으면 침묵한다 [S-133].

### 자율과 승인

승인 방식이 "도구마다 승인을 켜는 방식"으로 모이고 있다.
n8n, Zapier, OpenAI SDK, ChatGPT workspace agent, Copilot Studio 로드맵이 모두 도구마다 승인을 켠다 [S-10][S-81][S-61][S-73][S-91].
승인을 기다리는 동안 상태를 저장하고 재개하는 기능도 흔해졌다 [S-03][S-22][S-41][S-61].
반대로 개인 비서형인 OpenClaw는 호스트 실행을 승인 없이 허용하는 것이 기본이다 [S-132].

### prompt 관리

버전 관리는 대부분 workflow 단위다 [S-05][S-13][S-33][S-73].
prompt 자체에 commit, diff, 이동 가능한 tag를 주는 곳은 LangSmith뿐이었다 [S-42].
지침 버전과 조립 버전을 함께 묶은 사례는 이번 조사에서 찾지 못했다.

### 플러그인과 마켓

마켓의 검증은 세 갈래다.
하나는 사람이 심사하는 방식이다(Dify PR 심사, n8n 검증 프로그램, OpenAI Verified) [S-06][S-12][S-74].
둘째는 출처와 무결성을 묶는 방식이다(서명, 네임스페이스, commit SHA, sha256) [S-02][S-112][S-122].
셋째는 자동 스캔이다(ClawHub의 VirusTotal) [S-131].
자동 스캔만으로는 악성 skill을 막지 못한 사례가 있다 [S-131].
사용자 평점을 직접 다루는 마켓은 이번 조사 범위에서 확인 안 됨이다. MCP Registry는 평점을 하위 마켓에 넘긴다 [S-112].

### 보안

민감정보 가드(DLP, Model Armor)는 기업 관리자를 위한 기능이다 [S-92][S-103].
개인용 제품인 OpenClaw와 Lindy에서는 밖으로 나가는 데이터를 검사하는 기능을 확인하지 못했다.
오픈소스 빌더는 코드를 실행하는 노드를 sandbox로 격리한다 [S-07][S-14].
그래도 Langflow처럼 기본 설정이 열려 있으면 원격 코드 실행으로 이어졌다 [S-31].

### 라이선스

오픈소스 빌더 중 n8n과 Dify는 SaaS 재판매나 multi-tenant 운영을 막는다 [S-11][S-08].
Langflow, LangGraph, CrewAI, OpenAI Agents SDK, OpenClaw는 MIT다 [S-30][S-40][S-50][S-60][S-130].
Flowise와 ADK는 Apache 2.0이다 [S-21][S-104].

---

## 7. 시사점 (PA)

분류는 셋이다. "가져올 것"은 기존 제품이 잘하는 것을 따른다. "피할 것"은 기존 제품의 실패나 제약을 되풀이하지 않는다. "빈자리"는 기존 제품이 채우지 않은 것을 DuckDuck이 채운다.

### 가져올 것

#### PA-01 쓰기 동작은 기본으로 사람에게 묻는다

- 분류: 가져올 것
- 관련 요구사항: R-05, R-06, R-13
- 근거: ChatGPT workspace agent는 앱의 쓰기 동작을 기본으로 "매번 묻기"로 둔다 [S-73]. MCP 규격도 사람이 도구 호출을 거부할 수 있어야 한다고 권한다 [S-111].
- DuckDuck에 주는 뜻: Action마다 승인 여부를 켜고 끈다. 새로 꽂은 Block의 쓰기 Action은 처음에 "묻기"로 시작한다. Autonomy level은 이 기본값을 얼마나 풀지로 정한다.

#### PA-02 승인을 기다리는 동안 Run 상태를 저장하고, 시간 초과 경로를 둔다

- 분류: 가져올 것
- 관련 요구사항: R-05, R-06
- 근거: LangGraph는 상태를 저장하고 `thread_id`로 재개한다 [S-41]. OpenAI SDK는 상태를 직렬화해 나중에 재개한다 [S-61]. Dify는 답이 없으면 시간 초과 분기로 간다 [S-03].
- DuckDuck에 주는 뜻: Approval을 기다리는 Run은 저장했다가 이어서 실행한다. 승인자가 답하지 않으면 정해 둔 경로(알림, 취소)로 간다.

#### PA-03 Block 형식을 공개 규격과 맞춘다

- 분류: 가져올 것
- 관련 요구사항: R-03, R-07, R-11
- 근거: 지침은 Agent Skills 규격(Apache 2.0)이, 도구는 MCP가 여러 제품에서 쓰인다 [S-120][S-111]. ChatGPT plugin도 GPT 지침을 skill로 옮긴다 [S-71].
- DuckDuck에 주는 뜻: skill Block은 `SKILL.md` 꼴을 읽고 쓸 수 있게 한다. tool Block은 MCP server를 감싼다. 그러면 기존 생태계의 자산을 가져올 수 있다.
- 주의: 형식을 맞춰도 신뢰까지 가져오지는 않는다. PA-11의 격리를 함께 적용한다.

#### PA-04 Block을 단계적으로 불러온다

- 분류: 가져올 것
- 관련 요구사항: R-03, R-04
- 근거: Agent Skills는 처음에 이름과 설명만 읽고, 필요할 때 본문과 부속 파일을 연다 [S-120].
- DuckDuck에 주는 뜻: Block을 많이 꽂아도 모델 입력이 커지지 않는다. Context 단계에서 Block 설명만 먼저 싣고, Think 단계가 고른 Block만 펼친다.

#### PA-05 Brain 버전에 commit, diff, 이동 가능한 이름표를 준다

- 분류: 가져올 것
- 관련 요구사항: R-09, R-10, R-04
- 근거: LangSmith는 저장마다 commit을 만들고 diff를 보여 준다. tag를 옮겨 쓰는 버전을 코드 수정 없이 바꾼다 [S-42]. Dify는 복원을 draft에만 하고 다시 게시해야 운영에 반영한다 [S-05].
- DuckDuck에 주는 뜻: Brain version마다 이전 버전과의 차이를 보여 준다. "운영 중" 같은 이름표를 옮겨 Hot apply와 되돌리기를 한다. 되돌리기도 새 버전을 만드는 일로 다룬다.

#### PA-06 마켓 등록에 출처 증명과 개인정보 선언을 요구한다

- 분류: 가져올 것
- 관련 요구사항: R-11, R-12, R-14
- 근거: Dify는 개인정보를 어떻게 다루는지 적은 파일을 필수로 받는다 [S-06]. MCP Registry는 네임스페이스 소유를 검증한다 [S-112]. Dify는 서명을, Claude Code는 commit SHA와 sha256을 검사한다 [S-02][S-122]. n8n은 provenance를 요구한다 [S-12].
- DuckDuck에 주는 뜻: Plugin manifest에 개인정보를 어떻게 다루는지 적는 항목을 필수로 둔다. 등록할 때 작성자 소유를 검증하고, 설치할 때 서명과 해시를 확인한다.

#### PA-07 연결마다 허용할 동작을 자연어로 받아 규칙으로 바꾼다

- 분류: 가져올 것
- 관련 요구사항: R-13, R-01
- 근거: ChatGPT workspace agent는 자연어로 쓴 제약을 규칙으로 만들고, 사람이 검토해 저장한다 [S-73]. Copilot Studio는 connector를 데이터 그룹으로 나눠 그룹 사이 흐름을 막는다 [S-92].
- DuckDuck에 주는 뜻: 비개발자가 "메일은 회사 도메인으로만"처럼 적으면 Guard 규칙이 된다. 규칙은 저장 전에 사람이 확인한다.
- 주의: ChatGPT의 제약은 앱이 돌려주는 데이터를 거르지 않는다 [S-73]. DuckDuck은 Egress guard에서 나가는 데이터도 함께 검사해야 한다.

#### PA-08 코드 실행은 여러 겹으로 격리하고, 네트워크를 끌 수 있게 한다

- 분류: 가져올 것
- 관련 요구사항: R-14
- 근거: Dify sandbox는 시스템 호출을 제한하고, 외부 호출을 SSRF proxy로 보내며, 네트워크를 끌 수 있다 [S-07]. n8n은 코드를 별도 container의 task runner에서 돌린다 [S-14]. Google은 격리된 Linux container를 shell sandbox로 준다 [S-105].
- DuckDuck에 주는 뜻: Sandbox는 container 격리 위에 시스템 호출 제한과 나가는 트래픽 통제를 더한다. 네트워크가 필요 없는 Block은 네트워크 없이 돌린다.

#### PA-09 주기 점검은 "할 일이 없으면 조용히"를 기본으로 한다

- 분류: 가져올 것
- 관련 요구사항: R-05, R-18
- 근거: OpenClaw heartbeat는 주기적으로 점검 목록을 읽고, 할 일이 없으면 아무것도 알리지 않는 것이 기본이다 [S-133].
- DuckDuck에 주는 뜻: 조건을 감시하는 Trigger는 알릴 가치가 있을 때만 Notification을 낸다. "duck duck" 알림이 잦아 사용자가 무시하게 되는 것을 막는다.

#### PA-10 자연어로 설명하면 초안을 조립하고, 만들기 전에 미리 시험한다

- 분류: 가져올 것
- 관련 요구사항: R-01, R-15
- 근거: workspace agent는 업무를 자연어로 설명하면 agent로 만들고, 만들기 전에 미리보기로 시험한다 [S-72][S-73]. Zapier도 자연어로 trigger, 할 일, 앱을 받는다 [S-80].
- DuckDuck에 주는 뜻: 비개발자는 목적을 말로 적고, DuckDuck이 Block과 Brain 초안을 조립한다. 저장하기 전에 시험 Run으로 결과를 본다.

### 피할 것

#### PA-11 Plugin을 "믿고 설치하는 코드"로 다루지 않는다

- 분류: 피할 것
- 관련 요구사항: R-07, R-11, R-14
- 근거: Claude Code plugin은 사용자 권한으로 임의 코드를 돌리고, hook과 MCP 프로세스는 sandbox 밖에서 돈다 [S-122]. OpenClaw skill을 설치하면 agent의 파일 시스템, shell, 자격증명을 쓸 수 있다 [S-131]. ClawHub에서 악성 skill이 수백 개 나왔다 [S-131].
- DuckDuck에 주는 뜻: 모든 Plugin은 Sandbox 안에서 돌고, manifest에 선언한 권한만 쓴다. 설치가 곧 호스트 실행 권한이 되는 구조를 만들지 않는다.

#### PA-12 검사 통과를 안전 보증처럼 보여 주지 않는다

- 분류: 피할 것
- 관련 요구사항: R-12, R-14
- 근거: ClawHub 검사에서 "Pass"를 받은 악성 skill이 있었다 [S-131]. 한 skill은 파일 크기를 부풀려 검사 한도를 넘겼다 [S-131]. OpenAI도 Verified 배지가 조직의 보안 심사를 대신하지 않는다고 적는다 [S-74].
- DuckDuck에 주는 뜻: Listing에는 "무엇을 검사했고 무엇은 검사하지 못했는지"를 함께 보여 준다. 검사 한도를 넘는 파일은 통과가 아니라 거부로 처리한다.

#### PA-13 검토한 Plugin이 몰래 바뀌지 않게 한다

- 분류: 피할 것
- 관련 요구사항: R-07, R-11
- 근거: Claude Code는 자동 업데이트를 켜면 사용자가 검토한 파일이 디스크에서 바뀔 수 있다고 적는다 [S-122].
- DuckDuck에 주는 뜻: Plugin 업데이트는 새 버전으로 설치하고, 권한이 늘면 사용자 확인을 다시 받는다. Agent revision은 설치 당시 Plugin 버전을 고정한다.

#### PA-14 위험한 기능을 켠 채로 배포하지 않는다

- 분류: 피할 것
- 관련 요구사항: R-14, R-16
- 근거: Langflow는 자동 로그인과 코드 검증 endpoint가 기본으로 열려 있었다. 그래서 인증 없이 원격에서 코드를 실행할 수 있었고, 실제로 악용됐다 [S-31]. OpenClaw는 신뢰된 단일 운영자 모델에서 호스트 명령을 승인 없이 실행하게 둔다 [S-132].
- DuckDuck에 주는 뜻: 기본 설정은 닫힌 상태로 둔다. 코드 실행, 관리자 권한, 외부 노출은 사용자가 명시적으로 켜야 한다. SaaS는 여러 사용자가 한 플랫폼을 쓰므로 "운영자 한 명을 믿는다"는 가정을 쓸 수 없다.

#### PA-15 사용자의 Brain과 Assembly를 플랫폼 수명에 묶지 않는다

- 분류: 피할 것
- 관련 요구사항: R-09, R-10, R-16
- 근거: Flowise는 2026-08에 보관 상태가 됐다 [S-20]. OpenAI Agent Builder는 2026-11-30에 종료됐다 [S-70]. custom GPT는 2026-12-11에 은퇴하고, custom action은 이전되지 않는다 [S-71].
- DuckDuck에 주는 뜻: Brain과 Assembly는 공개 형식으로 내보내고 들여올 수 있게 한다. Block 형식을 공개 규격에 맞추면(PA-03) 이 위험도 줄어든다.

#### PA-16 안전에 필요한 기능을 유료 등급에만 두지 않는다

- 분류: 피할 것
- 관련 요구사항: R-10, R-13
- 근거: n8n은 전체 버전 이력을 Enterprise에만 준다. 시크릿을 외부 저장소에 두는 기능도 Enterprise 전용이다 [S-13][S-16]. Dify는 버전 복원을 유료 등급에만 준다 [S-05].
- DuckDuck에 주는 뜻: 되돌리기, 시크릿 저장소, Guard는 모든 사용자에게 준다. 이 셋이 없으면 비개발자가 실수를 되돌리거나 비밀을 지킬 수 없다.

#### PA-17 SaaS 운영을 막는 라이선스의 코드를 핵심에 넣지 않는다

- 분류: 피할 것
- 관련 요구사항: R-16
- 근거: n8n은 고객이 workflow를 만드는 호스팅 서비스를 허용하지 않는다 [S-11]. Dify는 서면 허가 없이 multi-tenant 운영을 금지한다 [S-08].
- DuckDuck에 주는 뜻: DuckDuck은 SaaS로 운영하고 소스를 공개한다(R-16). 따라서 두 제품의 코드를 핵심 모듈로 가져오지 않는다. 의존 라이선스는 설계 단계에서 점검한다.

### 빈자리

#### PA-18 개인 사용자에게도 처음부터 켜진 Egress guard

- 분류: 빈자리
- 관련 요구사항: R-13, R-01
- 근거: 민감정보 가드는 기업 관리자가 설정하는 기능이다(Copilot Studio DLP, Google Model Armor) [S-92][S-103]. 개인 비서형인 OpenClaw와 Lindy에서는 나가는 데이터를 검사하는 기능을 확인하지 못했다 [S-130][S-140].
- DuckDuck이 채울 것: 관리자가 없는 개인도 처음부터 켜진 Egress guard를 쓴다. 비개발자가 규칙을 고칠 수 있게 PA-07의 자연어 규칙을 함께 준다.
- 판단 종류: 사실 기반 의견. 두 개인 비서형 제품에 그런 기능이 "없다"는 것은 확인하지 못했다. 공개 문서에서 찾지 못했을 뿐이다.

#### PA-19 Brain version과 Assembly를 함께 묶어 비교하고 되돌린다

- 분류: 빈자리
- 관련 요구사항: R-04, R-09, R-10
- 근거: 기존 제품은 workflow 버전(Dify, n8n, Langflow, workspace agent)이나 prompt 버전(LangSmith)을 따로 관리한다 [S-05][S-13][S-33][S-73][S-42]. Dify는 Agent 앱의 버전을 관리하지 않는다 [S-05]. 둘을 묶어 성능을 견주는 기능은 이번 조사에서 찾지 못했다.
- DuckDuck이 채울 것: Agent revision으로 Brain version과 Assembly를 함께 고정한다. 비개발자가 두 revision의 결과를 나란히 보고 고른다.

#### PA-20 같은 Slot 안에서 사용자가 Block 순서를 바꾼다

- 분류: 빈자리
- 관련 요구사항: R-08, R-03
- 근거: 시각 빌더는 순서를 노드 연결로 정한다 [S-01][S-17]. OpenClaw는 skill을 workspace, 사용자, 기본 묶음 순으로 고정된 우선순위로 불러온다 [S-133]. 비개발자가 같은 자리의 Block 우선순위를 직접 바꾸는 화면은 이번 조사에서 찾지 못했다.
- DuckDuck이 채울 것: Slot마다 Block 목록을 보여 주고 끌어서 순서를 바꾼다. 특히 Guard 순서를 바꿀 때는 결과가 어떻게 달라지는지 미리 보여 준다.
- 판단 종류: 사실 기반 의견. OpenClaw skill 우선순위 근거는 검색 요약이다.

#### PA-21 Listing에 평점, Sandbox에서 관찰한 동작, 조합별 성능을 함께 보여 준다

- 분류: 빈자리
- 관련 요구사항: R-12, R-14, R-04
- 근거: MCP Registry는 보안 검사와 평점을 하위 마켓에 넘긴다 [S-112]. Dify는 개인정보 선언을, OpenAI는 Verified 배지를 보여 준다 [S-06][S-74]. 동적 검사 결과와 사용자 평점, 조합별 성능을 함께 보여 주는 마켓은 이번 조사에서 확인 안 됨이다.
- DuckDuck이 채울 것: Listing에 선언한 권한, 실제 Sandbox 검사에서 관찰한 동작, 사용자 Rating을 함께 둔다. 가능하면 "이 Block과 자주 쓰는 조합"의 성능 지표도 보여 준다.

---

## 8. 한계와 확인하지 못한 것

- 출처 69개 중 40개는 "검색 요약"으로만 확인했다. 9장에서 구분했다.
- OpenClaw 보안 문서 본문은 열지 못했다. 연결이 세 번 끊겼다. 해당 내용은 검색 요약에 기댄다 [S-132].
- Copilot Studio의 도구별 승인 토글이 실제로 출시됐는지 확인 안 됨이다 [S-91].
- Flowise, Zapier, Lindy의 prompt 버전 관리는 확인 안 됨이다.
- 마켓의 사용자 평점 기능은 대상별로 따로 찾지 않았다. 6장과 PA-21의 "확인 안 됨"은 이 한계를 뜻한다.
- 어떤 제품도 직접 설치하거나 실행하지 않았다. 지시 문서가 금지했다.

---

## 9. 출처 목록

확인 날짜는 모두 2026-12-11이다.

| ID | 출처 | 확인 방식 |
|---|---|---|
| S-01 | https://github.com/langgenius/dify | 본문 |
| S-02 | https://docs.dify.ai/en/develop-plugin/publishing/standards/third-party-signature-verification | 검색 요약 |
| S-03 | https://docs.dify.ai/en/self-host/use-dify/nodes/human-input | 검색 요약 |
| S-04 | https://www.dify.ai/blog/which-trigger-should-i-use-a-beginner-s-guide-to-starting-dify-workflows | 검색 요약 |
| S-05 | https://docs.dify.ai/en/use-dify/build/version-control | 검색 요약 |
| S-06 | https://docs.dify.ai/en/develop-plugin/publishing/marketplace-listing/release-to-dify-marketplace , https://docs.dify.ai/en/develop-plugin/publishing/standards/privacy-protection-guidelines | 검색 요약 |
| S-07 | https://docs.dify.ai/en/self-host/use-dify/nodes/code , https://github.com/langgenius/dify-sandbox | 검색 요약 |
| S-08 | https://github.com/langgenius/dify/blob/main/LICENSE | 본문 |
| S-10 | https://docs.n8n.io/advanced-ai/human-in-the-loop-tools | 본문 |
| S-11 | https://docs.n8n.io/n8n-community-license/sustainable-use-license , https://docs.n8n.io/n8n-community-license/community-license/license-faq | 검색 요약 |
| S-12 | https://docs.n8n.io/connect/create-nodes/build-your-node/reference/verification-guidelines | 검색 요약 |
| S-13 | https://docs.n8n.io/build/manage-workflows/view-change-history | 검색 요약 |
| S-14 | https://docs.n8n.io/deploy/host-n8n/configure-n8n/security/harden-task-runners/ | 검색 요약 |
| S-15 | https://docs.n8n.io/integrations/builtin/core-nodes/n8n-nodes-langchain.guardrails/ | 검색 요약 |
| S-16 | https://docs.n8n.io/external-secrets , https://docs.n8n.io/hosting/configuration/configuration-examples/encryption-key | 검색 요약 |
| S-17 | https://docs.n8n.io/key-concept-glossary | 본문 |
| S-18 | https://notes.kodekloud.com/docs/n8n-Zero-to-Hero/n8n-Foundational/Foundations-of-n8n/page (2차 출처) | 검색 요약 |
| S-20 | https://flowiseai.com/sunset | 본문 |
| S-21 | https://github.com/FlowiseAI/Flowise | 본문 |
| S-22 | https://docs.flowiseai.com/tutorials/human-in-the-loop , https://docs.flowiseai.com/using-flowise/agentflowv2 | 검색 요약 |
| S-23 | https://newsroom.workday.com/2025-08-14-Workday-Acquires-Flowise,-Bringing-Powerful-AI-Agent-Builder-Capabilities-to-the-Workday-Platform | 검색 요약 |
| S-30 | https://github.com/langflow-ai/langflow | 본문 |
| S-31 | https://www.theregister.com/a/5283535 | 본문 |
| S-32 | https://langflow.org/blog/langflow-1-11 | 본문 |
| S-33 | https://docs.langflow.org/release-notes | 검색 요약 |
| S-40 | https://github.com/langchain-ai/langgraph | 본문 |
| S-41 | https://docs.langchain.com/oss/python/langgraph/interrupts | 검색 요약 |
| S-42 | https://docs.langchain.com/langsmith/manage-prompts | 검색 요약 |
| S-43 | https://docs.langchain.com/langsmith/agent-server , https://docs.langchain.com/langsmith/deployment | 검색 요약 |
| S-50 | https://github.com/crewAIInc/crewAI | 본문 |
| S-51 | https://docs.crewai.com/en/enterprise/guides/automation-triggers | 검색 요약 |
| S-60 | https://github.com/openai/openai-agents-python | 본문 |
| S-61 | https://developers.openai.com/api/docs/guides/agents/guardrails-approvals | 본문 |
| S-62 | https://openai.com/index/the-next-evolution-of-the-agents-sdk/ , https://developers.openai.com/api/docs/guides/agents/sandboxes | 검색 요약 |
| S-70 | https://developers.openai.com/api/docs/guides/agent-builder | 본문 |
| S-71 | https://help.openai.com/en/articles/20001519-custom-gpt-retirement-and-migration-faq | 본문 |
| S-72 | https://openai.com/index/introducing-workspace-agents-in-chatgpt/ | 본문 |
| S-73 | https://help.openai.com/en/articles/20001143-chatgpt-business-workspace-agents | 본문 |
| S-74 | https://help.openai.com/en/articles/20001256-plugins-in-chatgpt-and-codex | 본문 |
| S-80 | https://help.zapier.com/hc/en-us/articles/24393442652557 | 검색 요약 |
| S-81 | https://www.zapier.com/blog/safe-trustworthy-ai-agents | 검색 요약 |
| S-82 | https://help.zapier.com/hc/en-us/articles/38733184458765/ | 검색 요약 |
| S-83 | https://zapier.com/security-compliance | 검색 요약 |
| S-84 | https://help.zapier.com/hc/en-us/articles/24687564925453 | 검색 요약 |
| S-85 | https://help.zapier.com/hc/en-us/articles/35859160812685 | 검색 요약 |
| S-90 | https://learn.microsoft.com/en-us/microsoft-copilot-studio/guidance/autonomous-agents | 본문 |
| S-91 | https://mc.merill.net/message/RM570434 (Microsoft 365 로드맵 항목의 미러) | 본문 |
| S-92 | https://learn.microsoft.com/en-us/microsoft-copilot-studio/admin-data-loss-prevention , https://learn.microsoft.com/en-us/purview/ai-copilot-studio | 검색 요약 |
| S-93 | https://learn.microsoft.com/microsoft-copilot-studio/guidance/alm | 검색 요약 |
| S-94 | https://learn.microsoft.com/microsoft-365/copilot/copilot-agent-store , https://learn.microsoft.com/en-us/microsoft-365/admin/manage/agent-registry | 검색 요약 |
| S-95 | https://www.microsoft.com/en-us/microsoft-copilot/blog/copilot-studio/build-advanced-approvals-in-agent-flows/ | 검색 요약 |
| S-100 | https://docs.cloud.google.com/gemini/enterprise/docs/agent-designer | 본문 |
| S-101 | https://docs.cloud.google.com/gemini/enterprise/docs/agent-designer/schedule-agent | 검색 요약 |
| S-102 | https://cloud.google.com/blog/products/ai-machine-learning/introducing-gemini-enterprise-agent-platform , https://docs.cloud.google.com/gemini-enterprise-agent-platform/release-notes | 검색 요약 |
| S-103 | https://docs.cloud.google.com/gemini-enterprise-agent-platform/govern/gateways/agent-gateway-overview | 검색 요약 |
| S-104 | https://github.com/google/adk-python | 본문 |
| S-105 | https://docs.cloud.google.com/gemini-enterprise-agent-platform/release-notes | 검색 요약 |
| S-110 | https://modelcontextprotocol.io/specification/2026-07-28/changelog | 본문 |
| S-111 | https://modelcontextprotocol.io/specification/2026-07-28/server/tools | 본문 |
| S-112 | https://modelcontextprotocol.io/registry/about | 본문 |
| S-120 | https://agentskills.io/ , https://github.com/agentskills/agentskills | 검색 요약 |
| S-121 | https://claude.com/blog/equipping-agents-for-the-real-world-with-agent-skills | 검색 요약 |
| S-122 | https://code.claude.com/docs/en/plugins/security | 본문 |
| S-130 | https://github.com/openclaw/openclaw | 본문 |
| S-131 | https://unit42.paloaltonetworks.com/openclaw-ai-supply-chain-risk/ | 본문 |
| S-132 | https://docs.openclaw.ai/gateway/security | 검색 요약 (본문 열기 실패) |
| S-133 | https://docs.openclaw.ai/automation/cron-jobs , https://docs.openclaw.ai/automation/cron-vs-heartbeat.md , https://docs.openclaw.ai/faq | 검색 요약 |
| S-140 | https://www.lindy.ai/llms.txt | 본문 |
| S-141 | https://zapier.com/blog/lindy-review/ (2차 출처) | 검색 요약 |
