# T-060 Phase 4 상세 모듈 설계 병렬 작성

- 상태: done
- 단계: Phase 4 (상세 모듈 설계)
- 지시자: orchestrator
- 담당: Phase 4 병렬 작업자 묶음 (M-01~M-03, M-04~M-06, M-07~M-09 + 본 기록 담당)
- 지시일: 2026-12-14
- 선행 작업: T-058 (Phase 3 다시 검사 및 닫음), `decisions.md` OD-163~OD-172

## 1. 지시

### 목표

Phase 3 아키텍처(`architecture.md`, `data-model.md`, `physical-schema.md`, `data-protection.md`, `dependency-policy.md`, `ADR-001`~`ADR-049`)와 재검토 결정(`OD-163`~`OD-172`)을 Phase 5 구현에 바로 투입할 수 있는 상세 모듈 설계 문서 9종(`M-01`~`M-09`)과 총괄 색인(`docs/40-modules/README.md`)으로 구체화한다. 이 중 본 트랙은 `M-07`(샌드박스·단일 Egress·외부 연결·Model 연결 층), `M-08`(Plugin 규격/SDK·마켓플레이스·자동 검증·설치/동의/회수), `M-09`(웹 앱 SPA·알림 전달·대화 기록·지식/색인·기억)과 Phase 4 실행 작업 기록(`T-060`)을 작성한다.

### 입력 (반드시 읽을 문서)

- `docs/00-governance/decisions.md` (OD-13~OD-15, OD-21, OD-28, OD-44, OD-47, OD-52, OD-57~OD-72, OD-84, OD-85, OD-90, OD-94, OD-96, OD-105~OD-112, OD-121~OD-157, OD-160~OD-172)
- `docs/00-governance/task-protocol.md`
- `docs/30-architecture/architecture.md` (CP-01, CP-08, CP-09, CP-25, CP-26, CP-28~CP-35)
- `docs/30-architecture/physical-schema.md`, `data-model.md`, `data-protection.md`, `dependency-policy.md`
- `docs/10-planning/design-tokens.md`, `docs/10-planning/ux-concept.md`
- `docs/30-architecture/adr/ADR-004-isolation-runtime.md`
- `docs/30-architecture/adr/ADR-005-plugin-execution.md`
- `docs/30-architecture/adr/ADR-006-model-provider-layer.md`
- `docs/30-architecture/adr/ADR-008-web-api-realtime.md`
- `docs/30-architecture/adr/ADR-011-notification-delivery.md`
- `docs/30-architecture/adr/ADR-013-apache-directories.md`
- `docs/30-architecture/adr/ADR-014-single-egress.md`
- `docs/30-architecture/adr/ADR-037-search-index-protection.md`

### 산출물 (이 경로 밖에는 쓰지 않는다)

본 트랙(M-07~M-09 + T-060) 허용 쓰기 경로:
1. `docs/40-modules/M-07-sandbox-egress-models.md`
2. `docs/40-modules/M-08-plugins-marketplace.md`
3. `docs/40-modules/M-09-web-notify-knowledge.md`
4. `docs/tasks/T-060-phase4-module-designs.md`

(병렬 트랙 산출물: `docs/40-modules/README.md`, `M-01-foundation-dal.md`, `M-02-keys-identity-secrets.md`, `M-03-core-platform-audit-retention.md`, `M-04-assembly-brain-revision.md`, `M-05-run-engine-approval.md`, `M-06-guard-engine.md`)

### 반드시 할 것 (MUST)

1. 한국어 `~한다` 체로 작성하고 em-dash(`U+2014`)와 en-dash(`U+2013`)를 사용하지 않는다.
2. 각 모듈에 구체적인 Go/TypeScript 패키지 트리, 정확한 인터페이스와 구조체 시그니처, 실패 계약(fail-closed), 소유 PostgreSQL 테이블과 역할 권한, `SR`/`QA`/`DP` 추적표, 자동화 검증 시험 계획을 포함한다.
3. `M-07`에 `CP-25`(3단 격리 드라이버 `OD-166`, `F-502` `E-83`, `F-520` 안전 웹 읽기 및 차단 탐지 `OD-126`, `F-530` 파일 검사, 일회용 작업 공간 및 `F-552` 정리, `QA-09`), `CP-26`(단일 출구 `ADR-014`, 4중 허용 목록 교집합, 6종 SSRF·DNS 리바인딩 방지 다이얼러 `QA-11`, 대리 Secret 주입 `SR-48`/`QA-12`, 6개 CP 위임 입구, 웹훅 HMAC 검증기), `CP-08`(`delegated_auth`/`api_key` 범위 선택 `OD-28`, 연결 해제 연쇄 `OD-52`/`OD-71`), `CP-09`(Ed25519 GP-3 증표·정준 해시 검증 `ADR-006`, `D-85` `DP-27`, OpenAI/Anthropic/LocalMock 어댑터, 2회 재시도 및 GP-3 재검증 장애 전환 `QA-15`)를 빠짐없이 담는다.
4. `M-08`에 `CP-31`(Apache-2.0 `spec/`·`sdk/`·`clients/`, `duckduck.plugin.v1.schema.json`, `github.com/0xmhha/duckduck/sdk`, MCP stdio 래퍼, OpenAPI 3.1, 핵심 import 0건 `ADR-013`), `CP-29`(Ed25519 공식 정적 카탈로그 및 커스텀 마켓 `Plugin@Market`, 단조 판 번호 롤백 방지·만료·SHA-256 `QA-14`, 로컬 평가 `F-670`/`F-671`, 내장 기본 플랫폼 Block 5종 `OD-140`/`OD-142`/`OD-145`), `CP-30`(정적 검사 `F-623`+`OD-94`+`OD-153`, `GP-9` 글 검사 `F-624`, 동적 샌드박스 검사 `F-625`, 검증 리포트 `F-627`, 커스텀 마켓 고위험 거부 `OD-132`), `CP-28`(workspace 설치, 에이전트별 동의, 권한 증가 재동의 `OD-14`, 다이제스트 회수 및 `deprecated`/`suspended`/`revoked` 전파 `QA-13`/`OD-60`)를 빠짐없이 담는다.
5. `M-09`에 `CP-01`(React 19 + TypeScript SPA `web/`, Vite + npm `OD-165`, `design-tokens.md` 기반 `#EE6600`/`#1A1613` CSS 변수 및 Light/Dark/System WCAG 2.2 AA, 10개 화면 `UX-S-01`~`UX-S-10` 및 복원 보안 센터 `OD-164`, 레고 블록 조립+키보드/버튼 Priority 조작, Brain 양식+글+Diff+바로 적용, 대화+SSE `"이렇게 했어요"`+안전 Markdown `TH-04`/`TH-12`, Web Audio API `"duck duck"` 0.7초 합성기), `CP-32`(`F-710` 단일 중요도 표, 10분 중복 억제·빈도 제한, 방해 금지, SSE+Web Push 슬롯), `CP-33`(`D-07` 1년 보존·30일 `D-C3` 자리표시자 치환), `CP-34`(`D-12`/`D-13` `external` 고정 `OD-68`, 24시간 임시 첨부 `OD-96`, 즉시 물리 삭제 `QA-18`, `VectorIndex` 암호화 앱 내 코사인+어휘 검색 `OD-169`), `CP-35`(`D-11` 자동 쓰기 `OD-134`, 출처·등급별 30일/180일 만료 `OD-67`, `"잊어줘"` `F-913`, 제3자 PII `F-914`)를 빠짐없이 담는다.

### 하지 말 것 (MUST NOT)

1. 지정된 4개 파일 외의 저장소 파일을 수정하지 않는다.
2. 패키지 설치, 컨테이너 실행, 외부 코드 실행을 수행하지 않는다.
3. 실제 비밀값이나 내부 개인 정보를 작성하지 않는다.

### 해도 되는 것 (MAY)

1. 저장소 파일 읽기(`read_file`, `grep`, `wc`, `ls`)로 Phase 3 테이블·권한·병렬 모듈 경로와 정합성을 대조한다(`OD-17`).

### 완료 기준

1. 지정된 4개 파일이 모두 생성되고 em-dash 0건, 한국어 `~한다` 체 준수, Phase 3 스키마·권한·`README.md` 패키지 경로와 100% 일치한다.
2. 37개 구성 요소(`CP-01`~`CP-37`)가 병렬 산출물 `M-01`~`M-09` 전체에 중복·누락 없이 배정되었음을 확인한다.

---

## 2. 처리 기록 (작업자 작성)

### 수행한 일

1. 입력 문서 정독: `decisions.md`(OD-01~OD-172), `architecture.md`(CP-01~CP-37, QA-01~QA-22, SR/TH 추적표), `task-protocol.md`, `design-tokens.md`, `ux-concept.md`, `ADR-004`, `ADR-005`, `ADR-006`, `ADR-008`, `ADR-011`, `ADR-013`, `ADR-014`, `ADR-037`을 읽었다.
2. 스키마·경계 정밀 대조: `physical-schema.md`(E-13, E-21~E-23, E-77~E-97, E-99~E-110, E-114, E-118 및 10장 권한 표), `dependency-policy.md`(7.3~7.5절), `data-protection.md`(DP-01~DP-31), `F-500`~`F-900` 핵심 feature 표를 조회해 테이블명·컬럼·PG 역할 권한을 1:1 대조했다.
3. `M-07-sandbox-egress-models.md`, `M-08-plugins-marketplace.md`, `M-09-web-notify-knowledge.md` 초안을 작성했다.
4. 병렬 트랙이 생성한 `docs/40-modules/README.md`와 `M-05-run-engine-approval.md`를 확인해 Go 패키지 경로(`internal/roles/<role>/internal/...`, `internal/contracts/...`, `internal/lib/ids`, `internal/lib/outboxappend`)와 스파이크 기준(`SP-02`, `SP-08`)을 전면 동기화했다.
5. `wc -l`과 정규식 검사로 줄 수와 em-dash/en-dash 0건을 검증했다.
6. 본 작업 기록 `docs/tasks/T-060-phase4-module-designs.md`를 작성하고 최종 검수를 마쳤다.

### 산출물 목록

#### 본 트랙 작성 산출물 (4건)

| 파일 | 담당 구성 요소 | 줄 수 | 비고 |
|---|---|---|---|
| `docs/40-modules/M-07-sandbox-egress-models.md` | `CP-25`, `CP-26`, `CP-08`, `CP-09` | 792 | 3단 격리 드라이버, 6종 SSRF, 대리 Secret, GP-3/D-85 Model 층 |
| `docs/40-modules/M-08-plugins-marketplace.md` | `CP-31`, `CP-29`, `CP-30`, `CP-28` | 581 | Apache-2.0 `spec/sdk/clients`, Ed25519 카탈로그, 3단계 검증, 회수 전파 |
| `docs/40-modules/M-09-web-notify-knowledge.md` | `CP-01`, `CP-32`, `CP-33`, `CP-34`, `CP-35` | 672 | React 19 SPA 10화면, `"duck duck"` Web Audio, 알림·대화·암호화 색인·기억 |
| `docs/tasks/T-060-phase4-module-designs.md` | Phase 4 실행 기록 | 본 파일 | 작업 절차서(`task-protocol.md`) 규격 준수 |

#### 병렬 Phase 4 전체 산출물 현황 확인 (`사실`: `ls` / `wc -l` 확인)

| 파일 | 줄 수 | 상태 |
|---|---|---|
| `docs/40-modules/README.md` | 203 | 완료 |
| `docs/40-modules/M-01-foundation-dal.md` | 597 | 완료 |
| `docs/40-modules/M-02-keys-identity-secrets.md` | 432 | 완료 |
| `docs/40-modules/M-03-core-platform-audit-retention.md` | 450 | 완료 |
| `docs/40-modules/M-04-assembly-brain-revision.md` | 766 | 완료 |
| `docs/40-modules/M-05-run-engine-approval.md` | 695 | 완료 (`CP-20`, `CP-21`, `CP-22`, `CP-27`, `CP-36`) |
| `docs/40-modules/M-06-guard-engine.md` | 409 | 완료 |
| `docs/40-modules/M-07-sandbox-egress-models.md` | 792 | 완료 (본 트랙) |
| `docs/40-modules/M-08-plugins-marketplace.md` | 581 | 완료 (본 트랙) |
| `docs/40-modules/M-09-web-notify-knowledge.md` | 672 | 완료 (본 트랙) |

### 판단과 근거

1. **패키지 경로를 `docs/40-modules/README.md` 2장 레이아웃에 통일했다.**
   - 근거: `사실`. `docs/40-modules/README.md` 46~165줄이 `internal/roles/<role>/internal/...`, `internal/contracts/...`, `internal/lib/ids`, `internal/lib/outboxappend`를 저장소 표준 레이아웃으로 확정했다. `M-07`~`M-09`의 모든 디렉터리 트리 및 `package` 선언을 이에 맞춰 Phase 5 구현 시 패키지 경로 충돌을 제거했다.
2. **`sandbox.installation_isolation_state`(`E-83`) CHECK 제약에 `container_runc_dev`와 `dev_opt_in_runc`를 반영하도록 명시했다.**
   - 근거: `사실 기반 의견`. `physical-schema.md` 3106~3107줄은 Phase 3 기준 2값(`isolated`, `no_isolation`)만 허용했으나 `OD-166`이 macOS/Rancher 개발용 명시 opt-in 3단 드라이버(`container_runc_dev`)를 도입했다. Phase 5 SQL 마이그레이션에서 3단 값으로 정합한다.
3. **`CP-09`의 결정적 로컬 목 어댑터(`local_mock`)에도 GP-3 증표, 정준 해시, `D-85` 검사를 면제하지 않도록 설계했다.**
   - 근거: `사실 기반 의견`. `ADR-006` 결정 3과 `QA-02`/`QA-20`은 모델 호출 경로의 가드 우회를 구조적으로 금지한다. 개발·시험용 `local_mock`에 우회 분기를 두면 핵심 보안 게이트 회귀를 놓치게 되므로 동일한 4중 사전 검증을 강제한다.
4. **`CP-01` `"duck duck"` 알림음을 외부 오디오 파일 대신 Web Audio API 합성기(약 0.7초)로 설계했다.**
   - 근거: `사실 기반 의견`. `design-tokens.md` 10장(약 0.7초, <3초 WCAG 2.2 1.4.2)과 `OD-15`/`OD-44`/`OD-155` 및 외부 자산 무로딩 원칙(`SR-19`)을 동시에 충족하며 라이선스·배포 부담이 없다.
5. **`CP-30`의 `OD-153` 워크스페이스 사칭 검사는 `CP-28`이 이름 문자열 슬라이스만 값으로 넘기는 구조로 설계했다.**
   - 근거: `사실`. `dependency-policy.md` 7.5절 3번은 `CP-29`/`CP-30`이 workspace 범위 저장 코드를 import하는 것을 금지한다. 순수 함수 인자 전달로 두 규칙(`OD-153`과 7.5절)을 모두 지킨다.

### 지시와 다르게 한 것, 못 한 것

- 지시와 다르게 한 것: 없다. 지정된 4개 파일만 작성·수정했다.
- 못 한 것: Phase 4 문서 설계 단계이므로 실제 `go test`, `npm test`, Docker/gVisor 실행 검증(`SP-01`~`SP-08`)은 Phase 5~6에서 수행한다.

### 다른 작업에 넘기는 질문과 제안

1. **`docs/40-modules/README.md` 파일명 링크 및 CP 배정 표 동기화 제안**:
   - `docs/40-modules/README.md` 1장 표의 링크 5건(`M-04-assembly-brain-eval.md`, `M-05-run-engine-triggers-approvals.md`, `M-06-guard-dlp-policy.md`, `M-07-sandbox-egress-model-connections.md`, `M-08-plugins-marketplace-sdk.md`, `M-09-knowledge-memory-notifications-web.md`)이 실제 생성된 파일명(`M-04-assembly-brain-revision.md`, `M-05-run-engine-approval.md`, `M-06-guard-engine.md`, `M-07-sandbox-egress-models.md`, `M-08-plugins-marketplace.md`, `M-09-web-notify-knowledge.md`)과 다르다.
   - 또한 `CP-27`과 `CP-36`은 실제 `M-05-run-engine-approval.md`에 상세 설계되어 있으므로(`사실`: `M-05` 4줄, 445줄, 530줄), orchestrator가 `docs/40-modules/README.md` 1장 표의 파일 링크와 `CP-27`/`CP-36` 배정 행을 실제 파일에 맞춰 동기화할 것을 제안한다.
2. **Phase 5 마이그레이션 동기화 항목**:
   - `migrations/main/0001_init.sql` 작성 시 `M-07`의 `E-83` 3단 상태(`container_runc_dev`)와 `OD-168` 4대 스키마 보정(`ops.realtime_event` 잠금, `E-46`/`E-49` 평문 FK, `event_kind` `snake_case` CHECK, `audit.audit_event` 단일 표 `UNIQUE`)을 함께 반영해야 한다.

---

## 3. 검수 (orchestrator 작성)

- 검수 대기.
