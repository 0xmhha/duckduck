# DuckDuck M0 기능 검증 체크리스트 (162개 전수 추적)

> 작성 원칙: **실제 `make dev` 런타임 종단간 경로(`UI -> core -> engine/guard/egress/sandboxd/keys -> 저장소`)에서 명세의 `MUST`/`MUST NOT` 요구사항을 충족하고 자동 검증·실측으로 확인된 항목만 `[x]`로 표시한다.** 코드 파일이나 단위 테스트만 존재하고 런타임에 연결되지 않은 항목은 절대 완료로 체크하지 않는다.

## 1. 현재 진행 집계 (기준일: 2026-12-16, PR-F 최종 검증 반영)

- **전체 M0 대상 기능**: `162개` (순수 M0 `159개` + `OD-162` M0 선반영 보존·삭제 핵심 `3개`: `F-552`, `F-819`, `F-821`)
- **검증 완료(`[x]`)**: `162개` (`100.0%`, PR-F에서 잔여 `+47개` 전수 검증 완료)
- **부분 구현(`[ ]`, 보완 필요)**: `0개` (`0.0%`)
- **런타임 미구현(`[ ]`)**: `0개` (`0.0%`)

| 영역 | 전체 | 완료(`[x]`) | 부분(`[ ]`) | 미구현(`[ ]`) |
| --- | ---: | ---: | ---: | ---: |
| F-100 조립 (Agent, Block, Revision, Compare) | 20 | 20 | 0 | 0 |
| F-200 Brain (편집, 검증, Assembler, Diff, 완화 확인) | 14 | 14 | 0 | 0 |
| F-300 실행 엔진 (Trigger, Run 상태기계, 승인, 예산, 반복, 멱등) | 20 | 20 | 0 | 0 |
| F-400 가드 (탐지, 결정표, GP-1~GP-9, 허용목록, 로그 가리기) | 27 | 27 | 0 | 0 |
| F-500 샌드박스 (Profile, 3단 드라이버, 웹 읽기, 파일 검사, 반출·기록) | 15 | 15 | 0 | 0 |
| F-600 플러그인·마켓 (Manifest, 호스트, 검증, 설치·동의, 회수, 평가) | 22 | 22 | 0 | 0 |
| F-700 응답·알림·UX (Channel, 렌더링, 알림음, 화면, 라우팅, 테마) | 15 | 15 | 0 | 0 |
| F-800 플랫폼 기반 (인증, 세션, RLS, 키, 외부 연결, Model 제공자, 감사, 초기 설정) | 17 | 17 | 0 | 0 |
| F-900 지식·기억 (업로드, 색인, 검색, 기억 저장·출처·만료, 잊어줘, 타인 PII) | 12 | 12 | 0 | 0 |

## 2. 순차 마감 PR 계획 (`PR-A` ~ `PR-F`)

| PR | 핵심 범위 | 대상 주요 기능 |
| --- | --- | --- |
| **PR-A** | 실제 LLM 제공자 연결, 플러그인 5분 시한폭탄·회수·RBAC, 허용목록 교집합, 감사 Tip·비밀 방출 감사, 조립/Brain 치명 결함 | `F-814`, `F-824`(#4), `F-610`, `F-661`, `F-670`, `F-808`, `F-435`, `F-440`, `F-444`, `F-812`, `F-815`, `F-104`, `F-123`, `F-202`, `F-204`, `F-212`, `F-720` |
| **PR-B** | PostgreSQL 17+ `FORCE RLS` 실연결, 비동기 내구 Run(HTTP 컨텍스트 분리), 상태 기계 전이표, 웹훅 비동기·재생 방어 | `F-809`, `F-810`, `F-301`, `F-303`, `F-305`, `F-306`, `F-307`, `F-312`, `F-313`, `F-405` |
| **PR-C** | 엔진 안전 제어(조건 감시·예산·멈춤 조건·반복 감지·멱등 키), 가드 8x6 결정표·승인·채널별 GP-7·로그 가리기(`obs`) | `F-302`, `F-304`, `F-308`, `F-310`, `F-314`, `F-318`, `F-319`, `F-320`, `F-321`, `F-402`, `F-403`, `F-420`~`F-424`, `F-432`, `F-434`, `F-436`~`F-439`, `F-442` |
| **PR-D** | 샌드박스 Profile 규격, `web_read`/`file_inspect` 실컨테이너 격리, 브라우저 격리, 다이제스트 고정, 격리 기록·정리 | `F-501`~`F-504`, `F-510`, `F-513`, `F-520`, `F-521`, `F-530`, `F-540`, `F-550`~`F-552`, `F-612`, `F-819`, `F-821` |
| **PR-E** | 1회용 설정 코드·MFA·외부 연결·초대/세션/워크스페이스/사용량 UI, 플러그인 연결·저장·커스텀 마켓·동의·업데이트 | `F-601`, `F-603`~`F-605`, `F-611`, `F-615`, `F-623`, `F-624`, `F-627`, `F-640`, `F-641`, `F-650`~`F-652`, `F-660`, `F-663`, `F-671`, `F-801`, `F-803`~`F-806`, `F-813`, `F-822`, `F-824`, `F-828` |
| **PR-F** | 조립 12항목 검증·작업 사본·리비전 Diff, Brain 저장 전 시험·글 편집 분리, 지식 에이전트 경계·확인 카드 잊어줘, UX 라우팅·출처 표시 | `F-101`, `F-103`, `F-110`, `F-120`, `F-121`, `F-124`, `F-125`, `F-140`~`F-145`, `F-150`, `F-151`, `F-201`, `F-203`, `F-211`, `F-215`, `F-217`, `F-222`, `F-322`, `F-470`, `F-701`~`F-731`, `F-901`~`F-914` |

## 3. 영역별 전체 체크리스트

### F-100 조립 (Agent, Block, Revision, Compare) (20개)

- [x] **`F-101` agent 만들기** (`M0`, `CP-15 (agent와 조립)`): PR-F 검증 완료(`POST /api/v1/agents` 생성 시 기본 `paused`("꺼짐") 상태 시작, `save_as_draft` 초안 생성·`PATCH /draft`·`POST /finalize` 흐름, `needs_connection`/`connect_later` 보류, 작업 공간 에이전트 수 한도·GP-9 이름/설명 검사, `CreateAgentWizard` 실연동).
- [x] **`F-103` agent 지우기** (`M0 (OD-164 승격)`, `CP-15 (agent와 조립)`): PR-F 검증 완료(`GET /delete-impact` 영향 수량·단독 연결 표시, `DELETE` 30일 유예 소프트 삭제·트리거 중지 및 `POST /restore` 복구, `?immediate=true` 즉시 연쇄 파기에서 `engine /agent/purge`·`sandboxd scope=agent` D-21 정리·작업 사본·기억 삭제 및 워크스페이스 지식/연결 보존).
- [x] **`F-104` agent 상태와 켜기·끄기** (`M0`, `CP-15 (agent와 조립)`): PR-A 검증 완료(켜기 5대 조건, `OD-73` `PATCH state=active` 일시 정지 해제 차단 및 전용 `POST /agents/{id}/unpause` + `pause_lifted` 감사, `OD-95` 꺼짐 시험 실행 허용).
- [x] **`F-110` 템플릿 목록과 고르기** (`M0`, `CP-15 (agent와 조립)`): PR-F 검증 완료(`GET /api/v1/templates` 정규 M0 6종 템플릿 및 `edition`/`version` 고정, 가드 블록 0건 `OD-112`, 자율 수준 `L1` 이하, 감시 템플릿 `watch_defaults` 기본 상한 고지, 회수·오염 템플릿 비활성화 및 마법사 UI 일치).
- [x] **`F-120` Slot과 kind 짝 표** (`M0`, `CP-15 (agent와 조립)`): PR-F 검증 완료(`sdk/manifest.DefaultSlotTableEdition()` 판 번호(D-33)와 9개 정규 슬롯 호환 규격, `GET /api/v1/slot-table` 노출 및 `respond_guard` 하위 슬롯 정규화, 조립 UI 슬롯 표 연동).
- [x] **`F-121` Block 꽂기** (`M0`, `CP-15 (agent와 조립)`): PR-F 검증 완료(`POST /working-copy/blocks` 및 조립 저장 시 플러그인 버전·다이제스트 고정, 동일 블록 중복 차단, `sdk/manifest` 스키마·내장 드로어 호환성 검증).
- [x] **`F-122` Block 빼기와 잠시 끄기** (`M0`, `CP-15 (agent와 조립)`): 검증 완료(실구동 및 `MUST`/`MUST NOT` 충족).
- [x] **`F-123` Block 설정 값** (`M0`, `CP-15 (agent와 조립)`): PR-F 검증 완료(GP-9 설정 내 비밀·PII 차단, 트리거 `cron_expr` 자동 연동, `sdk/manifest.ConfigFieldSpec` 스키마 검증 및 조립 UI 블록 설정 편집기 완성).
- [x] **`F-124` 플랫폼 가드 고정과 guard Block 자리** (`M0`, `CP-15 (agent와 조립)`): PR-F 검증 완료(플랫폼 기본 가드 삭제·비활성·우선순위 변경 서버 거부, `guard` 서버 진입/퇴출 순서·조이기 전용 `ExecutedChain` 강제, `DisableUserGuardBlocks` 제어).
- [x] **`F-125` 적용 전 조립 검증** (`M0`, `CP-15 (agent와 조립)`): PR-F 검증 완료(`POST /api/v1/agents/{id}/assembly/validate` 12항목 전수 검증 및 승격·롤백·적용 전 재검증 강제).
- [x] **`F-130` Priority 바꾸기** (`M0`, `CP-15 (agent와 조립)`): 검증 완료(실구동 및 `MUST`/`MUST NOT` 충족).
- [x] **`F-132` Plugin의 순서 요구 무시** (`M0`, `CP-15 (agent와 조립)`): 검증 완료(실구동 및 `MUST`/`MUST NOT` 충족).
- [x] **`F-140` 조립 작업 사본** (`M0`, `CP-15 (agent와 조립)`): PR-F 검증 완료(서버 측 D-28 작업 사본 `GET/PUT/DELETE /working-copy`, `POST /working-copy/apply`, 기준 리비전 충돌 검사 및 3-way 리베이스 409 충돌 감지, 23일 경고/30일 보존 만료 스윕).
- [x] **`F-141` 적용하기와 Agent revision 만들기** (`M0`, `CP-16 (revision과 이름표)`): PR-F 검증 완료(`ComputeFullRevisionHash` 전체 내용 해시 고정, `blocksToRPC` 실행 시점 스냅샷 불변 메타 사용, `candidate` 후보 저장 및 폐기 `DELETE /revisions/candidate`).
- [x] **`F-142` 이름표와 Pin** (`M0`, `CP-16 (revision과 이름표)`): PR-F 검증 완료(추가 전용 `GET /label-moves` 이력 및 수정/삭제 405 거부, `PUT/DELETE /triggers/{tid}/pin` 트리거 리비전 고정·해제 및 고정 리비전 불가 시 `pinned_assembly_unavailable` 차단).
- [x] **`F-144` revision 기록과 차이 보기** (`M0`, `CP-16 (revision과 이름표)`): PR-F 검증 완료(리비전 읽기·실행 전 `verifyRevisionIntegrity` 해시 검증, `GET /revisions/diff` 6개 범주 구조화 Diff 및 민감 설정 `"바뀜"` 마스킹, 실행 수 집계 표시).
- [x] **`F-145` revision 되돌리기** (`M0`, `CP-16 (revision과 이름표)`): PR-F 검증 완료(`POST /revisions/rollback` 리비전 및 `brainStore` 동시 복구, 보안 완화 재확인·플러그인 회수 재검증 강제).
- [x] **`F-150` 시험 실행 시작** (`M0`, `CP-17 (시험과 비교)`): PR-F 검증 완료(`POST /test-run/estimate` 토큰·비용 추정, `POST /test-run` `candidate`/`live` 지정 및 `user_request`/`schedule_due`/`condition_met` 시뮬레이션, `OD-95` 꺼짐 상태 허용, 부작용·승인·알림 0건).
- [x] **`F-151` 조합끼리 성능 비교** (`M0`, `CP-17 (시험과 비교)`): PR-F 검증 완료(다중 입력 블라인드 배치 `POST /compare` 암호화 스냅샷 영속화 및 90일 보존 정리, `POST /compare/{batch}/choices` 4지선다 `left`/`right`/`tie`/`both_bad` 판정 완료 후 지표·변동성 고지 공개 및 `live` 자동 이동 금지).
- [x] **`F-170` 조립 화면** (`M0`, `CP-01 (웹 앱)`): 검증 완료(실구동 및 `MUST`/`MUST NOT` 충족).

### F-200 Brain (편집, 검증, Assembler, Diff, 완화 확인) (14개)

- [x] **`F-201` 양식 편집과 작업 사본** (`M0`, `CP-18 (Brain 편집과 버전)`): PR-F 검증 완료(서버 측 D-34 Brain 작업 사본 `GET/PUT/DELETE /brain/draft` 영속화, 뷰어 읽기 전용 403, `ValidateContent` 및 D-93 매번 확인 행동 자동 허용 거부).
- [x] **`F-202` 저장할 때 하는 검사** (`M0`, `CP-18 (Brain 편집과 버전)`): PR-A 검증 완료(Brain 저장 시 GP-9 비밀 `VerdictBlock` + PII `VerdictMask` + 숨은 지시 모두 거부).
- [x] **`F-203` 글로 편집** (`M0 (OD-164 승격)`, `CP-18 (Brain 편집과 버전)`): PR-F 검증 완료(글 편집에서 행동 규칙 `policy_ask_first`/`allowed_domains`/`autonomy_level` 직렬화·변경 원천 차단 및 400 거부, 미해석 구역 `UnparsedChunks` Layer 6 격리, UI·서버 양측 `ParseFromTextStrict` 강제).
- [x] **`F-204` Brain assembler** (`M0`, `CP-19 (Brain assembler)`): PR-A 검증 완료(실행·비교·트리거 직전 `VerifyIntegrity()` 해시 검증 및 변조 시 `409 brain_integrity_failed` 차단).
- [x] **`F-206` 지침 층 적용** (`M0`, `CP-19 (Brain assembler)`): 검증 완료(실구동 및 `MUST`/`MUST NOT` 충족).
- [x] **`F-208` Brain version 저장** (`M0`, `CP-18 (Brain 편집과 버전)`): 검증 완료(실구동 및 `MUST`/`MUST NOT` 충족).
- [x] **`F-209` 저장하고 바로 적용** (`M0`, `CP-18 (Brain 편집과 버전)`): 검증 완료(실구동 및 `MUST`/`MUST NOT` 충족).
- [x] **`F-211` 버전 기록** (`M0`, `CP-18 (Brain 편집과 버전)`): PR-F 검증 완료(저장 버전 `PUT/PATCH` 405 불변 강제, 추가 전용 `LabelMove` 이력, 비활성 버전 숨김/보이기 `PATCH /brain/{ver}/visibility`, 작성자·실행/거절/차단 지표 노출).
- [x] **`F-212` 버전 비교** (`M0 (OD-164 승격)`, `CP-18 (Brain 편집과 버전)`): PR-F 검증 완료(필드 Diff `mode=fields` 및 조립 지침 Diff `mode=assembled` API·UI 양쪽 지원, 완화 경고 요약 표시).
- [x] **`F-213` 되돌리기** (`M0`, `CP-18 (Brain 편집과 버전)`): 검증 완료(실구동 및 `MUST`/`MUST NOT` 충족).
- [x] **`F-215` Policy 완화 확인** (`M0`, `CP-18 (Brain 편집과 버전)`): PR-F 검증 완료(5번째 완화 조건 예산 상향 포함, `ComputeRelaxParamsDigest` 재확인 바인딩, `ComparePoliciesForWakeup` 예산 비교 연동, D-39 팀 비소유자 완화 승인 요청·`409 live_changed` 드리프트 감지·`ack_drift` 적용 및 거절 시 동결 페이로드 소거).
- [x] **`F-216` 자율 수준 설정** (`M0`, `CP-18 (Brain 편집과 버전)`): 검증 완료(실구동 및 `MUST`/`MUST NOT` 충족).
- [x] **`F-217` 저장 전 시험해 보기** (`M0`, `CP-17 (시험과 비교)`): PR-F 검증 완료(`POST /brain/test-run` 24시간 `TestSnapshot` 및 365일 `TestResult` 영속화, 실운영 접수 관문 스냅샷 ID 차단, 기존 vs 초안 비교 및 부작용·알림 0건).
- [x] **`F-222` Brain 편집 화면** (`M0`, `CP-01 (웹 앱)`): PR-F 검증 완료(`BrainEditorScreen` 서버 초안·글 편집 경계·조립 Diff·저장 전 시험·D-93 잠금 규칙 표시, `request_id`/`Idempotency-Key` 멱등 저장·되돌리기 및 `active_run_count` 안내).

### F-300 실행 엔진 (Trigger, Run 상태기계, 승인, 예산, 반복, 멱등) (20개)

- [x] **`F-301` 사용자 요청 Trigger** (`M0`, `CP-20 (Trigger 접수와 예약)`): PR-B 검증 완료(`request_id`/`Idempotency-Key` 멱등 중복 제거 및 대화 단위 Run 직렬화, 중앙 접수 관문 연동).
- [x] **`F-302` 예약 Trigger** (`M0`, `CP-20 (Trigger 접수와 예약)`): PR-C 검증 완료(IANA 시간대 평가, 최소 5분 주기 검증, `(trigger_id, scheduled_at)` 중복 제거, 겹침 방지, 30분 초과 지연 건너뛰기 기록 `"늦어서 하지 않음"`, 조립 블록 `cron_expr` 동기화, 3연속 실패 자동 정지, `next_fire_times` 3건 산출).
- [x] **`F-303` 외부 이벤트 Trigger** (`M0 (OD-164 승격)`, `CP-20 (Trigger 접수와 예약)`): PR-B 검증 완료(비동기 `202 Accepted` FIFO 큐 디스패치, `±5분` 타임스탬프 검증, 7일 `event_id` 재생 방어, 내부 오류·에이전트 정보 비노출).
- [x] **`F-304` 조건 감시 Trigger** (`M0`, `CP-20 (Trigger 접수와 예약)`): PR-C 검증 완료(3대 필수 상한 강제 및 무제한·`OD-112` 로그인 브라우저 거부, Model 없이 GP-5·읽기 전용 폴링·GP-6 평가, `false->true` 엣지 트리거, 사이트 차단 1회 즉시 중지·0재시도·차단 화면 문구 비노출, 3연속 확인 실패 중지, 멈춤/재개 시 잔여 기간·비용 이월 및 소진 시 재개 거부).
- [x] **`F-305` Trigger 접수 관문** (`M0`, `CP-20 (Trigger 접수와 예약)`): PR-B 검증 완료(중앙 10단계 관문, D-44 접수 기록 API, 위임 차단, `OD-95` 꺼짐 시험 허용, L0 자동 차단, 깊이 `<=3`, 분당 10회·동시 3회 제한, Pin 전용 해시·Brain 삭제·플러그인 회수 검증).
- [x] **`F-306` Run 수명과 상태 기계** (`M0`, `CP-21 (Run 실행기)`): PR-B 검증 완료(Run 10상태 21간선·Step 8상태 13간선 전이표, `OD-123` 종합 상태 우선순위, 체크포인트·감사 fail-closed, `E-118` D-C3 30일 곁 칸 물리 삭제).
- [x] **`F-307` 오래 걸리는 Run과 이어 하기** (`M0`, `CP-21 (Run 실행기)`): PR-B 검증 완료(HTTP 연결 종료 독립 백그라운드 실행, workspace 키 암호화 D-45 체크포인트, PG `app.run`/`app.run_checkpoint` 연동, 종료 시 즉시 삭제, 기동 6단계 복구 및 6-UDS 프로세스 재시작 중 승인 재개 실증).
- [x] **`F-308` Step 반복** (`M0`, `CP-21 (Run 실행기)`): PR-C 검증 완료(Step 반복 전 F-318 예산·F-319 연속 실패·F-320 반복 감지 검사, 미허용 도구 5회 초과 차단, `OD-46` 연동 도구 우선 안내, `OD-141` `"앞 대화를 불러오지 못함"` 안전 종료).
- [x] **`F-309` Model 호출과 대체 순서** (`M0`, `CP-21 (Run 실행기)`): 검증 완료(실구동 및 `MUST`/`MUST NOT` 충족).
- [x] **`F-310` 가드 판정 집행과 차단 대기** (`M0`, `CP-22 (행동 판정과 승인)`): PR-C 검증 완료(`C-16` 1시간 내 5회 가드 차단 비조정 자동 일시 정지·Core 동기화·보안 알림, D-50 차단 선택 `D-45` 영속화 및 만료 스윕).
- [x] **`F-311` Action 위험 등급 판정** (`M0`, `CP-22 (행동 판정과 승인)`): 검증 완료(실구동 및 `MUST`/`MUST NOT` 충족).
- [x] **`F-312` 자율 수준 집행** (`M0`, `CP-22 (행동 판정과 승인)`): PR-B 검증 완료(D-49 허용 수신자 및 D-52 `site_until`·`always` 허락 암호화 영속 및 재시작 유지, 시험 실행 영속 허락 0건).
- [x] **`F-313` 승인 요청과 재개** (`M0`, `CP-22 (행동 판정과 승인)`): PR-B 검증 완료(`OD-129` `CompareWakeupPolicies`·`OD-139` L0 강등·`closed_used` 재발행, 7일 `site_until` 상한, 재시작 후 대기 승인 복구 재개 실증).
- [x] **`F-314` 승인 만료** (`M0`, `CP-22 (행동 판정과 승인)`): PR-C 검증 완료(에이전트/트리거 대기 시간·Run 전체 수명 중 최단 절대 만료 시각 계산, 백그라운드 `SweepExpiredRuns` 스윕, `min(10분, 20%)` 시점 1회 만료 임박 알림 `approval_expiring`, 만료 시 `expired` 전이·`"기한"` 종료·`approval_expired` 감사·Core 승인 동기화).
- [x] **`F-318` 한도(Budget) 집행** (`M0`, `CP-21 (Run 실행기)`): PR-C 검증 완료(3단 한도 클램프·집행: Step 5~500·활성 시간 1분~2시간·전체 수명 10분~7일 대기 중 포함 `AC-318-3`·토큰 1만~200만·비용 100~5만원·일일 실행/비용 `engine_meta.enc` 영속·분당 60회 고정 상한 `SR-63`).
- [x] **`F-319` 멈춤 조건** (`M0`, `CP-21 (Run 실행기)`): PR-C 검증 완료(표준 16종 종료 이유 코드 `termination_reason`, 도구 3연속 실패 `"연속 실패"` 중단, 3연속 실패 Run 자동 일시 정지 및 `OD-130` `"사이트가 막음"` 제외, 실패/정지 알림 연동).
- [x] **`F-320` 반복 감지** (`M0`, `CP-21 (Run 실행기)`): PR-C 검증 완료(규칙 1: 길이 1~5 도구 패턴 5회 연속 반복, 규칙 2: 50자 출력 청크 10회 반복, 규칙 3: 동일 Run 정규화 중복 쓰기 즉시 차단, 해시 전용 D-45 영속화).
- [x] **`F-321` 멱등 키와 재시도** (`M0`, `CP-21 (Run 실행기)`): PR-C 검증 완료(결정적 무PII `Idempotency-Key` 생성 및 `egress` 헤더/`sandboxd` 전달, HTTP 409 기처리 성공 처리, 암호화 D-46 선기록 fail-closed, 읽기·멱등 쓰기 3회 예산 포함 재시도, 비멱등 쓰기 0재시도 `UnknownOutcome` `"결과 모름"` 즉시 중단 및 `action_outcome_unknown` 알림, `OD-126` 사이트 차단 0재시도 `"사이트가 막음"` 처리).
- [x] **`F-322` 시험 실행 집행** (`M0`, `CP-21 (Run 실행기)`): PR-F 검증 완료(`engine` dry-run에서 외부 쓰기·승인·`C-16` 정지 카운트·알림·기억 저장·`LastRunStatus` 변경 0건 강제 및 `SimulatedActions`/`WouldRequireApprovals` 보고, Core 알림 라우터 시험 실행 억제).
- [x] **`F-324` 즉시 멈춤** (`M0`, `CP-21 (Run 실행기)`): 검증 완료(실구동 및 `MUST`/`MUST NOT` 충족).

### F-400 가드 (탐지, 결정표, GP-1~GP-9, 허용목록, 로그 가리기) (27개)

- [x] **`F-401` 필수 가드를 Flow에 고정하기** (`M0`, `CP-21 (Run 실행기)`): 검증 완료(실구동 및 `MUST`/`MUST NOT` 충족).
- [x] **`F-402` 가드 판정과 실패할 때 닫기** (`M0`, `CP-23 (가드 판정)`): PR-C 검증 완료(GP별 2초 절대 시간 상한 강제 및 초과 시 `ERR_GUARD_TIMEOUT_OR_DOWN` fail-closed 차단).
- [x] **`F-403` 등급과 출처 표시** (`M0`, `CP-23 (가드 판정)`): PR-C 검증 완료(누락·무효 DataClass 기본값 `D-C2` fail-safe 적용, `guard`·`ctxpack` 일관 적용, 출처 기본값 `external`).
- [x] **`F-404` 검사 전 정규화** (`M0`, `CP-23 (가드 판정)`): 검증 완료(실구동 및 `MUST`/`MUST NOT` 충족).
- [x] **`F-405` 가드를 agent와 분리하기** (`M0`, `CP-23 (가드 판정)`): PR-B 검증 완료(Guard 전용 PG 17 DB `001_guard.sql` 연결·CONNECT 격리 실증, 암호화 D-53/D-55 영속 및 `guard` 단독 재시작 복구 `TC-307-8`, 보안 센터 사건 영속화).
- [x] **`F-406` 플랫폼 안전 정책 원문** (`M0`, `CP-24 (가드 규칙과 설정)`): 검증 완료(실구동 및 `MUST`/`MUST NOT` 충족).
- [x] **`F-410` 형식 규칙 탐지기** (`M0`, `CP-23 (가드 판정)`): 검증 완료(실구동 및 `MUST`/`MUST NOT` 충족).
- [x] **`F-411` Secret 규칙 탐지기** (`M0`, `CP-23 (가드 판정)`): 검증 완료(실구동 및 `MUST`/`MUST NOT` 충족).
- [x] **`F-414` 숨은 지시 탐지기** (`M0`, `CP-23 (가드 판정)`): 검증 완료(실구동 및 `MUST`/`MUST NOT` 충족).
- [x] **`F-420` 처리 결정표** (`M0`, `CP-23 (가드 판정)`): PR-C 검증 완료(GP-1~GP-9 8x6 표준 처리 결정표, `OD-05` 비완화 규칙, GP-4/5 확정 D-C3 차단 및 승인+허용목록·시트 쓰기 카드 끝 4자리 예외, 의심 D-C3 `require_approval`, 외부 채널 D-C3+ 차단·D-C2 가리기).
- [x] **`F-421` 차단과 차단 기록** (`M0`, `CP-23 (가드 판정)`): PR-C 검증 완료(차단 기록 영속화 및 `agent_id`·`agent_name`·`rule`·`destination`·`unoverridable` 메타 보강, 3회 반복 차단 시 Brain `"하지 말 것"` 규칙 제안, 1시간 5회 자동 정지 연동).
- [x] **`F-422` 가리기** (`M0`, `CP-23 (가드 판정)`): 검증 완료(실구동 및 `MUST`/`MUST NOT` 충족).
- [x] **`F-423` 가명 처리와 되돌리기** (`M0`, `CP-23 (가드 판정)`): PR-C 검증 완료(암호화 D-53 영속 가명표, GP-7 소유자 앱 내 표시 시 카드 끝 4자리 마스킹, 외부 채널 복원 거부 및 자리표시자 제거, GP-8/GP-9 Run 가명 미생성).
- [x] **`F-424` 가드가 요청하는 승인** (`M0`, `CP-23 (가드 판정)`): PR-C 검증 완료(기본·F-442·커스텀 가드 `VerdictRequireApproval` 산출 및 `ApprovalFingerprint`·`RequireOnceOnly`·`MaskedPreview` 전달, 엔진 `waiting_approval` 대기 및 승인 후 재개 실증).
- [x] **`F-431` GP-1 입력 검사** (`M0`, `CP-23 (가드 판정)`): 검증 완료(실구동 및 `MUST`/`MUST NOT` 충족).
- [x] **`F-432` GP-2 기억과 지식을 불러올 때 검사** (`M0`, `CP-23 (가드 판정)`): PR-C 검증 완료(미표시 조각 기본 등급 `D-C2` 강제 및 `ctxpack`->GP-2 등급 전달, 실패 시 `OD-141` 안전 종료).
- [x] **`F-433` GP-3 LLM 제공자에게 보내기 전 검사** (`M0`, `CP-23 (가드 판정)`): 검증 완료(실구동 및 `MUST`/`MUST NOT` 충족).
- [x] **`F-434` GP-4 Tool 호출 인자 검사** (`M0`, `CP-23 (가드 판정)`): PR-C 검증 완료(확정 D-C3 차단 및 시트 쓰기 카드 끝 4자리 마스킹, 기존 D-C3 가명 토큰 외부 전송 차단, 도구 `data_grade_cap` `SR-34` 강제).
- [x] **`F-435` GP-5 외부 요청과 이름 조회 규칙** (`M0`, `CP-23 (가드 판정)`): PR-A 검증 완료(`pluginhost.IntersectAllowlists` 엄격 교집합 및 빈 에이전트 목록 fail-closed 적용).
- [x] **`F-436` GP-6 결과 검사** (`M0`, `CP-23 (가드 판정)`): PR-C 검증 완료(UTF-8 안전 잘라내기 및 명시적 잘림 표시, 플러그인 비밀 출력 `guard.f436.plugin_secret_output_detected` 태깅 및 비완화 가리기).
- [x] **`F-437` GP-7 Response와 Channel 검사** (`M0`, `CP-23 (가드 판정)`): PR-C 검증 완료(`ChannelKind` 구분, HTML/외부 이미지 제거, URL 내 개인정보 링크 삭제, 마크다운·일반 URL 50링크 상한 및 미허용 링크 평문 강등, 외부 채널 D-C3+ 차단·`SR-61` 피싱 차단).
- [x] **`F-438` GP-8 기록 전 검사** (`M0`, `CP-23 (가드 판정)`): PR-C 검증 완료(정적 가리기 전용·Run 가명 토큰 생성 및 잔류 0건, 외부 출처 지시형 기억 쓰기 저장 보류 `MemoryHeld`, 웹훅·예약·감시 트리거 실행 입력·출력 영속 전 GP-8 경유 실증).
- [x] **`F-439` 로그 가리기 규칙** (`M0`, `CP-11 (관측)`): PR-C 검증 완료(전 6역할 및 `cmd/duckduck` `obs.NewLogger` 구조화 JSON 로그 연결·원시 `log` 제거, 키 없는 HMAC 필드 폐기 `TC-439-2`·`SafeError` 정화 `TC-439-3`, 6-UDS 라이브 stderr 로그 비밀/PII 0건 실증).
- [x] **`F-440` 허용 목록** (`M0`, `CP-24 (가드 규칙과 설정)`): PR-A 검증 완료(교집합 강제 및 Brain 저장·엔진 실행 시 와일드카드 `*`·IP 리터럴 차단).
- [x] **`F-442` 출처로 목적지를 묶는 규칙** (`M0`, `CP-23 (가드 판정)`): PR-C 검증 완료(Run 범위 암호화 외부 읽기 목적지 HMAC 추적, 소유자 출처·허용 목록 대조, 외부 읽기 목적지 D-C2+ 차단·D-C0/D-C1 1회 승인 요청·오염 Run 차단·Reply-To 불일치 함정 방어).
- [x] **`F-444` GP-9 Run 밖 내용 검사** (`M0`, `CP-23 (가드 판정)`): PR-A 검증 완료(Brain 저장·조립 config·에이전트 생성/수정·마켓 검증·마켓 리뷰 전 경로 GP-9 적용).
- [x] **`F-470` 보안 센터 화면** (`M0 (OD-164 복원)`, `CP-01 (웹 앱)`): PR-F 검증 완료(`SecurityCenterScreen`에 플러그인 권한 철회·격리 재점검·샌드박스 기록 조회·기억 필터/관리·연결 끊기 사전 미리보기 완비, Core `fetchGuardEvents` RunID 기반 `agent_id`/`agent_name` 역조회 실연동).

### F-500 샌드박스 (Profile, 3단 드라이버, 웹 읽기, 파일 검사, 반출·기록) (15개)

- [x] **`F-501` Sandbox profile 규격과 profile 목록** (`M0`, `CP-25 (격리 실행 관리)`): PR-D 검증 완료(D-61 불변 4종 프로파일 `web_read`/`file_inspect`/`plugin_run`/`plugin_check`, 12필드 판번호·SHA-256 해시 검증, 플랫폼 고정 도구 매핑, 조이기 전용 클램핑 및 자가 호스팅 운영자 유한 한도 조정, `file_inspect`/`plugin_check` 완화 거부).
- [x] **`F-502` 격리 런타임과 교체 조건** (`M0`, `CP-25 (격리 실행 관리)`): PR-D 검증 완료(3단 드라이버 및 운영 환경 `--sandbox-dev-runc` 차단, `no_isolation` 시 `web_read`/`file_inspect`/`mcp_exec` 전면 503 장애 닫힘, 기동·1시간·수동 `POST /api/v1/security/sandbox/recheck` 자체 점검, 실패 시 활성 컨테이너 강제 종료·`isolation_runtime_changed` 감사·긴급 알림 `sandbox_unavailable_features_disabled`, microVM 4관문 검증기).
- [x] **`F-503` 하드닝 기본값과 자원 한도** (`M0`, `CP-25 (격리 실행 관리)`): PR-D 검증 완료(`--runtime=runsc`, `--network=none`/`proxy_only`, `--read-only`, `--cap-drop=ALL`, `--security-opt=no-new-privileges`, `--ipc=none`, `--memory-swap`, `--ulimit nofile`, `--user=65534:65534`, `noexec/nosuid/nodev` tmpfs, `@sha256:` 고정, `:ro` 비소켓 마운트 제한 및 workspace 동시 실행 상한 `ERR_SANDBOX_QUOTA_EXCEEDED`).
- [x] **`F-504` 격리 공간의 수명** (`M0`, `CP-25 (격리 실행 관리)`): PR-D 검증 완료(3종 프로파일 전체 일회용 컨테이너 수명, 외부 타임아웃 워치독 강제 회수, 5분 주기 고아 컨테이너 리퍼, 30분 최대 수명 상한, 종료 6단계 대리 토큰 즉시 폐기 및 8단계 D-21 종료 시각 기록).
- [x] **`F-510` Egress proxy 단일 출구** (`M0`, `CP-26 (Egress proxy)`): PR-D 검증 완료(TLS MITM 없는 CONNECT 터널 SNI 일치 검증·ECH `0xfe0d` 차단·IP 고정 SSRF 방어·실시간 GP-5 메타데이터 검사, 위임 HTTP 프로파일 메서드 제한, 분당 600건 및 50개 고유 호스트 제한, `plugin_undeclared_domain_blocked` 감사).
- [x] **`F-511` 이름 해석 통제** (`M0`, `CP-26 (Egress proxy)`): 검증 완료(실구동 및 `MUST`/`MUST NOT` 충족).
- [x] **`F-512` 내부 주소와 리다이렉트 차단** (`M0`, `CP-26 (Egress proxy)`): 검증 완료(실구동 및 `MUST`/`MUST NOT` 충족).
- [x] **`F-513` Secret을 proxy에서 붙이기** (`M0`, `CP-26 (Egress proxy)`): PR-D 검증 완료(D-58 불투명 대리 토큰 `__dd_secret_<32hex>__`, `SecretScope ∩ Allowlist` 교집합 바인딩, `OD-63` 미검증 개발 플러그인 발급 거부, `keys.ReleaseSecret` JIT 주입 및 메모리 제로화, 응답 반사 원문 대리 토큰 치환, 다른 호스트 악용 시 `ERR_SECRET_HOST_MISMATCH` 차단 및 즉시 폐기).
- [x] **`F-520` 웹 읽기 profile과 글자 꺼내기** (`M0`, `CP-25 (격리 실행 관리)`): PR-D 검증 완료(격리 `web_read` 워커 실행 및 `no_isolation` 503 거부, GP-4 증명 검증, 조건 감시 `pollWatchTarget` GP-4 연동, 교차 등록 도메인 리다이렉트·다운로드 응답 즉시 폐기, 차단 화면 제목·본문 0바이트 비노출, 정규화 링크·숨은 글 태그 추출, 7단계 반출 통로·D-21 기록).
- [x] **`F-521` 브라우저 격리** (`M0`, `CP-25 (격리 실행 관리)`): PR-E 검증 완료(실제 헤드리스 Chromium `--remote-debugging-pipe` 무TCP 제어기, `deploy/Dockerfile.web-read` 격리 번들, `Fetch.requestPaused` 전 요청 허용목록·GET/HEAD·교차 도메인 차단, 11대 금지 기능·`--password-store=basic`·`--use-mock-keychain`·엄격 TLS·정직한 `navigator.webdriver === true`·일회용 프로필 완전 삭제, 실구동 로컬 Headless Chrome SPA JS 렌더링·숨은 글 추출·외부 XHR/fetch 차단 실증).
- [x] **`F-530` 파일 검사 profile과 검사 순서** (`M0`, `CP-25 (격리 실행 관리)`): PR-D 검증 완료(`--network=none` 격리 `file_inspect` 워커 및 컴파일된 `duckduck sandbox-worker file-inspect` CLI 실행, 장애 시 1회 재시도 후 `inconclusive` 닫힘, 무작위 내부 파일명, 25 MiB 상한, 엄격 확장자 허용 목록·MIME/매직 일관성, 순수 Go PDF 텍스트 추출 및 `/JavaScript` 제거, 무매크로 DOCX/XLSX 추출 및 `vbaProject`/XXE 차단, 암호화 ZIP·3단계 초과 압축 폭탄 차단, Ed25519 서명 단조 증가 D-62 악성 서명 묶음·7일 `"서명 낡음"`·0판 `inconclusive`).
- [x] **`F-540` container Plugin 실행 profile** (`M0`, `CP-25 (격리 실행 관리)`): PR-D 검증 완료(고정 `plugin_run` 프로파일, `@sha256:` 다이제스트·호스트 아키텍처·Ed25519 서명 검증, 자원 상한 조이기 클램핑, F-513 대리 토큰 연동·종료 폐기, `output_schema` 7단계 반출 검증, `stderr` 정제, 회수 시 `sandboxd /revoke-digest` 활성 샌드박스 즉시 종료).
- [x] **`F-550` 결과 반출 통로** (`M0`, `CP-25 (격리 실행 관리)`): PR-D 검증 완료(단일 7단계 반출 통로 `exportgate.Evaluate`: 1 MiB/4 MiB 크기 제한 -> 봉투·`output_schema` -> 엄격 UTF-8 -> 제어 문자·ANSI 제거 -> 실행 매직 ELF/WASM/PE·shebang 및 4 KiB 초과 Base64 차단 -> `external` 출처·D-71 라벨 부여 -> 워크스페이스·Run 경로 바인딩 및 GP-6 가드 검사).
- [x] **`F-551` 행위 기록과 격리 검사 기록** (`M0`, `CP-25 (격리 실행 관리)`): PR-D 검증 완료(워크스페이스 격리 암호화 D-21 저장소 `E-77`/`E-78`/`E-79`, F-439 URL 질의·PII 가리기, `dangerous`/`inconclusive` 시 `passed_to_agent=false` 강제, `sandboxd -> core` 긴급 알림 `/internal/v1/sandbox/alert`·감사 기록 및 `GET /api/v1/security/sandbox/records` API 실연동).
- [x] **`F-552` 산출물 보관과 지우기** (`M2 (보존삭제 M0)`, `CP-25 (격리 실행 관리)`): PR-D 검증 완료(5대 정리 범위 `run`/`data_item`/`connection`/`workspace`/`expired` 구현 및 공개 `plugin_check` 검사 기록 보존 `AC-552-3`, Core CP-13 삭제 처리기·일일 보존 정리에서 `sandboxd /cleanup` 및 `sandbox_artifacts_deleted` 감사 전면 연동).

### F-600 플러그인·마켓 (Manifest, 호스트, 검증, 설치·동의, 회수, 평가) (22개)

- [x] **`F-601` manifest 규격과 접수 검사** (`M0`, `CP-31 (Plugin 규격)`): PR-E 검증 완료(`spec/schemas/duckduck.plugin.v1.schema.json` 및 `sdk/manifest` 접수 검사 `ValidateIntake`: `ManifestVersion`·SemVer·필수 메타·미등록 필드 엄격 거부·서명/다이제스트 혼입 차단·`duckduck.official/` 예약·`OD-153` 유사 이름 사칭 차단).
- [x] **`F-602` Block 선언과 Slot 계약** (`M0`, `CP-31 (Plugin 규격)`): 검증 완료(실구동 및 `MUST`/`MUST NOT` 충족).
- [x] **`F-603` Tool 선언: 위험 등급, 멱등 키, dry-run, 되돌리기 행동** (`M0`, `CP-31 (Plugin 규격)`): PR-E 검증 완료(`ToolDeclaration` 위험 등급·`IdempotencyKeyArg`·`DryRunSupported`·`CompensationTool`·`ServiceDomains`·`DataGradeCap` 접수 검증, M0 필수 승인 판정, `blocksToRPC`·엔진 실행·검증 보고서 도구 결과 연동).
- [x] **`F-604` Permission 선언과 권한 요약** (`M0`, `CP-31 (Plugin 규격)`): PR-E 검증 완료(`BuildPermissionSummary` 위험순 정렬·외부 운영자 전송 고지·컨테이너 자원 한도 반영·`PermissionSummaryDigest` 산출 및 동의·마켓 UI 연동).
- [x] **`F-605` 외부 서비스 연결 선언과 범위** (`M0`, `CP-31 (Plugin 규격)`): PR-E 검증 완료(`Connections[]` 선언 규격, 에이전트별 연결 범위 동의(D-65) 및 `handleInternalPluginCheck`·`blocksToRPC`의 연결 범위-동의 교집합 강제).
- [x] **`F-610` Plugin 실행 전 확인** (`M0`, `CP-27 (Plugin 실행 호스트)`): PR-A 검증 완료(60초 `revocationFetchedAt` 갱신 루프로 5분 시한폭탄 해소, 제거·회수 즉시 엔진 캐시 무효화).
- [x] **`F-611` `declarative` runtime** (`M0`, `CP-27 (Plugin 실행 호스트)`): PR-E 검증 완료(공식 선언형 플러그인 규격 정비, `blocksToRPC` `SecretBindings` 자동 연결 및 `pluginhost` -> `egress` F-513 대리 토큰 기반 선언형 실행 연동).
- [x] **`F-612` `container` runtime** (`M0`, `CP-27 (Plugin 실행 호스트)`): PR-D 검증 완료(`pluginhost` 및 `sandboxd` `@sha256:` 이미지 다이제스트·호스트 CPU 아키텍처 검증 강제, 고정 `plugin_run` 프로파일·MCP stdio 실행·F-513 대리 토큰·`output_schema` 7단계 반출 검증·`stderr` 정제·회수 시 활성 샌드박스 즉시 종료).
- [x] **`F-615` Plugin별 Secret 범위와 저장 영역** (`M0`, `CP-27 (Plugin 실행 호스트)`): PR-E 검증 완료(엔진 D-71 플러그인별 격리 암호화 저장소 10 MiB 한도 및 `plugin.storage_purge`, `(workspace, agent, plugin)` 단위 시크릿 바인딩 분리, 회수 시 바인딩 즉시 파기 및 `revoked_plugin_secret_rotation` 긴급 알림, 에이전트·워크스페이스·플러그인 제거 시 연쇄 삭제).
- [x] **`F-623` Verification: 접수, 출처, 정적 검사** (`M0 (SBOM·CI M1)`, `CP-30 (Verification)`): PR-E 검증 완료(공식·커스텀 전 경로 `VerifyPlugin` 적용: 접수·Ed25519 출처 서명 및 다이제스트·크기/파일 한도·시크릿·난독화/원격실행·SR-67 우회·선언 외 목적지 정적 검사·취약점 점검 및 `POST /api/v1/marketplace/verify` 실연동).
- [x] **`F-624` Verification: 글 검사** (`M0`, `CP-30 (Verification)`): PR-E 검증 완료(실시간 HTTP 검증·커스텀 플러그인 등록·리뷰 작성 전 경로에서 `guard` GP-9 정규화 및 7개 범주 글 검사·`VerifiedTextDigest` 산출 실연동).
- [x] **`F-627` Verification report** (`M0`, `CP-30 (Verification)`): PR-E 검증 완료(단계별 상태·검사 일시·규칙 판 번호·보고서 다이제스트·도구별 결과·관찰 행위·미검사 항목 상세 보고서 API 및 마켓 상세 드로어 표시).
- [x] **`F-640` Listing 메타 정보** (`M0`, `CP-29 (마켓 목록과 패키지 저장)`): PR-E 검증 완료(라이선스·개인정보 처리방침·데이터 취급·외부 전송 고지 필수 메타 노출, 백엔드·웹 앱 전역 `"안전 검사"` 금지 문구 0건 실증).
- [x] **`F-641` 마켓 찾기 화면** (`M0`, `CP-29 (마켓 목록과 패키지 저장)`): PR-E 검증 완료(검색·정렬·카테고리/런타임/권한 필터·회수 플러그인 기본 숨김·위험순 권한 요약 카드·조립 슬롯 연동 탐색·상세 드로어 UI 실구현 및 검증).
- [x] **`F-650` workspace 설치** (`M0`, `CP-28 (Plugin 설치와 동의)`): PR-E 검증 완료(`OD-65` `no_isolation` 시 컨테이너·커스텀 플러그인 설치 403 차단 및 공식 선언형 허용, 호환성·아키텍처·패키지 다이제스트 409 검증, 의존성 무자동설치 안내, `OD-153` 유사 이름 충돌 검사, 설치 전 결과 `ok`/`denied`/`error` 감사).
- [x] **`F-651` 권한 동의(Consent)** (`M0`, `CP-28 (Plugin 설치와 동의)`): PR-E 검증 완료(`GET/POST/DELETE /api/v1/marketplace/consents` 에이전트별 세분 D-65 동의·선택 권한/연결 범위 지정·`PermissionSummaryDigest` 불일치 409 차단·제거 없는 동의 철회 API 및 동의 모달 UI).
- [x] **`F-652` 제거와 데이터 정리** (`M0`, `CP-28 (Plugin 설치와 동의)`): PR-E 검증 완료(`GET /api/v1/marketplace/uninstall-impact` 사전 영향·삭제 불가 외부 데이터 고지, `POST /api/v1/marketplace/uninstall` D-64/D-65·고아 블록 리비전 정리·엔진 캐시 무효화·D-71 저장소 삭제 D-94 장부 연동).
- [x] **`F-660` 버전 고정과 업데이트** (`M0`, `CP-28 (Plugin 설치와 동의)`): PR-E 검증 완료(다중 버전 보관 및 블록 버전 고정, `GET /api/v1/marketplace/updates` 및 `ComparePermissions` 권한 확장 차이 판정, 권한 확장 시 F-805 재확인 및 `plugin_permission_expanded` 감사, 업데이트 보류·자동 업데이트 토글, 회수 버전 롤백 409 차단).
- [x] **`F-661` Revocation** (`M0`, `CP-28 (Plugin 설치와 동의)`): PR-A 검증 완료(`POST /api/v1/marketplace/revoke` 설치본 관리자+재확인 실연결, `OD-60` 자동 정지·엔진 캐시 즉시 무효화·감사 기록).
- [x] **`F-663` 마켓 목록 확인과 사용자 지정 마켓** (`M0`, `CP-29 (마켓 목록과 패키지 저장)`): PR-E 검증 완료(SHA-256 Ed25519 공개키 지문 필수·`no_isolation` 403 차단·`OD-153` 유사 마켓명 차단·`egress` 원격 카탈로그 조회 및 `VerifyCatalog` 서명 검증·키 회전·동기화·공식 마켓/회수 토글 재확인 연동).
- [x] **`F-670` Rating 쓰기와 평가 자격** (`M0`, `CP-29 (마켓 목록과 패키지 저장)`): PR-E 검증 완료(`PermAgentEdit` RBAC·GP-9 리뷰 검사·실제 3회 이상 실행 및 24시간 이상 사용 자격 `RecordPluginRun` 검증·미달 시 403 차단·공개 리뷰 `account_id` 비노출).
- [x] **`F-671` 평가 표시** (`M0`, `CP-29 (마켓 목록과 패키지 저장)`): PR-E 검증 완료(1~5점 분포 막대·버전별 평점 구분·`"아직 평가 없음"` 표기 API 및 마켓 상세 UI 연동).

### F-700 응답·알림·UX (Channel, 렌더링, 알림음, 화면, 라우팅, 테마) (15개)

- [x] **`F-701` Response 전달과 Channel 고르기** (`M0`, `CP-32 (알림 전달)`): PR-F 검증 완료(`NotificationRouter.Route` GP-7 fail-closed 검사, `Respond` 채널 블록 라우팅, 시험 실행 알림 억제).
- [x] **`F-702` 앱 대화 Channel** (`M0`, `CP-02 (API 관문과 실시간 전달)`): PR-F 검증 완료(`ServeStreamWithAuth` 인증 필수 및 세션 폐기·비밀번호 변경·관리자 재설정·구성원 제거 시 즉시 `session_ended` 송신 후 SSE 스트림 종료 실증).
- [x] **`F-706` Response 안전하게 그리기** (`M0`, `CP-01 (웹 앱)`): PR-F 검증 완료(`SafeMarkdown` 표 렌더링, 보이지 않는 유니코드 제어 문자 제거, `data-provenance="external"` 인용 틀, 외부 명령 경고·실행 버튼 0건, 미허용 링크 강등, GP-7 미검증 닫힘, `dangerouslySetInnerHTML` 0건).
- [x] **`F-710` 알림 종류와 중요도** (`M0`, `CP-32 (알림 전달)`): PR-F 검증 완료(69종 표준 알림 코드 및 별칭 레지스트리 완비, `site_blocked`/`approval_expiring`/`connection_expired`/`new_device_login` 등 중요도 매핑 및 단위 검증).
- [x] **`F-711` "duck duck" 알림음** (`M0`, `CP-01 (웹 앱)`): PR-F 검증 완료(서버·클라이언트 양측 IANA 시간대 기준 방해 금지 시간 판정, `FlushQuietHoursSummary` 요약·상한 6건·10분 중복 억제, `SettingsScreen` 적용 시간대 표시).
- [x] **`F-716` 시스템 알림 영역과 위장 방지** (`M0`, `CP-01 (웹 앱)`): 검증 완료(실구동 및 `MUST`/`MUST NOT` 충족).
- [x] **`F-720` 홈 화면** (`M0`, `CP-01 (웹 앱)`): PR-A 검증 완료(긴급 정지 `일시 정지` + 전용 `일시 정지 풀기` 버튼과 일반 `꺼짐` 스위치 분리).
- [x] **`F-721` 첫 agent 만들기 안내** (`M0`, `CP-01 (웹 앱)`): 검증 완료(실구동 및 `MUST`/`MUST NOT` 충족).
- [x] **`F-722` 대화 화면** (`M0`, `CP-33 (대화 기록)`): PR-F 검증 완료(`DELETE /agents/{id}/chat/{msgID}` 메시지 삭제 및 `retained_notice` 고지, 24시간 임시 첨부 만료 시 `expired: true`·파일명 비노출 `AC-722-8`, GP-1 가려진 입력 `SanitizedInput` 저장 및 배지 표시).
- [x] **`F-723` 알림함 화면** (`M0`, `CP-32 (알림 전달)`): PR-F 검증 완료(`NotificationsScreen` 에이전트·중요도 필터, 미처리 승인/긴급 고정·오늘/그 전 묶음, `DELETE /notifications/{id}` 삭제 및 미처리 승인 `409` 삭제 거부, 비승인 딥링크·OD-126 재시도 없는 차단 상세·에이전트 멈추기 버튼).
- [x] **`F-724` 승인함 화면과 승인 카드** (`M0`, `CP-01 (웹 앱)`): 검증 완료(실구동 및 `MUST`/`MUST NOT` 충족).
- [x] **`F-726` Run 타임라인 화면** (`M0`, `CP-01 (웹 앱)`): PR-F 검증 완료(`unknown_outcome`·`stopping` 상태 배지, 대화에서 `/activity?agent=...&run=...` 딥링크, 금지 문구 0건).
- [x] **`F-727` 활동 기록 화면** (`M0`, `CP-01 (웹 앱)`): PR-F 검증 완료(`GET /api/v1/triggers` 실트리거 집계 API 및 `ActivityScreen` "앞으로 할 일" 예약/감시/웹훅 트리거 실연동, 기간 필터).
- [x] **`F-730` 화면 뼈대와 화면 표기** (`M0`, `CP-01 (웹 앱)`): PR-F 검증 완료(`router.ts` 불투명 ID 전용 URL 라우팅·이메일/PII URL 차단, 좁은 화면 하단 내비게이션, `"승인 기다림"`/`"에이전트가 멈춰 있어요"` 금지 문구 0건).
- [x] **`F-731` 디자인 토큰 적용과 테마** (`M0`, `CP-01 (웹 앱)`): PR-F 검증 완료(`PUT /api/v1/settings` `system`("기기 설정 따름") 테마·`font_size_scale` 4단계(최대 200%)·IANA 시간대 영속화 및 `App` 루트 `data-theme-mode`/`data-font-scale` 연동).

### F-800 플랫폼 기반 (인증, 세션, RLS, 키, 외부 연결, Model 제공자, 감사, 초기 설정) (17개)

- [x] **`F-801` 가입과 계정 프로필** (`M0`, `CP-03 (계정, 세션, 재확인)`): PR-E 검증 완료(1회용 72시간 초대 링크 D-80 생성/조회/폐기/가입·재사용 차단, `OD-107` 메일 채널 미설정 시 열린 가입 거부, 이메일 인증, 프로필/이메일/비밀번호 변경 API·UI, 시간당 5회 속도 제한, 가입 실패 원자 롤백).
- [x] **`F-803` 로그인과 다중 인증** (`M0 (TOTP UI M1)`, `CP-03 (계정, 세션, 재확인)`): PR-E 검증 완료(RFC 6238 TOTP 다중 인증 등록·검증·비활성화 및 8개 1회용 복구 코드, 단조 증가 스텝 재전송 방어, 지수 백오프·새 기기 로그인 알림, 외부 연결·팀 관리자 MFA 강제 및 MFA 해제 시 외부 연결 자동 일시 정지, `OD-135` 관리자 재설정 및 네트워크 자가 재설정 차단, 암호화 스냅샷 재시작 MFA 유지).
- [x] **`F-804` 세션 관리** (`M0`, `CP-03 (계정, 세션, 재확인)`): PR-E 검증 완료(리프레시 토큰 재사용 탐지·가족 폐기·긴급 알림, 활성 세션 목록 조회·개별/전체 세션 해제 API·UI, 교차 출처 CSRF 403 차단).
- [x] **`F-805` 본인 재확인** (`M0`, `CP-03 (계정, 세션, 재확인)`): PR-E 검증 완료(`Kind`/`TargetID`/`WorkspaceID` 바인딩 1회용 재확인 토큰 및 MFA 활성 시 TOTP 병행 검증, 외부 연결 추가·범위 확장·Brain 완화·키 회전·플러그인 회수·커스텀 마켓·관리자 승격·소유권 이전 전 경로 강제 및 D-39 팀 소유자 완화 승인 API).
- [x] **`F-806` workspace 만들기와 전환** (`M0`, `CP-04 (workspace와 역할)`): PR-E 검증 완료(개인 우선 결정적 기본 워크스페이스 선택·정렬, 이메일 인증 완료·팀 워크스페이스 10개 상한 검증, 개인 워크스페이스 구성원 추가 거부, `X-Workspace-ID` 전환·비구성원 QA-10 404 격리, 워크스페이스 전환·생성 UI).
- [x] **`F-808` 역할과 권한 검사** (`M0`, `CP-04 (workspace와 역할)`): PR-E 검증 완료(팀 구성원 목록·추가·역할 변경·제거·소유권 이전 API·UI, 구성원 목록 비공개 프로필 필드 비노출, 분당 20회 `access_denied` 급증 보안 알림).
- [x] **`F-809` workspace 경계 강제** (`M0`, `CP-05 (데이터 접근 계층)`): PR-B 검증 완료(PostgreSQL 17+ `FORCE RLS` 및 `internal/lib/dal` 전 역할 런타임 실연결, `EnforceWorkspaceKey`·배경 작업 문맥 검증·`AssertWorkspaceRow` 감사, 실제 PG 17.10 86테이블/128정책 교차 격리 및 빈 로컬 기동 복구 실증).
- [x] **`F-810` workspace별 암호화 키** (`M0 (키 회전 UI M1)`, `CP-06 (키와 서비스 신원)`): PR-B 검증 완료(워크스페이스별 `keys` 래핑 봉투 분리 및 암호 파기 격리, `key.rotate`·`dek.rewrap`·`master_root` 원자 회전·백업 보존 검증, 재확인 연동 `POST /api/v1/workspaces/{id}/keys/rotate` 실증).
- [x] **`F-812` 시크릿 저장소** (`M0`, `CP-07 (비밀 보관소)`): PR-E 검증 완료(전 실행 모드 `secret_released` 동기 감사, `Kind <-> Purpose` 용도 일치 강제, OAuth/시크릿 만료 시각 `ExpiresAt` 검사, `SetSecretStatus` 일시 정지·재개 연동).
- [x] **`F-813` 외부 서비스 계정 연결과 범위, 끊기** (`M0`, `CP-08 (외부 연결 관리)`): PR-E 검증 완료(`browser_session` 400 및 빈 시크릿 400 거부, MFA+재확인 강제, 최소 범위 `read_only` 기본값, `egress` 연결 시험 401 -> `reconnect_required`, 범위 확장 재확인 403->200·축소 즉시 반영, OAuth 2.0 `start`->`callback`->`refresh`->`disconnect` 업스트림 철회 실패 시 `202 disconnecting` 재시도 흐름, MFA 해제 시 연결 자동 정지, 외부 연결 UI).
- [x] **`F-814` Model 제공자 연결** (`M0`, `CP-09 (Model 연결 층)`): PR-A 검증 완료(플랫폼/워크스페이스 LLM·임베딩 CRUD, D-85 조건 필수 검증 및 6개월 재확인, `egress` 엄격 TLS 연결 시험, `keys` 쓰기 전용 키 주입, 기본 모델 자동 상속, 설정·조립·대화 UI 전 경로 실연동).
- [x] **`F-815` 감사 로그 기록과 무결성** (`M0`, `CP-10 (감사 로그)`): PR-A 검증 완료(`keys` `audit_pubkey.get` -> `audit.NewService` Ed25519 Tip 공개키 실연결, 워크스페이스+플랫폼 이중 사슬 검증 API).
- [x] **`F-819` 데이터 지우기** (`M2 (조정·장부 M0)`, `CP-13 (삭제, 보존, 내보내기)`): PR-D 검증 완료(단일 경로 `DeleteItem` 미등록 자산 거부 및 5회 재시도, 기억·잊어줘·대화 메시지·Run·트리거·모델 제공자·외부 연결·지식·에이전트·Brain F-214 톰스톤 전 경로 D-94 암호화 0600 fsync 장부 강제, 기동 복원 재생·재저장 및 재기동 후 35일 디스크 장부 정리 결함 수정, 워크스페이스 삭제 T1 즉시 정지·시크릿·대리 토큰 파기 -> 7일 유예 취소 -> T2 암호 파기 `DestroyWorkspaceKeys`·익명 `E-28` 보존·`D-83` 완료 기록).
- [x] **`F-821` 보존 기한 집행** (`M2 (보존정리 M0)`, `CP-13 (삭제, 보존, 내보내기)`): PR-D 검증 완료(워크스페이스별 일일 보존 정리: 24시간 임시 첨부 즉시 읽기 배제 `OD-162` 및 물리 삭제·`"지워진 임시 자료"` 치환, 일반 `D-12`/`D-C3` 문서 비만료 보존 `OD-144`, 30일 `E-118` D-C3 곁 칸 만료 및 `"[만료로 삭제된 민감정보]"` 표시, 30/180일 기억, 72시간 D-39 완화 승인 만료, 7일 웹훅, 90일 비교·승인·접수·D-21 Run 산출물, 1년 대화·실행·알림, 365일 미만 감사 단축 거부 및 `retention_cut` 선기록 후 접두사 삭제 무키 사슬 검증 통과).
- [x] **`F-822` 사용량 계량과 workspace 한도** (`M0`, `CP-12 (사용량 계량)`): PR-E 검증 완료(19종 닫힌 지표 허용 목록, `engine`/`egress`/`guard` -> `/internal/v1/usage/record` 수집, 접수 관문 fail-closed 한도 검사 및 에이전트 상한, `GET /api/v1/usage`·익명 플랫폼 집계·`PUT /api/v1/usage/limits` 3단 한도 및 `admin_limit_changed` 감사, 사용량·한도 UI).
- [x] **`F-824` 설치 초기 설정과 안전한 기본값** (`M0`, `CP-14 (설치본 관리)`): PR-E 검증 완료(D-79 1회용 0600 `setup_code.txt` 생성·로그 비노출·완료 시 파일 삭제, 기동 시 `DUCKDUCK_DISABLE_*` 안전 해제 플래그 거부, 초기 설정 중 `/setup/sandbox-recheck`·열린 가입 메일 채널 검사·Model 제공자 연결, 호스트 전용 `duckduck admin-reset` 1회용 24시간 재설정 CLI·연결 정지·복구 완료 실증).
- [x] **`F-828` 서비스 사이 인증** (`M0`, `CP-06 (키와 서비스 신원)`): PR-E 검증 완료(공개 HTTP 리스너 `/internal/v1/*` 404 차단 및 UDS 전용 `InternalHandler()` 완전 분리, `POST /api/v1/admin/identities/revoke` 전 6역할 `identity.revoke` 전파 및 폐기된 신원 토큰 즉시 거부 실증).

### F-900 지식·기억 (업로드, 색인, 검색, 기억 저장·출처·만료, 잊어줘, 타인 PII) (12개)

- [x] **`F-901` 자료 올리기** (`M0`, `CP-34 (자료와 색인)`): PR-F 검증 완료(25 MiB 초과 `413 file_too_large`, `sandboxd` `file_inspect` 격리 검사·`no_isolation` 503 닫힘, HTML 주석·숨은 텍스트 `HiddenSegments` 분리 및 비색인 강제, 24시간 임시 첨부·`POST /knowledge/{id}/promote` 승격).
- [x] **`F-903` 색인 만들기와 고치기** (`M0`, `CP-34 (자료와 색인)`): PR-F 검증 완료(`EncryptedChunk` `IndexVersion` 구분 및 `POST /api/v1/knowledge/reindex` 원자적 재색인·실패 시 롤백).
- [x] **`F-904` 자료 검색과 권한 거르기** (`M0`, `CP-34 (자료와 색인)`): PR-F 검증 완료(`SearchKnowledgeFiltered` 순위 산출 전 `actor`/`agent_ids`/컬렉션/임시 대화 경계 사전 필터 강제).
- [x] **`F-905` 자료 보기, 바꾸기, 지우기** (`M0`, `CP-34 (자료와 색인)`): PR-F 검증 완료(`GET /knowledge/{id}` 본문·숨은 구역 조회, `PUT` 문서 교체·재색인, `PATCH` 에이전트 연결·격리 보관 `held`/`quarantined`, `DELETE ?delete_derived=true` 파생 기억 연쇄 삭제).
- [x] **`F-906` 기억 쓰기와 출처 표시** (`M0`, `CP-35 (기억)`): PR-F 검증 완료(외부 읽기 오염 Run 기억 후보 `external` 출처 강제, 팀 작업 공간 기본 `memory_auto_write=false` 및 `OD-70` 관리자 전용 토글).
- [x] **`F-907` 기억 저장 검사 (Record 단계)** (`M0`, `CP-35 (기억)`): PR-F 검증 완료(완료 비시험 Run Record 단계 `commitRunMemoryCandidates` 일원화, GP-8 정적 검사 및 `OD-48`/D-C4 거부, 일일 50건 상한, `external`의 `owner` 덮어쓰기 금지 및 `ConfirmMemorySingle` 대체, 자리표시자 제거).
- [x] **`F-908` 기억과 자료를 지시로 쓰지 않기** (`M0`, `CP-36 (Context 묶기)`): PR-F 검증 완료(`AddMemory` 빈 출처 기본값 `external` fail-safe, 지시형 문구 필터 `FilteredInstructions`, Layer 7 `<untrusted_data>` 격리 및 Run 간 출처 보존).
- [x] **`F-909` 기억 보기, 고치기, 지우기, 만료** (`M0`, `CP-35 (기억)`): PR-F 검증 완료(`POST /memories` 수동 추가, `/confirm`·`/extend`(계속 기억)·`/hold`·`/promote-to-brain`, `DELETE /agents/{id}/memories` 확인 문구+재확인 전체 삭제, `DELETE /memories/by-subject` 인물별 삭제, `SecurityCenterScreen` 필터 탭 실연동).
- [x] **`F-911` Context에 넣을 양 정하기 (대화 이력 포함)** (`M0`, `CP-36 (Context 묶기)`): PR-F 검증 완료(`ctxpack` 대화 이력·이전 대화 요약 `PriorSummary` 포함 GP-2 검사 및 40% 토큰 예산 배분, 대화 롤오버 요약 `ConversationSummary` 및 메시지 삭제 시 요약 무효화, `OD-141` 이력 로드 실패 안전 중단).
- [x] **`F-912` 기억과 자료의 경계와 이동** (`M0`, `CP-36 (Context 묶기)`): PR-F 검증 완료(에이전트별 지식·기억 경계, `POST /memories/{id}/promote-to-brain` Brain 초안 이동, `GET /connections/{id}/disconnect-preview` 및 연결 끊기 시 요약 삭제·`delete_memories=false` 시 `connection_disconnected` 표시).
- [x] **`F-913` 대화로 잊어 달라고 하기** (`M0`, `CP-35 (기억)`): PR-F 검증 완료(2단계 확인 카드 `ForgetCard` 생성 및 즉시 삭제 0건, 기억·자료·대화 메시지 통합 후보, `POST /agents/{id}/forget/{card_id}/confirm` 선택 삭제·`retained_notice` 영수증·이중 확인 409·취소 및 100건 초과 리다이렉트, 시험 실행 시뮬레이션 0삭제).
- [x] **`F-914` 다른 사람의 개인정보가 든 기억** (`M0`, `CP-35 (기억)`): PR-F 검증 완료(비소유자 출처 타인 기억 저장 즉시 거부 `ErrThirdPartyExternalRejected`, 프롬프트 관련성 게이트 `SearchRelevantMemories`, `DELETE /memories/by-subject` 인물별 일괄 삭제, D-C3 분리 `KeyScopeDC3Field` DEK 암호화).
