# M-05 상세 모듈 설계: 내구 실행 엔진, 승인, Plugin 실행 호스트 및 Context 묶기

- 모듈 ID: `M-05`
- 담당 구성 요소: `CP-20`(Trigger 접수와 예약), `CP-21`(Run 실행기), `CP-22`(행동 판정과 승인), `CP-27`(Plugin 실행 호스트), `CP-36`(Context 묶기)
- 배치 역할: `engine` (공용 라이브러리 `CP-05`, `CP-11`, `CP-37`, `internal/lib/outboxappend` 포함)
- 기준 설계: `decisions.md`(OD-01~OD-15, OD-26, OD-34~OD-45, OD-50, OD-73~OD-79, OD-88, OD-114~OD-141, OD-156, OD-160~OD-172), `architecture.md`(CP-20~CP-22, CP-27, CP-36), `ADR-003`, `ADR-005`, `ADR-006`, `ADR-007`, `ADR-008`, `ADR-010`, `ADR-015`, `physical-schema.md`, `dependency-policy.md`
- 마일스톤 범위(OD-163, OD-164): M0 실동작 핵심 수직 스택 전체 + M0 승격 기능(`F-303` 외부 이벤트 웹훅 Trigger)

---

## 1. 모듈 개요 및 코드 경계

### 1.1 구성 요소 책임 요약

| CP | 이름 | 역할 | 담당 주요 Feature | 소유 데이터 자산 / 엔티티 |
|---|---|---|---|---|
| `CP-20` | Trigger 접수와 예약 | `engine` | `F-301`, `F-302`, `F-303`(M0 승격), `F-304`, `F-305` | `D-43`/`E-52`, `E-53`, `D-44`/`E-54` |
| `CP-21` | Run 실행기 | `engine` | `F-306`, `F-307`, `F-308`, `F-309`, `F-318`~`F-324`, `F-401` | `D-08`/`E-55`, `E-56`, `E-68`, `D-09`/`E-57`, `D-45`/`E-58`, `D-46`/`E-59`, `D-47`/`E-60`, `D-48`/`E-61`, `D-51`/`E-65` |
| `CP-22` | 행동 판정과 승인 | `engine` | `F-310`, `F-311`, `F-312`, `F-313`, `F-314` (P1: `F-315`~`F-317`) | `D-18`/`E-62`, `D-49`/`E-63`, `D-50`/`E-64`, `D-52`/`E-66`, `D-93`/`E-67` |
| `CP-27` | Plugin 실행 호스트 | `engine` | `F-610`, `F-611`, `F-612`, `F-615` (P1: `F-613`, P2: `F-614`) | `D-71`/`E-98` |
| `CP-36` | Context 묶기 | `engine` | `F-908`, `F-911`, `F-912` | 없음 (비저장 조립기) |

### 1.2 Go 패키지 구조 및 의존 방향

```text
github.com/0xmhha/duckduck/
├── internal/lib/queue/                               # CP-37: SKIP LOCKED 작업 대기열, 임대 갱신, NOTIFY 깨우기
├── internal/lib/outboxappend/                        # CP-02 소유 공유 패키지: E-112 덧붙이기 전용 (OD-162, 규칙 10)
├── internal/api/core/{revisionread,policycompare,pluginverify,knowledge,memory,conversation,audit,notify,usage}/
├── internal/api/guard/{inspect,runend}/              # runend는 CP-21 트리만 import 허용 (ADR-015 결정 3)
├── internal/api/egress/{model,delegated}/            # Model 호출(GP-3 증표), declarative 맡긴 요청
├── internal/api/sandboxd/exec/                       # container MCP stdio 및 웹 읽기 격리 실행
├── internal/api/keys/engine/                         # OD-167 5역할 계약: workspace/C3 DEK, HMAC, Run 키 생성/폐기(요청 21), 증표 공개키(요청 12)
└── internal/role/engine/internal/
    ├── intake/                                       # CP-20: UT-01/UT-02/UT-04/F-303 접수, 예약 시계, 감시 상한
    ├── executor/                                     # CP-21: 9단계 Flow, 10/8 상태 기계, 임대 펜싱, 즉시 멈춤, Run 키 폐기
    ├── approval/                                     # CP-22: L0~L3 자율성, D-93, 4범위 승인, 인자 해시, 낡은 정책 재검사
    ├── pluginhost/                                   # CP-27: declarative/container 어댑터, F-610 30s 캐시+NOTIFY, D-71 저장소
    └── ctxpack/                                      # CP-36: 토큰 예산, GP-2 청크 검사, Priority 병합, OD-141 중단
```

의존 방향 보안 불변식은 아래와 같다(`dependency-policy.md` 7.4절):
1. `engine` 역할은 바깥 네트워크 연결(`net/http.Client`, `net.Dial`), 컨테이너 런타임 호출, 가드 DB 접속 코드를 일절 import하지 않는다.
2. `internal/api/guard/runend`는 `engine` 안에서도 `executor`(`CP-21`)만 import할 수 있고, `internal/api/core/pluginverify`는 `pluginhost`(`CP-27`)만 import할 수 있다.
3. `engine`은 `E-19` Run 키를 생성·폐기만 요청하고(`keys` 요청 21번), Run 키 DEK 복호화 권한을 갖지 않는다(`OD-156`).
4. `ops.realtime_event`(`E-112`) 테이블 문자열은 `internal/lib/outboxappend`와 `core`의 `CP-02` 밖에서 금지한다(`tools/archcheck` 분석기 검사, `OD-162`).

---

## 2. CP-20: Trigger 접수 및 스케줄러

패키지: `github.com/0xmhha/duckduck/internal/role/engine/internal/intake`

### 2.1 4대 Trigger 유형 처리 규격

| Trigger 유형 | ID / Feature | 출처 표시 | 핵심 실행 및 중복 제거 규칙 |
|---|---|---|---|
| 사용자 요청 | `UT-01` / `F-301` | `owner` (인증된 앱 세션·묶인 Channel만, `OD-09`, `OD-30`) | 대화 ID와 요청 본문을 받아 `GP-1` 검사 후 즉시 접수. `L0`에서도 깨어난다 |
| 예약 Schedule | `UT-02` / `F-302` | `owner` (설정 구성원 할 일 문장) | 소유자 계정 시간대(`time.LoadLocation` + `time/tzdata`) 계산, **최소 간격 5분**, **60초 내 흩뜨리기(jitter)**. `E-52.next_fire_at` 갱신과 같은 트랜잭션에 `ops.workspace_job`(`kind='schedule_check'`) 등록(`ADR-003` 결정 7). **`E-54` `UNIQUE(workspace_id, trigger_id, scheduled_at)`로 예정 시각당 최대 1 Run 보장(`QA-22`)**. **30분 허용 지연 초과 시 건너뛰고 기록**(몰아 실행 금지). 엔진 재기동 시 놓친 시각 중 최근 1건만 평가. 이전 예약 Run 미종료 시 스킵. 3연속 실패 시 일시 정지 |
| 조건 감시 Watch | `UT-04` / `F-304` | `external` (감시 읽기 결과) | Model 없이 결정적 감시 읽기(`sandboxd`/`egress` GP-5·GP-6 경유). **3대 필수 하드 상한(`OD-26`)**: 기간(기본 30일, 1시간~90일), 간격(기본 15분, 최소 5분), 비용(기본 3,000원, 상한 30,000원) 중 하나라도 없으면 시작 거부. `false -> true` 엣지 전환 시에만 Run 기동(연속 참 재기동 금지). 알림은 조건 충족·승인·실패·상한 도달 4경우만. 3연속 실패 또는 사이트 자동화 차단/CAPTCHA 감지 즉시 중지(`OD-47`, `OD-126`, `SR-67`). 재개 시 잔여 기간/예산 이어쓰기 |
| 외부 이벤트 웹훅 | `F-303` (M0 승격, `OD-164`) | `external` (무조건 강제, `TH-41`) | Trigger별 예측 불가 수신 경로. `core` 입구가 `egress`의 **웹훅 서명 확인** RPC(ADR-014 결정 4, 비밀 원문 미노출, fail-closed) 통과 후 `CP-20`에 전달. 타임스탬프 허용 폭 **±5분**. `E-53` `UNIQUE(workspace_id, trigger_id, event_key_lookup)` 7일 중복 차단. 크기 상한 검증 후 즉시 202 반환하고 비동기 큐잉. 발신자 주소가 소유자와 같아도 `owner`로 승격 금지 |

### 2.2 접수 관문 7단계 순서 (`F-305`, `QA-03`)

모든 Trigger는 아래 7단계를 순서대로 통과해야 Run(`E-55`)을 생성한다.

1. **`GP-1` 입력 검사**: `guard` `inspect` RPC로 요청 글(또는 사건 본문)을 검사한다. `D-C4` 비밀 입력 시 가리고 연결 화면을 안내하며, `guard` 미응답 시 접수 거부(fail-closed).
2. **Agent 구성 상태 및 일시 정지 확인(`OD-73`, `OD-95`)**: `CP-16` 원본 조회 응답에 포함된 `agent.status`와 `CP-21`의 `app.agent_run_state`(`E-61`)를 모두 확인한다.
   - 운영 Run: `agent.status == 'on' && !paused`일 때만 수락.
   - 시험 실행(`is_test == true`): `(agent.status == 'on' || agent.status == 'off') && !paused`일 때만 수락.
   - `draft`, `deleting`, `paused == true`는 모두 거부.
3. **자율 수준 깨우기 제약(`OD-07`)**: `UT-02`, `UT-04`, `F-303` 자동 Trigger는 실효 자율 수준이 `L0`이면 거부하고 `E-54`에 사유 기록.
4. **한도 및 자기 트리거 방지(`F-318`, `UC-403 E1`)**: `E-60` 하루 Run/비용 한도와 감시 자기 쓰기 재기동(직전 60초 내 동일 agent가 쓴 대상 변경) 여부를 검사한다.
5. **무캐시 `live` / `Pin` 원본 조회(`QA-03`, `ADR-007` 결정 3)**: `internal/api/core/revisionread`로 `CP-16` 원본 DB에서 `live` 이름표 또는 Trigger `Pin`을 매번 직접 읽는다(프로세스 메모리 캐시 0). Pin된 Brain 버전이 내용 삭제되었으면 `live`로 폴백하지 않고 Trigger를 쉬게 한 뒤 알린다(`OD-129`).
6. **`CP-19` `D-41` 조립 및 고정**: `BrainAssembler.Assemble`을 호출하여 `assembled_hash`, `brain_version_id`, `workspace_policy_version_id`, `safety_policy_edition`, `always_ask_edition`을 Run에 영구 고정한다.
7. **단일 트랜잭션 커밋**: 같은 workspace RLS 트랜잭션 안에서 `E-54` 접수 기록 + `E-55` Run(`status='queued'`, `lease_generation=0`) + `ops.workspace_job`(`kind='step_run'`)을 함께 INSERT하고 `pg_notify('ddk_job_ready', ws_id)`를 발행한다.

### 2.3 Go 인터페이스 시그니처

```go
package intake

import (
	"context"
	"time"

	"github.com/0xmhha/duckduck/internal/id"
)

type TriggerKind string

const (
	TriggerUserRequest TriggerKind = "user_request" // UT-01
	TriggerSchedule    TriggerKind = "schedule"     // UT-02
	TriggerWebhook     TriggerKind = "webhook"      // F-303
	TriggerWatch       TriggerKind = "watch"        // UT-04
)

type WatchCaps struct {
	MaxDuration      time.Duration `json:"max_duration"`      // 1h ~ 90d, 기본 30d
	CheckInterval    time.Duration `json:"check_interval"`    // >= 5m, 기본 15m
	MaxCostMicros    int64         `json:"max_cost_micros"`   // <= 30_000 KRW 환산, 기본 3_000
}

type IntakeRequest struct {
	WorkspaceID    id.WorkspaceID
	AgentID        id.AgentID
	TriggerID      *id.TriggerID
	TriggerKind    TriggerKind
	ActorAccountID *id.AccountID // owner 발신 시에만 non-nil
	ConversationID *id.ConversationID
	ScheduledAt    *time.Time    // UT-02 고유 키용
	EventKey       string        // F-303 중복 제거용
	PayloadText    string
	IsTest         bool
	ExplicitRevID  *id.RevisionID // 시험 실행 대상 지정 시
}

type IntakeService interface {
	AcceptTrigger(ctx context.Context, req IntakeRequest) (*IntakeReceipt, error)
	ProcessScheduleCheck(ctx context.Context, wsID id.WorkspaceID, triggerID id.TriggerID, scheduledAt time.Time) error
	ProcessWatchCheck(ctx context.Context, wsID id.WorkspaceID, triggerID id.TriggerID) error
	ResumeWatch(ctx context.Context, wsID id.WorkspaceID, triggerID id.TriggerID, actor id.AccountID) error
}
```

---

## 3. CP-21: 내구 Run 실행기

패키지: `github.com/0xmhha/duckduck/internal/role/engine/internal/executor`

### 3.1 9단계 동작 흐름 (`OD-01`)

`CP-21`은 고정된 9단계 Flow를 실행하며, `7. Result`에서 추가 행동이 필요하면 `4. Think`로 복귀하여 반복한다(`F-308`, `F-401`).

```mermaid
flowchart LR
    T["1. Trigger (CP-20)"] --> IG["2. Intake guard (GP-1 + guard Block)"]
    IG --> CX["3. Context (CP-36, GP-2)"]
    CX --> TH["4. Think (CP-19 D-41, GP-3 + CP-09)"]
    TH -->|Tool 호출| AG["5. Action guard (guard Block + GP-4 + CP-22)"]
    AG -->|통과/승인| AC["6. Act (CP-27/CP-25, GP-5)"]
    AC --> RS["7. Result (GP-6 + guard Block)"]
    RS -->|반복 필요| TH
    TH -->|최종 응답| RP["8. Respond (guard Block + GP-7 + CP-33/32)"]
    RP --> RC["9. Record (GP-8 + CP-10/11/12 + RunEnd/KeyDestroy)"]
```

### 3.2 Run 10상태 및 Step 8상태 기계 (`F-306`, `OD-43`, `OD-115`)

#### Run 상태 기계 (`app.run.status`)

```mermaid
stateDiagram-v2
    [*] --> queued : "CP-20 접수"
    queued --> running : "임대 획득"
    queued --> stopped : "즉시 멈춤 / 취소"
    queued --> expired : "대기 30분 초과"

    running --> waiting_approval : "CP-22 승인 필요 / 정책 견줄 수 없음"
    running --> waiting_takeover : "직접 입력 대기 (M2)"
    running --> blocked : "GP-3/4/5/7 가드 차단 (F-310)"
    running --> stopping : "즉시 멈춤 / 한도 도달 (실행 중 Action 정리)"
    running --> stopped : "즉시 멈춤 / 사이트 차단(OD-126) / 앞 대화 누락(OD-141)"
    running --> completed : "Respond + Record 완료"
    running --> failed : "모델 전체 장애 / 저장본 손상 / 출력 형식 3회 오류"

    waiting_approval --> running : "승인 및 직전 확인 통과"
    waiting_approval --> stopped : "거절 / 즉시 멈춤 / 강화 Policy 금지"
    waiting_approval --> expired : "대기 기한 만료 (F-314)"

    waiting_takeover --> running : "직접 입력 완료"
    waiting_takeover --> stopped : "취소 / 즉시 멈춤"
    waiting_takeover --> expired : "기한 만료"

    blocked --> running : "가려서 보내기 / 고쳐 쓰기 재검사 통과"
    blocked --> stopped : "보내지 않기 / 즉시 멈춤"
    blocked --> expired : "선택 기한 1시간 만료 (F-310)"

    stopping --> stopped : "실행 중 Action 정리 완료"

    completed --> [*]
    failed --> [*]
    stopped --> [*]
    expired --> [*]
```

- 종결 4상태(`completed`, `failed`, `stopped`, `expired`)에서는 어떤 전이도 허용하지 않으며, 정의되지 않은 전이 요청은 거부하고 오류 사건으로 기록한다.
- 모든 상태 전이 직전에 `app.run_checkpoint`(`E-58`)를 먼저 커밋한다.

#### Step 8상태 (`app.run_step.body.status`) 및 `unknown_outcome`

| Step 상태 | 화면 표기 | 허용 전이 | 비고 |
|---|---|---|---|
| `pending` | 대기 | `running`, `skipped` | 초기 생성 상태 |
| `running` | 실행 중 | `waiting_approval`, `waiting_takeover`, `blocked`, `succeeded`, `failed` | `lease_generation` 펜싱 하에 실행 |
| `waiting_approval` | 승인 대기 | `running`, `skipped` | 임대 해제(`QA-06`) |
| `waiting_takeover` | 직접 입력 대기 | `running`, `skipped` | M2 활성화 |
| `blocked` | 차단됨 | `running`, `skipped`, (종결) | `OD-126` 사이트 차단은 `blocked`로 종결 |
| `succeeded` | 완료 | 없음 (종결) | 정상 종료 |
| `failed` | 실패 / **`unknown_outcome=true`면 "결과 모름"** | 없음 (종결) | 바깥 쓰기 전송 후 응답 수신 전 장애 시 `unknown_outcome=true`(`OD-115`)로 표시해 중복 재실행 방지(`SR-26`) |
| `skipped` | 하지 않음 | 없음 (종결) | 거절·만료·정책 금지·취소 시 |

### 3.3 `SKIP LOCKED` 임대, `lease_generation` 펜싱 및 대기 자원 해제 (`ADR-003`, `QA-04`, `QA-06`, `QA-21`)

1. **작업 꺼내기 (`queue_picker` 역할)**:
   - `CP-37` 워커는 `queue_picker` DB 계정(오직 `ops.workspace_job`의 꺼내기 평문 컬럼 `SELECT` 및 `lease_owner`/`lease_expires_at`/`lease_generation` `UPDATE`만 권한 부여, `target_ref` 조회 불가)으로 아래 질의를 실행한다.
   - 조건: `finished_at IS NULL AND run_at <= now() AND (lease_owner IS NULL OR lease_expires_at < now())`. SaaS 환경에서는 최근 처리된 `workspace_id` 뒤로 라운드로빈 정렬하여 테넌트 공정성을 보장한다(`TH-35`).
   - `FOR UPDATE SKIP LOCKED LIMIT 1`로 잠근 뒤 `lease_owner = instance_id`, `lease_expires_at = now() + interval '30 seconds'`, `lease_generation = lease_generation + 1`을 갱신한다.
   - 새 작업은 `LISTEN ddk_job_ready`로 즉시 깨우고, 신호 유실 대비 1초 폴링을 병행한다(`ADR-003` 결정 10).
2. **임대 갱신 및 `lease_generation` 펜싱 (`QA-21`)**:
   - 작업을 획득한 뒤 `engine` DB 역할 + 해당 `workspace_id` RLS 문맥으로 전환하여 `target_ref`를 읽고, `app.run.lease_generation`을 새 세대 번호로 원자적 갱신한다.
   - 백그라운드 하트비트 고루틴이 **10초마다** `lease_expires_at`을 +30초 연장한다. 갱신 실패(DB 단절, 다른 실행기 선점) 시 즉시 해당 Run의 `context.CancelFunc`을 호출해 스스로 손을 뗀다.
   - `app.run`, `app.run_step`, `app.run_checkpoint`의 **모든 쓰기 SQL**은 `WHERE workspace_id = $1 AND id = $2 AND lease_generation = $3` 조건을 강제하며, `rows_affected == 0`이면 `ErrLeaseFenced`를 반환하고 즉시 중단한다.
3. **체크포인트 4대 지점 및 재시작 복구 (`F-307`, `QA-04`)**:
   - `E-58`(`app.run_checkpoint`) 기록 지점: (1) Run 상태 전이 직전, (2) Model 응답 직후, (3) 바깥 쓰기 Action 시작 직전 및 결과 수신 직후, (4) `GP-6` Result 검사 직후.
   - `E-58`은 workspace DEK로 암호화하며, **`D-53`/`D-55`/`D-C4`를 절대 저장하지 않는다**(`OD-154`, `OD-156`).
   - 이어받은 실행기는 6대 점검(무결성 해시, 일시 정지, Plugin 회수, 대기 기한, 수명 한도, 결과 미확정 Action)을 통과한 뒤 다음 단계부터 재개한다. 바깥 쓰기는 `idempotency_key = RunID + ":" + StepID` (`E-59`)를 `egress`/Tool에 전달하며, 시작 기록은 있으나 결과가 없는 Action은 멱등 조회로 상태를 확인하거나 불가 시 `unknown_outcome=true`로 종결하여 사용자에게 알린다.
4. **대기 중 자원 해제 (`QA-06`)**:
   - `waiting_approval`, `waiting_takeover`, `blocked` 진입 시 체크포인트 커밋 + `ops.workspace_job`(`kind='deadline'`, `run_at=expires_at`) 등록 + 현재 `step_run` 작업 `finished_at=now()`로 완료 처리 후 **실행기 임대와 고루틴을 즉시 반환**한다.
   - 따라서 대기 중인 Run 1,000개가 쌓여도 실행기 임대 점유는 0개다. 샌드박스는 `CP-25`가 15분 유휴 후 회수한다.

### 3.4 Model 호출 장애 전환(`F-309`, `QA-15`), 즉시 멈춤(`F-324`, `QA-07`), Run 종료 파기(`QA-19`), 공유 Outbox(`OD-162`)

1. **Model 호출 및 대체 순서 (`F-309`, `QA-15`)**:
   - 고정 revision의 `think` 슬롯 `model` Block을 `priority` 오름차순으로 순회한다.
   - workspace가 허용하지 않은 제공자(`D-03`)는 건너뛴다(`SR-25`).
   - 각 제공자 호출 전 반드시 해당 제공자 기준으로 **`guard` `GP-3` 검사 및 Ed25519 판정 증표 발급**을 수행한다(대체 Model 전환 시에도 100% 재검사).
   - `GP-3`이 차단하면 장애가 아니므로 대체 Model로 넘기지 않고 `blocked`(`F-310`)로 전이한다.
   - `CP-09`(`egress`) 호출 응답 타임아웃은 **120초**, 일시 오류(429/5xx/네트워크 끊김)는 지수 백오프로 최대 2회 재시도 후 다음 Model로 전환한다. 스트림 중간 끊김 시 부분 응답을 폐기한다.
2. **즉시 멈춤 <5초 (`F-324`, `QA-07`)**:
   - 범위: `agent` 단일 / `workspace` 전체 / `platform`(Plugin 회수·설치본 관리자).
   - 실행 순서: (1) `app.agent_run_state`(`E-61`)에 `paused=true`, `pause_reason`, `paused_by`를 먼저 커밋(신규 접수 0건 보장), (2) `pg_notify('ddk_run_cancel', json_payload)` 즉시 브로드캐스트, (3) 각 `engine` 인스턴스가 `LISTEN` 수신 시 로컬 활성 Run 맵에서 해당 `context.CancelFunc` 즉시 호출, (4) `queued`/대기 Run을 `stopped`로 일괄 전이하고 열린 `E-62`는 `cancelled`, `E-64`는 `closed`로 닫음, (5) `running` Run은 다음 Model/Tool 호출 진입 직전마다 `E-61`과 `ctx.Err()`를 재확인해 **5초 이내 신규 Model/Tool 호출 0건**을 달성한다.
   - 멈춤 경로는 Model·가드·외부 서비스 장애 중에도 독립 동작한다.
3. **Run 종료 알림 및 Run 키 폐기 (`QA-19`, `DP-04`, `ADR-015` 결정 3·6)**:
   - Run이 종결 4상태(`completed`, `failed`, `stopped`, `expired`) 중 하나에 도달하면:
     1. 기억 후보 전달: `status == 'completed' && !is_test`일 때만 `CP-35`(`F-906`)에 기억 후보를 넘기고, 그 외는 폐기한다(`OD-134`).
     2. `app.run_checkpoint`(`E-58`) 물리 삭제.
     3. `internal/api/guard/runend` RPC로 `guard`에 Run ID 전달 → `guard`가 `E-69`/`E-71` 삭제 및 해당 Run ID 후속 검사 영구 거부.
     4. `internal/api/keys/engine` RPC(요청 21번)로 `CP-06`(`keys`)에 `E-19` Run 키 즉시 폐기 요청(키 백업 미포함이므로 진행 중 뜬 백업에서도 `D-53`/`D-55` 복호화 0건).
4. **공유 `outboxappend` 트랜잭션 쓰기 (`internal/lib/outboxappend`, `OD-162`, `OD-168`)**:
   - `CP-21`이 `app.run` 상태나 응답 조각을 커밋하는 **동일 DB 트랜잭션** 안에서 `outboxappend.Append(ctx, tx, dekProvider, event)`를 호출한다.
   - `OD-168` 1번 수정 적용: `ops.realtime_event` 삽입 직전 `SELECT pg_advisory_xact_lock(hashtextextended(recipient_account_id::text, 0))`을 획득하여 수신 계정별 `IDENTITY` `seq` 할당 순서와 커밋 순서를 직렬화한다. 이를 통해 SSE 재연결(`Last-Event-ID`) 시 이벤트 누락을 원천 차단한다.
   - `grade == 'D-C3'`인 사건은 본문 조각을 싣지 않고 `source_ref` 원본 참조만 담아 24시간 사본 노출을 방지한다(`architecture.md` 3.4절).

### 3.5 Go 인터페이스 시그니처

```go
package executor

import (
	"context"

	"github.com/0xmhha/duckduck/internal/id"
	"github.com/0xmhha/duckduck/internal/lib/outboxappend"
)

type RunStatus string

const (
	RunQueued          RunStatus = "queued"
	RunRunning         RunStatus = "running"
	RunWaitingApproval RunStatus = "waiting_approval"
	RunWaitingTakeover RunStatus = "waiting_takeover"
	RunBlocked         RunStatus = "blocked"
	RunStopping        RunStatus = "stopping"
	RunCompleted       RunStatus = "completed"
	RunFailed          RunStatus = "failed"
	RunStopped         RunStatus = "stopped"
	RunExpired         RunStatus = "expired"
)

type StepStatus string

const (
	StepPending         StepStatus = "pending"
	StepRunning         StepStatus = "running"
	StepWaitingApproval StepStatus = "waiting_approval"
	StepWaitingTakeover StepStatus = "waiting_takeover"
	StepBlocked         StepStatus = "blocked"
	StepSucceeded       StepStatus = "succeeded"
	StepFailed          StepStatus = "failed"
	StepSkipped         StepStatus = "skipped"
)

type RunMarks struct {
	ExternalRead   bool     `json:"external_read"`
	SensitiveRead  bool     `json:"sensitive_read"`
	SuspiciousRead bool     `json:"suspicious_read"`
	AllowedDests   []string `json:"allowed_destinations"`
}

type RunExecutor interface {
	ExecuteLeasedRun(ctx context.Context, wsID id.WorkspaceID, runID id.RunID, leaseGen int64) error
	WakeupRun(ctx context.Context, wsID id.WorkspaceID, runID id.RunID, leaseGen int64, reason WakeupReason) error
	ExpireWaitingRun(ctx context.Context, wsID id.WorkspaceID, runID id.RunID, waitKind string) error
	EmergencyStop(ctx context.Context, req EmergencyStopRequest) (*StopSummary, error)
	LiftPause(ctx context.Context, wsID id.WorkspaceID, agentID id.AgentID, actor id.AccountID) error
}

type OutboxWriter interface {
	AppendInTx(ctx context.Context, tx DBTx, ev outboxappend.Event) (int64, error)
}
```

---

## 4. CP-22: 행동 판정 및 승인

패키지: `github.com/0xmhha/duckduck/internal/role/engine/internal/approval`

### 4.1 위험 등급 및 매번 묻는 행동 표 (`D-93`, `F-311`)

모든 바깥 Tool 호출(읽기 포함)은 Action이다(`OD-08`). 위험 등급은 3단계(`read`, `reversible_write`, `irreversible_write`)이며, 출처 우선순위는 (1) 플랫폼 고정값 → (2) Verification 확인 Plugin 값(revision 고정 digest) → (3) 확인된 사이트 선언 → (4) 미상 시 `irreversible_write` + `unknown_write`(fail-closed)다. Model 설명이나 Tool 설명 텍스트로 등급을 낮추는 것은 금지한다(`SR-37`).

**`D-93` 매번 묻는 행동 표 (`platform.always_ask_action_edition`, `E-67`)**:

| 행동 종류 | 코드 (`action_kind`) | 적용 대상 예시 | 매번 묻는 행동 | 허용 승인 범위 |
|---|---|---|---|---|
| 돈이 나가는 일 | `money_out` | 구매/주문 확정, 결제, 송금, 결제 토큰 발급, 비용 발생 예약 확정, 외부 서비스 요금제 변경(`OD-117`) | 항상 예 | `once` 전용 |
| 영구 삭제 | `permanent_delete` | 메일 영구 삭제, 파일 영구 삭제, 계정 해지 | 항상 예 | `once` 전용 |
| 권한과 Secret 변경 | `permission_or_secret_change` | 외부 연결 범위 확장, 비밀번호 변경 | 항상 예 | `once` 전용 |
| Plugin 설치 | `plugin_install` | 마켓에서 Plugin 설치 | 항상 예 | `once` 전용 |
| 외부 발송 | `external_send` | 메일·메신저·공개 게시·외부 양식 제출 | `E-63` 미등록 **처음 보는 수신자**면 예 | 처음 보는 수신자: `once` 전용; 기승인 수신자: 4범위 가능 |
| 알 수 없는 쓰기 | `unknown_write` | 선언 없는 사이트 양식 제출/클릭, 메타 누락 쓰기 | 항상 예 | `once` 전용 |
| 표시 없음 | `none` | 위 6종에 해당하지 않는 일반 행동 | 아니오 | 4범위 가능 |

`D-93` 조회 장애 시 모든 쓰기 Action을 매번 묻는 행동으로 간주한다(fail-closed).

### 4.2 실효 자율 수준(`L0`~`L3`) 및 외부/민감 읽음 덧씌우기 (`F-312`, `OD-07`, `OD-50`, `OD-76`, `OD-130`)

Action guard 단계의 결정적 평가 순서는 아래와 같다.

1. **실효 자율 수준 계산**:
   `effective = min(brain_policy.autonomy_level, workspace_cap, tool.max_autonomy_level)`
   - `workspace_cap`이 설정되지 않아 비어 있으면(`nil`) 상한 없음으로 간주한다(`OD-130`).
   - `brain_policy`, `workspace_cap`, `tool` 상한 중 **하나라도 조회 실패하면 무조건 `L0`**(fail-closed).
   - `workspace_cap`은 Action마다 재조회하여 Run 도중 관리자가 낮추면 다음 Action부터 즉시 반영한다(Run 중 상향은 금지).
2. **Policy 금지 확인**: `ActionRuleBundle.DeniedActions`에 일치하면 즉시 `deny`(승인으로도 해제 불가).
3. **기본 자율성 매트릭스**:
   - `D-93` 매번 묻는 행동: `L0`~`L3` 모두 `require_approval`.
   - `read`: `L0`~`L3` 모두 `allow` (단 5번 민감 읽음 규칙 적용 가능).
   - `reversible_write`: `L0`/`L1`은 `require_approval`, `L2`/`L3`은 `allow`.
   - `irreversible_write`: `L0`~`L2`는 `require_approval`, `L3`은 `ActionRuleBundle.AutoAllowedActions` 명시 일치 시만 `allow`, 그 외 `require_approval`.
4. **외부 읽음 덧씌우기 (`SR-11`, `OD-76`)**: `RunMarks.ExternalRead == true`이면 **`L3`를 포함한 모든 수준**에서 외부 발송(`external_send`), 자기 계정 밖 쓰기, `irreversible_write`를 `require_approval`로 강제 상향한다.
5. **민감 읽음 덧씌우기 (`OD-50`, `OD-77`, `OD-95`)**: Run이 저장소·연결 계정·기억·자료·대화 이력·로그인 브라우저·Plugin 저장 영역(`D-71`)에서 `D-C2` 이상 데이터를 읽으면 `RunMarks.SensitiveRead = true`를 영구 점등한다(이번 Run 시작 사용자 요청 글과 비로그인 공개 웹 페이지는 제외). 점등 후 `RunMarks.AllowedDests`(고정 revision Tool 선언 서비스 도메인 + 이 Run 승인 목적지) 밖으로 나가는 Action은 **읽기 포함** 모두 `require_approval`로 상향한다.
6. **범위 승인 대조 (`OD-45`, `OD-88`, `OD-130`)**: 판정이 `require_approval`이고 `D-93` 매번 묻는 행동이 아닐 때만 아래 4범위 승인 기록을 대조해 통과 여부를 결정한다.

### 4.3 4가지 승인 범위 및 실행 직전 정준 인자 해시 검증 (`OD-43`, `OD-45`, `OD-130`, `QA-20`)

| 범위 코드 | 적용 단위 및 조건 | 본인 재확인(`D-78`) | 저장소 / 비고 |
|---|---|---|---|
| `once` | 현재 Action 1건만 | 불필요 | `D-93` 및 `F-442` 출처 규칙 위반 시 유일 선택지 |
| `this_run` | 동일 `run_id`, `tool`, `action_kind`, `recipient/destination` | 불필요 | `E-58` 저장본. `ExternalRead`/`SensitiveRead` 점등 이전 승인은 점등 이후 덮기 불가 |
| `site_until` | 동일 `agent_id`, `tool`, `action_kind`, **동일 `host`(하위 도메인 별개) + 동일 `recipient`(받는 곳)**, 최대 **7일**(`CHECK expires_at <= created_at + interval '7 days'`) | **필수** (`CP-03` 검증, 실패 시 `once`로 임의 하향 금지) | `app.site_grant`(`E-66`, `action_kind IN ('external_send','none')`). 지침 층 아님(`OD-79`). `ExternalRead`는 덮되 `SensitiveRead`는 덮지 못한다 |
| `always` | 이번 Action은 `once` 실행 + `CP-18`에 Policy 변경 요청(`auto_allowed_actions` 추가) → 새 `BrainVersion` 생성 | **필수** (`CP-18` `F-215`) | 진행 중 Run 소급 적용 금지 |

**실행 순서 및 인자 해시 검증 (`OD-43`, `QA-20`, `F-313`)**:
1. `CP-21`이 `guard`에 `GP-4` 검사 요청 → `guard`가 가린 미리보기와 `approval_fingerprint`(정준 인자의 `jcs-nfc-sha256-v1` 해시) 및 판정 반환.
2. `CP-22`가 실제 인자(Model 요약 사용 금지, `SR-13`)와 `approval_fingerprint`로 `app.approval_request`(`E-62`, `status='open'`) 생성 → Run `waiting_approval` 전환 → 임대 해제.
3. 사용자가 인증된 앱 세션 승인함(`SR-61`)에서 `approve` / `approve_edited` / `reject` / `cancel` 결정 제출. `approve_edited` 시 수정된 인자(`provenance='owner'`)를 `GP-4`에 재검사하며, 가드가 값을 가리거나 변형한 경우 기존 요청을 닫고 변형된 값으로 새 승인 카드를 발행한다(`OD-43`).
4. 깨어난 뒤 **실행 직전 5대 검증**: (a) 결정자 권한(`SR-03`), (b) 기한 내 도착(`F-314`), (c) 미정지·한도 잔여·Plugin 미회수, (d) **현재 실행 인자의 `jcs-nfc-sha256-v1` 해시 == `E-62.approval_fingerprint`**, (e) **낡은 정책 재확인(`OD-129`, `OD-139`)**.
5. (d) 인자 해시 불일치 시 실행하지 않고 `E-62.status = 'closed_used'`로 닫은 뒤 새 승인 요청을 생성한다.

### 4.4 대기 깨어남 시 낡은 정책 재확인 (`OD-129`, `OD-137`, `OD-139`)

`waiting_approval`, `waiting_takeover`, `blocked` 상태에서 깨어난 Run은 실행 직전 `CP-18`의 `ComparePoliciesForWakeup`을 호출한다.
- **현재 `live` / 현재 `D-40`이 더 엄격함 (`StricterCurrent`)**: `CP-19.ReassembleRulesOnly`로 행동 규칙 묶음만 재조립해 `E-58.woken_policy`에 저장한다(prompt 글 및 고정 revision 번호 불변). 강화된 규칙이 현재 Action을 금지하면 실행하지 않고 Step `skipped`, Run `stopped`(이유 코드 `"policy_changed"`)로 종료한다.
- **고정 판이 더 엄격함 (`StricterPinned`)**: 고정 판 유지. 대기 중 발생한 정책 완화는 절대 소급 적용하지 않는다.
- **견줄 수 없음 (`Incomparable` 또는 조회/판정 장애 fail-closed)**: 기존 승인을 실행하지 않고 `E-62.status = 'closed_used'`로 닫은 뒤, 견줄 수 없는 항목과 양측 값을 담은 `once` 범위 새 승인 카드를 발행한다(`OD-136`). 사용자가 계속 진행을 승인하면 `CP-19.ReassembleRulesOnly(merge_incomparable)` 결과(**자율 수준 `L0` + 양측 한도의 최솟값 + 양측 금지 규칙 합집합**, `OD-139`)를 Run 종료까지 적용한다.

### 4.5 Go 인터페이스 시그니처

```go
package approval

import (
	"context"
	"time"

	"github.com/0xmhha/duckduck/internal/id"
)

type RiskLevel string

const (
	RiskRead              RiskLevel = "read"
	RiskReversibleWrite   RiskLevel = "reversible_write"
	RiskIrreversibleWrite RiskLevel = "irreversible_write"
)

type ActionKind string

const (
	ActionMoneyOut         ActionKind = "money_out"
	ActionPermanentDelete  ActionKind = "permanent_delete"
	ActionPermSecretChange ActionKind = "permission_or_secret_change"
	ActionPluginInstall    ActionKind = "plugin_install"
	ActionExternalSend     ActionKind = "external_send"
	ActionUnknownWrite     ActionKind = "unknown_write"
	ActionNone             ActionKind = "none"
)

type ApprovalScope string

const (
	ScopeOnce      ApprovalScope = "once"
	ScopeThisRun   ApprovalScope = "this_run"
	ScopeSiteUntil ApprovalScope = "site_until"
	ScopeAlways    ApprovalScope = "always"
)

type VerdictKind string

const (
	VerdictAllow           VerdictKind = "allow"
	VerdictRequireApproval VerdictKind = "require_approval"
	VerdictDeny            VerdictKind = "deny"
)

type PreExecVerifyRequest struct {
	WorkspaceID      id.WorkspaceID
	RunID            id.RunID
	ApprovalID       id.ApprovalID
	CurrentArgs      map[string]any
	PinnedBrainID    id.BrainVersionID
	PinnedWsPolicyID *id.WorkspacePolicyVersionID
}

type ActionApprovalService interface {
	ClassifyAction(ctx context.Context, wsID id.WorkspaceID, agentID id.AgentID, call ToolCallMeta) (*ActionClassification, error)
	EvaluateAction(ctx context.Context, req ActionEvalRequest) (*ActionVerdict, error)
	CreateApprovalRequest(ctx context.Context, req CreateApprovalInput) (id.ApprovalID, error)
	SubmitDecision(ctx context.Context, wsID id.WorkspaceID, approvalID id.ApprovalID, actor id.AccountID, decision DecisionInput) error
	VerifyBeforeExecution(ctx context.Context, req PreExecVerifyRequest) (*PreExecVerifyResult, error)
	RevokeSiteGrant(ctx context.Context, wsID id.WorkspaceID, agentID id.AgentID, grantID id.SiteGrantID, actor id.AccountID) error
	CreateBlockChoice(ctx context.Context, req CreateBlockChoiceInput) (id.BlockChoiceID, error)
	SubmitBlockChoice(ctx context.Context, wsID id.WorkspaceID, choiceID id.BlockChoiceID, actor id.AccountID, selected BlockChoiceAction) error
}
```

---

## 5. CP-27: Plugin 실행 호스트

패키지: `github.com/0xmhha/duckduck/internal/role/engine/internal/pluginhost`

### 5.1 어댑터 아키텍처 (`ADR-005`)

`CP-21`은 오직 단일 계약 `PluginHost.ExecuteTool(ctx, req)`만 호출한다. 실행 방식과 MCP 규격 변경은 어댑터 뒤에 숨긴다(`OD-13`).

1. **`declarative` 어댑터 (M0)**:
   - 실행 코드 없음. 검증된 manifest의 HTTP 요청 템플릿에 인자를 바인딩하고, Secret 슬롯에는 `D-58` 대리 값(placeholder)만 채워 `internal/api/egress/delegated`로 `egress`(`CP-26`)의 "맡긴 요청" 입구에 전달한다. `egress`가 `GP-5` 통과 후 대상 호스트 일치 시에만 `CP-07` 진짜 Secret을 주입한다(`DP-09`).
2. **`container` 어댑터 (M0)**:
   - `internal/api/sandboxd/exec`로 `sandboxd`(`CP-25`)에 `plugin_exec` 프로파일 격리 공간 및 MCP stdio 서버 기동을 요청한다(이미지 digest 고정 `SR-36`, `F-504` 수명 단위 격리).
   - `sandboxd`가 중계하는 `io.ReadCloser`/`io.WriteCloser` 앞에 **줄 단위 JSON-RPC 2.0 프레임 검증 필터**(개행 경계, 최대 줄 크기 1 MiB, 유효 JSON-RPC 객체, 비-MCP stdout 잡음 즉시 차단)를 끼운 뒤 MCP Go SDK(`IOTransport`)로 연결한다(`ADR-005` 결정 3).
   - `stderr`는 `CP-11` 가리기 규칙을 통과시켜 운영 로그로만 남긴다.
   - `D-63` 설치본 격리 상태가 `no_isolation`이면 실행을 거부한다(fail-closed, `OD-65`, `OD-166`).
3. **`remote_mcp` (P1) / `wasm` (P2)**: 동일 `ToolAdapter` 인터페이스 슬롯을 예약하며 M0에서는 `ErrAdapterNotEnabled`를 반환한다.

### 5.2 호출별 실행 직전 확인 (`F-610`, `QA-13`, `QA-20`, `OD-160`)

Tool 호출 1건마다 실행 어댑터 진입 직전 아래 두 관문을 **모두** 통과해야 한다.

1. **`GP-4` Ed25519 판정 증표 검증 (`QA-20`, `ADR-015` 결정 4)**:
   - `req.Proof`가 없거나, `guard_point != "GP-4"`, `workspace_id`/`run_id`/`step_id` 불일치, `now() > expires_at`(30초 TTL), 또는 `jcs-nfc-sha256-v1(req.CanonicalArgs) != req.Proof.PayloadHash`이면 즉시 거부한다.
   - 서명 키 `key_id`가 로컬 메모리에 없으면 `internal/api/keys/engine`(요청 12번)으로 `keys`에서 공개키를 온디맨드 조회하여 `ed25519.Verify`를 수행한다(`OD-160`).
2. **Plugin 실행 확인 (`core` `CP-28` RPC, `QA-13`, `ADR-005` 결정 6)**:
   - 캐시 키: `(workspace_id, agent_revision_id, plugin_id, market_name, version, package_digest, tool_name)`.
   - 캐시 미스 시 `internal/api/core/pluginverify`로 `CP-28`에 질의(하드 타임아웃 **2초**, 장애 시 실행 거부 fail-closed).
   - `CP-28` 응답 검증 항목: (a) 서명 및 `package_digest` 고정 일치(`D-64`, `SR-36`), (b) 회수 목록 사본 유효 시간 **5분 이내** 및 `state == 'published'`(단 설치본 내장 기본 Block은 망 분리 환경에서 최초 미수신 허용, 수신된 목록에 등재되면 차단 `OD-145`), (c) `Consent`(`D-65`)가 해당 Tool Permission 전체를 포함(`SR-34`), (d) 연결 범위 유효.
   - **30초 캐시 + `LISTEN/NOTIFY` 즉시 무효화 (`OD-160`)**: 정상 응답은 최대 **30초**만 재사용한다. `CP-28`이 Consent를 거두거나 `CP-29`가 회수 상태를 바꾸는 트랜잭션에서 `NOTIFY ddk_plugin_invalidation, '<plugin_or_consent_id>'`를 발행하고, 모든 `engine` 인스턴스가 `LISTEN` 수신 즉시 해당 캐시 항목을 폐기한다. 거짓 `NOTIFY`는 캐시 폐기와 재질의만 유발하므로 보안 약화가 없다.

### 5.3 Plugin/Workspace 저장 영역 (`D-71`, `app.plugin_storage_item`, `OD-59`, `OD-140`)

- 범위: `(workspace_id, plugin_install_id)` 단위 격리, `written_by_agent` 평문 컬럼으로 Agent 삭제 시 해당 Agent 작성분만 정밀 삭제(`OD-162`).
- 쓰기 규칙: `GP-8` 검사로 Secret(`D-C4`) 형식 저장을 원천 차단하고(`DP-08`), `grade`(하한 `D-C2`), `provenance`, `suspicion`을 반드시 기록한다.
- 읽기 및 오염 전파 규칙(`OD-140`, `DP-01`): 동일 workspace의 다른 Agent가 항목을 읽을 때 저장 시 기록된 `grade`, `provenance`, `suspicion`을 **그대로 이어받아** `ToolResult` 메타데이터에 싣는다. `CP-21`과 `CP-22`는 이를 근거로 `ExternalRead`/`SensitiveRead`를 점등하고 가드 판정에 사용한다. 표지가 누락되거나 훼손된 레코드는 반환을 거부한다(fail-closed).

### 5.4 Go 인터페이스 시그니처

```go
package pluginhost

import (
	"context"

	"github.com/0xmhha/duckduck/internal/api/guard/inspect"
	"github.com/0xmhha/duckduck/internal/id"
)

type ToolExecRequest struct {
	WorkspaceID     id.WorkspaceID
	AgentID         id.AgentID
	RevisionID      id.RevisionID
	RunID           id.RunID
	StepID          id.StepID
	PluginID        string
	MarketName      string
	PluginVersionID id.PluginVerID
	PackageDigest   [32]byte
	ToolName        string
	CanonicalArgs   []byte               // jcs-nfc-sha256-v1 입력과 동일 바이트
	IdempotencyKey  string               // RunID:StepID
	GP4Proof        inspect.VerdictProof // 필수 Ed25519 서명 증표
	ProxySecrets    map[string]string    // 대리 값(D-58) 참조만, 진짜 Secret 금지
	IsTest          bool
}

type ToolExecResult struct {
	OutputJSON    []byte
	Grade         string
	Provenance    []string
	Suspicion     bool
	ConnectionRef *id.ConnectionID
	Simulated     bool
}

type PluginHost interface {
	ExecuteTool(ctx context.Context, req ToolExecRequest) (*ToolExecResult, error)
	ReadStorage(ctx context.Context, wsID id.WorkspaceID, installID id.PluginInstallID, key string) (*StorageItem, error)
	WriteStorage(ctx context.Context, wsID id.WorkspaceID, installID id.PluginInstallID, agentID id.AgentID, item StorageWriteInput) error
	InvalidateVerifyCache(targetID string)
}
```

---

## 6. CP-36: Context 묶기

패키지: `github.com/0xmhha/duckduck/internal/role/engine/internal/ctxpack`

### 6.1 결정적 토큰 예산 배분 및 병합 규칙 (`F-908`, `F-911`, `F-912`)

1. **토큰 예산 계산**:
   - 총 Context 예산 = `ModelMaxInputTokens * 40%` (한도 미상 시 보수적 최소 기본값 4,096 토큰).
   - 버킷 기본 몫: **대화 이력 30% / 기억 20% / 자료 50%**.
   - 앞 버킷에서 미사용된 잔여 토큰은 다음 버킷(대화 → 기억 → 자료)으로 결정적 이월한다.
2. **후보 수집 및 `GP-2` 청크별 전수 검사**:
   - 대화 이력(`CP-33`): 삭제되었거나 잊기 표시(`exclude_from_context`)가 붙은 메시지 제외, 24시간 만료 첨부는 `"지워진 임시 자료"` 표지 부착.
   - 기억(`CP-35`): `(workspace_id, agent_id, actor_account_id)` 범위에서 `status='active'`이고 `expires_at > now()`인 항목만 수집(정리 작업 미실행 상태에서도 만료 항목 자동 배제). `preference`와 `reference`로 분리.
   - 자료(`CP-34`): 고정 revision의 `context` 슬롯에 꽂힌 `knowledge` Block별 권한 필터링(`F-904`) 검색 결과 수집. 질의 임베딩을 외부 제공자에 요청하는 경우 반드시 `GP-3`을 거친다(`OD-38`).
   - **청크별 `GP-2` 검사**: 수집된 모든 후보 조각을 Priority와 무관하게 빠짐없이 `guard` `GP-2`에 전달한다. `GP-2`는 자리표시자 무력화(`OD-131`), 인증번호/재설정 링크 가리기(`OD-48`), `D-C3` 가명 처리, `D-C4` 제거, 숨은 지시 `suspicion` 표시를 수행한다. `GP-2`가 차단한 청크는 폐기한다.
3. **Priority 순 결정적 패킹 (`R-08`, `OD-12`)**:
   - 대화 이력: 최신 메시지부터 역순 채우기, 초과분은 `E-107` 이전 대화 요약으로 대체(원본 메시지 삭제/30일 `D-C3` 치환으로 무효화된 요약은 제외).
   - 기억: `preference` 우선 → `reference` 관련도 내림차순, 임계 관련도 미만은 예산이 남아도 제외(최소 수집 원칙).
   - 자료: `context` 슬롯 `knowledge` Block의 **`priority` 오름차순** → 동일 Block 내 관련도 내림차순 → 동률 시 `chunk_id` 바이트 사전순. 동일 입력·동일 상태에서 100% 동일한 묶음을 생성한다(`TC-911-2`).
4. **구획 분리 및 표시 전파 (`OD-37`, `OD-77`)**:
   - 패킹 결과는 오직 Model 입력의 **참고 구획(Reference Section)**에만 배치하며, 지침 구획(Brain 7계층)과 요청 구획에는 절대 넣지 않는다.
   - 자료 조각은 무조건 `provenance = external`을 강제한다(`OD-37`). 출처 표지가 누락된 모든 항목은 `external`로 취급한다(`DP-01`).
   - 포함된 항목 중 `external`이 1건 이상이면 `PackedContext.ExternalRead = true`, `D-C2` 이상이 1건 이상이면 `PackedContext.SensitiveRead = true`를 설정해 `CP-21`/`CP-22`로 전달한다.

### 6.2 앞 대화 누락 시 Fail-Closed 중단 (`OD-141`)

- 대화 Trigger(`UT-01`, `F-301`)로 시작된 Run에서 아래 둘 중 하나가 발생하면 `PackedContext.MissingPriorHistory = true`를 반환한다.
  1. `CP-33` 대화 이력 조회가 실패하거나 타임아웃됨.
  2. `guard` `GP-2` 검사 장애/타임아웃으로 후보 0건 fail-closed 처리됨.
- `CP-21`은 `TriggerKind == TriggerUserRequest && MissingPriorHistory`이면 **Think 단계(Model 호출)에 진입하지 않고 즉시 Run을 `stopped`(이유 코드 `"missing_prior_history"`)로 종료**하고 사용자에게 `"다시 시도"`를 안내한다(`TC-308-14`).
- 반면 예약(`UT-02`), 외부 이벤트(`F-303`), 감시(`UT-04`) Run은 이전 대화 맥락에 의존하지 않으므로 `MissingPriorHistory` 사유를 Run 기록에 남기고 기억·자료 없이 계속 진행한다(`OD-141`).

### 6.3 Go 인터페이스 시그니처

```go
package ctxpack

import (
	"context"

	"github.com/0xmhha/duckduck/internal/id"
)

type PackRequest struct {
	WorkspaceID       id.WorkspaceID
	AgentID           id.AgentID
	RevisionID        id.RevisionID
	RunID             id.RunID
	StepID            id.StepID
	TriggerKind       string
	ActorAccountID    *id.AccountID
	ConversationID    *id.ConversationID
	QueryText         string
	ModelMaxTokens    int
	KnowledgeBlocks   []KnowledgeSlotRef // Priority 오름차순 정렬 완료
}

type PackedContext struct {
	ConversationChunks  []TaggedChunk
	PreferenceMemories  []TaggedChunk
	ReferenceMemories   []TaggedChunk
	KnowledgeChunks     []TaggedChunk
	UsedItemIDs         []string // D-08 Run 기록용 (내용 본문 비저장)
	DroppedCounts       map[string]int
	ExternalRead        bool
	SensitiveRead       bool
	SuspiciousRead      bool
	MissingPriorHistory bool // true + UT-01 -> CP-21 fail-closed 중단 (OD-141)
	DegradedReasons     []string
}

type ContextPacker interface {
	Pack(ctx context.Context, req PackRequest) (*PackedContext, error)
}
```

---

## 7. 실패 계약 (Failure Contracts)

| 시나리오 | 발생 CP | 오류 코드 | Fail-Closed 동작 |
|---|---|---|---|
| 예약 예정 시각 30분 초과 지연 | `CP-20` | `SKIP_SCHEDULE_LATE` | Run 미생성, `E-54`에 건너뛰기 기록, 다음 미래 예정 시각 계산 |
| 웹훅 서명 검증기(`egress`) 장애 / 서명 불일치 | `CP-20` | `ERR_WEBHOOK_AUTH_FAILED` | 사건 폐기, Run 0건, 위조 시 감사 로그 기록(`SR-59`) |
| 감시 중 사이트 차단 화면 / CAPTCHA 탐지 | `CP-20`, `CP-21` | `STOP_SITE_BLOCKED` | 재시도 0건, Step `blocked` 종결, Run `stopped`(연속 실패 미산입 `OD-130`), 감시 중지 및 1회 알림(`OD-126`, `SR-67`) |
| `engine` 실행 중 임대 상실 / 세대 불일치 | `CP-21` | `ERR_LEASE_FENCED` | DB 쓰기 0행 영향, 로컬 고루틴 즉시 종료, 정상 임대 보유 실행기만 진행(`QA-21`) |
| 바깥 쓰기 결과 미확정 상태에서 프로세스 종료 | `CP-21` | `STEP_UNKNOWN_OUTCOME` | 재기동 시 `E-59` 멱등 조회 → 불가 시 `unknown_outcome=true`로 종결(중복 쓰기 금지 `QA-04`) |
| `D-93` / `workspace_cap` / Policy 조회 실패 | `CP-22` | `FALLBACK_AUTONOMY_L0` | 실효 자율 수준 `L0`, 모든 쓰기를 매번 묻는 행동으로 강제 |
| 실행 직전 인자 해시 != 승인 지문 | `CP-22` | `ERR_APPROVAL_ARGS_MISMATCH` | 실행 거부, `E-62` `closed_used` 닫기, 새 승인 카드 발행(`OD-43`, `QA-20`) |
| 깨어난 Run 정책 비교 불가(`Incomparable`) / 장애 | `CP-21`, `CP-22` | `ERR_WAKEUP_POLICY_INCOMPARABLE` | Action 미실행, `once` 확인 카드 발행, 계속 승인 시 `L0` + 최소 한도 + 금지 합집합(`OD-139`) |
| `GP-4` 증표 없음 / 만료 / 서명·해시 불일치 | `CP-27` | `ERR_INVALID_GP4_PROOF` | 어댑터 호출 0건, 실행 즉시 거부(`QA-02`, `QA-20`) |
| `CP-28` Plugin 실행 확인 2초 타임아웃 / 회수 | `CP-27` | `ERR_PLUGIN_VERIFY_FAILED` | 실행 거부. `revoked`/`suspended`면 Run `stopped`(`QA-13`) |
| `container` MCP stdio 비정상 JSON / 크기 초과 | `CP-27` | `ERR_MCP_PROTOCOL_VIOLATION` | 호출 실패, 샌드박스 종료, `engine` 프로세스 생존 |
| 대화 Run 앞 대화 조회 또는 `GP-2` 실패 | `CP-36`, `CP-21` | `STOP_MISSING_PRIOR_HISTORY` | Model 호출 0건, Run `stopped` + `"다시 시도"` 안내(`OD-141`) |

---

## 8. 소유 테이블, PG 역할 및 RLS 매트릭스

모든 `app.*` 및 `ops.*` 테이블은 `ENABLE ROW LEVEL SECURITY` + `FORCE ROW LEVEL SECURITY`를 적용한다. `engine` 역할은 가드 DB에 `CONNECT` 권한 자체가 없다.

| 엔티티 | 테이블명 | 주인 CP | 앱 DB 역할 권한 | `queue_picker` / `retention` 권한 | 주요 고유 제약 및 인덱스 |
|---|---|---|---|---|---|
| `E-52` | `app.trigger_state` | `CP-20` | `engine`: CRUD | `retention`: 평문 `SELECT`, `DELETE`, `MAINTAIN` | `UNIQUE(workspace_id, trigger_id)`, 부분 색인 `(workspace_id, next_fire_at)` |
| `E-53` | `app.processed_event` | `CP-20` | `engine`: CRUD | `retention`: 평문 `SELECT`, `DELETE`, `MAINTAIN` | `UNIQUE(workspace_id, trigger_id, event_key_lookup)`, 7일 보존 |
| `E-54` | `app.intake_record` | `CP-20` | `engine`: CRUD | `retention`: 평문 `SELECT`, `DELETE`, `MAINTAIN` | `UNIQUE(workspace_id, trigger_id, scheduled_at)` (`QA-22`), 90일 보존 |
| `E-55` | `app.run` | `CP-21` | `engine`: CRUD | `retention`: 평문 `SELECT`, `DELETE`, `MAINTAIN` | `lease_generation` 펜싱 컬럼, `CHECK(status IN (10상태))`, 30일 `D-C3` 부분 색인 |
| `E-56` | `app.run_step` | `CP-21` | `engine`: CRUD | `retention`: 평문 `SELECT`, `DELETE`, `MAINTAIN` | `UNIQUE(workspace_id, run_id, seq)`, 30일 `D-C3` 부분 색인 |
| `E-57` | `app.tool_call` | `CP-21` | `engine`: CRUD | `retention`: 평문 `SELECT`, `DELETE`, `MAINTAIN` | `UNIQUE(workspace_id, run_id, seq)`, `idempotency_key_id ON DELETE SET NULL` |
| `E-58` | `app.run_checkpoint` | `CP-21` | `engine`: CRUD | `retention`: 평문 `SELECT`, `DELETE`, `MAINTAIN` | `UNIQUE(workspace_id, run_id)`, Run 종결 즉시 물리 삭제 |
| `E-59` | `app.idempotency_record` | `CP-21` | `engine`: CRUD | `retention`: 평문 `SELECT`, `DELETE`, `MAINTAIN` | `UNIQUE(workspace_id, key, args_hash)`, 90일 보존 |
| `E-60` | `app.limit_counter` | `CP-21` | `engine`: CRUD | `retention`: 평문 `SELECT`, `DELETE`, `MAINTAIN` | `UNIQUE NULLS NOT DISTINCT(workspace_id, counter_scope, scope_ref, window_start)` |
| `E-61` | `app.agent_run_state` | `CP-21` | `engine`: CRUD | `retention`: 평문 `SELECT`, `DELETE`, `MAINTAIN` | `UNIQUE(workspace_id, agent_id)`, 일시 정지 상태 |
| `E-62` | `app.approval_request` | `CP-22` | `engine`: CRUD | `retention`: 평문 `SELECT`, `DELETE`, `MAINTAIN` | `CHECK(status IN (7상태))`, `WHERE status='open'` 부분 색인 |
| `E-63` | `app.approved_recipient` | `CP-22` | `engine`: CRUD | `retention`: 평문 `SELECT`, `DELETE`, `MAINTAIN` | `UNIQUE(workspace_id, agent_id, recipient_lookup)` (HMAC) |
| `E-64` | `app.block_choice_request` | `CP-22` | `engine`: CRUD | `retention`: 평문 `SELECT`, `DELETE`, `MAINTAIN` | `CHECK(status IN ('waiting','chosen','expired','closed'))` |
| `E-65` | `app.undo_info` | `CP-21` | `engine`: CRUD | `retention`: 평문 `SELECT`, `DELETE`, `MAINTAIN` | `undo_until` 만료 |
| `E-66` | `app.site_grant` | `CP-22` | `engine`: CRUD | `retention`: 평문 `SELECT`, `DELETE`, `MAINTAIN` | `CHECK(expires_at <= created_at + interval '7 days')`, `CHECK(action_kind IN ('external_send','none'))`, `(host_lookup, recipient_lookup, tool_lookup)` 부분 색인 |
| `E-67` | `platform.always_ask_action_edition` | `CP-22` | `engine`: `SELECT`, `migrator`: `INSERT` | 없음 | 플랫폼 불변 판 (`D-93`) |
| `E-68` | `app.guard_verdict` | `CP-21` | `engine`: CRUD | `retention`: 평문 `SELECT`, `DELETE`, `MAINTAIN` | 원문 없음, 판정/규칙 참조만 저장 |
| `E-98` | `app.plugin_storage_item` | `CP-27` | `engine`: CRUD | `retention`: `written_by_agent` 포함 `SELECT`, `DELETE`, `MAINTAIN` | `grade >= 'D-C2'`, `written_by_agent` 평문 FK (`OD-162`) |
| `E-111` | `ops.workspace_job` | `CP-37` | `core`/`engine`: CRUD | `queue_picker`: 꺼내기 칸 `SELECT` + 임대 3칸 `UPDATE`만 (`target_ref` 차단) | `WHERE finished_at IS NULL` 부분 색인, 완료 7일 보존 |
| `E-112` | `ops.realtime_event` | `CP-02` (`outboxappend` 예외) | `engine`: **`INSERT`만** (`realtime_event_engine_append` 정책) | `retention`: 평문 `SELECT`, `DELETE`, `MAINTAIN` | `UNIQUE(recipient_account_id, seq)`, **OD-168**: 수신 계정 단위 `pg_advisory_xact_lock`, 24시간 보존 |

---

## 9. 요구사항·보안·품질·데이터 보호 추적 표

| 추적 ID | 분류 | 충족 메커니즘 (M-05) |
|---|---|---|
| `QA-03`, `ADR-007` | 품질 | `CP-20` 접수 관문의 무캐시 `CP-16` 원본 `live`/Pin 조회 |
| `QA-04`, `QA-21`, `ADR-003` | 품질 | `SKIP LOCKED` 30초 임대 + 10초 갱신 + `lease_generation` 조건부 쓰기 펜싱 + 4대 체크포인트 + `RunID:StepID` 멱등 키 + `unknown_outcome` |
| `QA-06` | 품질 | 대기 상태(`waiting_approval`, `waiting_takeover`, `blocked`) 진입 시 체크포인트 커밋 후 임대/고루틴 즉시 해제 + 기한 작업(`deadline`) 전환 |
| `QA-07`, `F-324` | 품질 | `E-61` DB 커밋 + `NOTIFY` 2중 취소 신호로 5초 내 신규 Model/Tool 호출 0건 |
| `QA-13`, `SR-07`, `SR-34`, `SR-36` | 보안/품질 | `CP-27` 호출별 `CP-28` 실행 확인(2초 fail-closed, 30초 캐시 + `LISTEN/NOTIFY` 즉시 폐기, 서명·digest·회수·Consent 확인) |
| `QA-15`, `SR-25`, `SR-27` | 품질/보안 | `model` Slot `exclusive` 120초·2회 재시도 폴백, 전환 시 `GP-3` 100% 재검사, 가드 차단 시 폴백 금지 |
| `QA-19`, `DP-04` | 보호/품질 | Run 종결 시 `E-58` 삭제 + `guard` `runend` 알림 + `keys` 요청 21번 Run 키 폐기(`engine`은 Run 키 복호화 불가 `OD-156`) |
| `QA-20`, `SR-10`, `SR-13` | 보안/품질 | `GP-4` Ed25519 증표 검증(`CP-27`) + 실행 직전 정준 인자 해시 == 승인 지문 대조(`CP-22`, `OD-43`) |
| `QA-22`, `OD-26` | 품질/기능 | `E-54` `(workspace_id, trigger_id, scheduled_at)` 고유 제약 + 30분 지연 스킵 + 감시 3대 하드 상한 |
| `SR-11`, `SR-12`, `OD-50`, `OD-76` | 보안 | `D-93` 매번 묻기 + `L3` 포함 외부 읽음 덧씌우기 + `D-C2+` 민감 읽음 목적지 제한 + `site_until` 호스트+수신자 이중 결합(`OD-130`) |
| `SR-26`, `OD-129`, `OD-139`, `OD-141` | 보안 | 낡은 정책 더 엄격한 쪽 강제 및 `incomparable` 시 `L0`+최소한도+금지합집합, 앞 대화 누락 대화 Run 즉시 중단 |
| `SR-59`, `TH-41`, `OD-164` | 보안 | `F-303` 웹훅 `egress` 서명 검증 + ±5분 창 + 7일 중복 차단 + 무조건 `external` 표지 |
| `DP-01`, `DP-08`, `OD-140` | 보호 | `D-71` Plugin 저장소 Secret 차단 및 Agent 간 `grade`/`provenance`/`suspicion` 무손실 전파 |
| `OD-162`, `OD-168` | 아키텍처 | `outboxappend` 단일 트랜잭션 쓰기 + 수신 계정 `pg_advisory_xact_lock` 직렬화 |

---

## 10. 자동화 검증 테스트 설계

| 테스트 함수 (패키지) | 매핑 ID | 검증 내용 및 통과 기준 |
|---|---|---|
| `TestScheduleUniqueDedupeAnd30MinSkipQA22` (`intake`) | `QA-22`, `TC-302-1`~`6` | 동일 `(trigger_id, scheduled_at)` 동시 50회 호출 시 Run 1건, 엔진 40분 중단 후 복구 시 건너뛰기 기록 및 몰아 실행 0건, 1분 주기 거부 |
| `TestWatchHardCapsAndSiteBlockStop` (`intake`) | `TC-304-1`~`12`, `OD-26`, `OD-126` | 3대 상한 누락 거부, `false->true` 엣지 1회 기동, CAPTCHA/차단 화면 감지 즉시 중지 및 재시도 0건, 재개 시 잔여 기간/비용 유지 |
| `TestWebhookSignatureAndExternalForceF303` (`intake`) | `TC-303-1`~`6`, `SR-59`, `OD-164` | 서명 불일치·±5분 초과·중복 `event_key` 100% 차단, 소유자 사칭 발신자도 `external` 고정 |
| `TestCrashRecoveryAndIdempotencyQA04` (`executor`) | `QA-04`, `TC-307-1`~`8` | Model 응답 직후·쓰기 직전·쓰기 직후 100회 강제 종료 후 재기동 시 완료 Step 재실행 0건, 동일 멱등 키 중복 쓰기 0건, 미확정 쓰기 `unknown_outcome=true` |
| `TestMultiEngineLeaseFencingQA21` (`executor`) | `QA-21`, `ADR-003` | `engine` 3인스턴스로 Run 500건 실행 중 1대 강제 종료. 동시 Step 실행 0건, 구 세대 `lease_generation` 지연 쓰기 100% 실패 |
| `TestWaitingRunsZeroLeasesAndGoroutinesQA06` (`executor`) | `QA-06` | `waiting_approval` Run 1,000건 생성 후 활성 임대 0개, 고루틴 증가량 0 검증 |
| `TestEmergencyStopUnder5SecondsQA07` (`executor`) | `QA-07`, `F-324` | 실행 중 Run 10개 대상 즉시 멈춤 후 5초 경과 시점부터 신규 Model/Tool 호출 0건, 열린 `E-62` 전부 `cancelled` |
| `TestRunEndKeyDestroyAndBackupUnreadableQA19` (`executor`) | `QA-19`, `DP-04` | Run 진행 중 가드 DB 백업 후 Run 완료. `E-58` 0건, `runend` 호출 완료, 백업 복원 시 `E-69`/`E-71` 복호화 성공 0건 |
| `TestOutboxAdvisoryLockMonotonicSeqOD168` (`outboxappend`) | `OD-168`, `OD-162` | 동일 수신 계정 대상 동시 트랜잭션 100건 커밋 지연 주입 시 SSE `Last-Event-ID` 폴링 이벤트 누락 0건, `D-C3` payload 평문 조각 0건 |
| `TestAutonomyMatrixAndMarksOverlay` (`approval`) | `TC-311-1`~`9`, `TC-312-1`~`17`, `OD-50`, `OD-76` | `L0`~`L3` x 7규칙 전수 검증, `L3`+외부 읽음 승인 강제, `D-C2+` 민감 읽음 후 미등록 호스트 읽기 승인 강제, `workspace_cap` 장애 시 `L0` |
| `TestApprovalPreExecArgHashAndSiteGrantScope` (`approval`) | `QA-20`, `OD-43`, `OD-130`, `TC-313` | 승인 후 인자 1바이트 변조 시 실행 0건 + `closed_used` + 재승인, `site_until` 동일 호스트 타 수신자/하위 도메인 시 재승인, `D-93`에 비-`once` 범위 거부 |
| `TestWakeupStalePolicyStricterAndIncomparable` (`approval`, `executor`) | `TC-307-9`~`14`, `OD-129`, `OD-139` | 대기 중 완화 미소급, 강화 규칙 즉시 금지, 혼재(`incomparable`) 시 Action 보류 + 계속 승인 시 `L0`·최소한도·금지합집합 적용 |
| `TestPluginVerifyCacheNotifyAndGP4ProofQA13` (`pluginhost`) | `QA-13`, `QA-20`, `ADR-005` | GP-4 증표 누락/만료/해시불일치 실행 0건, `NOTIFY` 수신 시 즉시 차단, `LISTEN` 단절 시 30초 후 차단, `core` 중단 시 실행 0건, `D-71` 타 Agent 읽기 시 `D-C3`/`external` 표지 전파 |
| `TestMCPStdioFuzzMalformedLines` (`pluginhost`) | `ADR-005` 확인 4 | 깨진 JSON, 2 MiB 초과 줄, stdout 비-JSON 잡음 주입 퍼징 시 `engine` 패닉 0건 및 호출 실패 반환 |
| `TestContextPackPriorityAndMissingHistoryOD141` (`ctxpack`) | `TC-911-1`~`12`, `TC-308-14`, `OD-141` | Priority 순 예산 패킹 100회 결정성, `GP-2` 장애 시 청크 0건, `UT-01` 앞 대화 누락 시 Model 호출 0건 및 `stopped`, `UT-02`는 계속 진행 |
