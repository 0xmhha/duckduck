# M-04 상세 모듈 설계: 조립, Brain, 리비전 및 시험 비교

- 모듈 ID: `M-04`
- 담당 구성 요소: `CP-15`(agent와 조립), `CP-16`(revision과 이름표), `CP-17`(시험과 비교), `CP-18`(Brain 편집과 버전), `CP-19`(Brain assembler)
- 배치 역할: `core`(`CP-15`, `CP-16`, `CP-17`, `CP-18`), `engine`(`CP-19`)
- 기준 설계: `decisions.md`(OD-01~OD-15, OD-34~OD-45, OD-73~OD-79, OD-114~OD-139, OD-163~OD-172), `architecture.md`(CP-15~CP-19), `ADR-007`, `ADR-022`, `ADR-023`, `ADR-024`, `ADR-026`, `ADR-032`, `ADR-039`, `physical-schema.md`, `dependency-policy.md`
- 마일스톤 범위(OD-163, OD-164): M0 실동작 핵심 수직 스택 전체 + M0 승격 기능(`F-103` agent 삭제, `F-203` 고급 텍스트 편집기, `F-212` Brain 버전 Diff)

---

## 1. 모듈 개요 및 코드 경계

### 1.1 구성 요소 책임 요약

| CP | 이름 | 역할 | 담당 주요 Feature | 소유 데이터 자산 / 엔티티 |
|---|---|---|---|---|
| `CP-15` | agent와 조립 | `core` | `F-101`, `F-102`, `F-103`(M0 승격), `F-104`, `F-110`, `F-111`, `F-120`~`F-125`, `F-130`~`F-132`, `F-140` | `D-04`/`E-30`, `E-31`, `D-26`/`E-51`, `D-27`/`E-29`, `D-28`/`E-35`, `D-31`/`E-37`, `E-38`, `D-33`/`E-39` |
| `CP-16` | revision과 이름표 | `core` | `F-141`, `F-142`, `F-144`, `F-145`, `F-146` | `D-06`/`E-32`, `D-29`/`E-33`, `E-34` |
| `CP-17` | 시험과 비교 | `core` | `F-150`, `F-151`, `F-217` (P1: `F-133`, `F-152`, `F-218`, `F-219`) | `D-30`/`E-36`, `D-35`/`E-42`, `D-36`/`E-43`, `E-44`, `D-37`/`E-45` |
| `CP-18` | Brain 편집과 버전 | `core` | `F-201`, `F-202`, `F-203`(M0 승격), `F-208`, `F-209`, `F-210`, `F-211`, `F-212`(M0 승격), `F-213`, `F-214`, `F-215`, `F-216` (P1: `F-207`, `F-223`) | `D-05`/`E-40`, `D-34`/`E-41`, `D-38`/`E-46`, `D-39`/`E-47`, `D-40`/`E-48` |
| `CP-19` | Brain assembler | `engine` | `F-204`, `F-206` (P1: `F-205`) | `D-41`/`E-49`, `D-42`/`E-50` |

### 1.2 Go 패키지 구조 및 의존 방향

`dependency-policy.md` 7.4절과 `OD-165`, `OD-167`에 따라 모듈 코드는 아래 경로에 배치한다. `tools/archcheck`가 `go list -deps -test -json`으로 경계를 CI에서 강제한다.

```text
github.com/0xmhha/duckduck/
├── internal/id/                                     # 범위별 강타입 식별자 (WorkspaceID, AgentID, RevisionID 등)
├── internal/lib/canonicaljson/                      # jcs-nfc-sha256-v1 구현 (OD-165, Go 1.26)
├── internal/api/core/revisionread/                  # engine -> core: 무캐시 live/Pin/Revision/Brain 원본 조회 계약
├── internal/api/core/policycompare/                 # engine -> core: 깨어난 Run 정책 비교(F-215 동작 10) 계약
├── internal/api/engine/testrun/                     # core(CP-17) -> engine(CP-21): 시험 실행(dry-run) 접수 계약
├── internal/api/engine/runcontrol/                  # core(CP-15/18) -> engine(CP-21): 삭제 전 Run 중지 및 사본 삭제 계약
├── internal/api/guard/inspect/                      # core(CP-15/18) -> guard(CP-23): GP-9 저장/게시 검사 계약
├── internal/api/guard/safetyread/                   # engine(CP-19) -> guard(CP-24): 플랫폼 안전 정책(E-73) 읽기 계약
├── internal/role/core/internal/assembly/            # CP-15: Agent CRUD, Slot/Kind 짝표, Priority, 템플릿, F-103 삭제
├── internal/role/core/internal/revision/            # CP-16: 불변 Revision, 이름표(live/latest/candidate), Pin, Rollback
├── internal/role/core/internal/evaltest/            # CP-17: 시험 실행(F-150), 블라인드 A/B 비교(F-151)
├── internal/role/core/internal/brain/               # CP-18: 양식/텍스트 편집, GP-9 검증, Diff, F-215 구조적 완화 재확인
└── internal/role/engine/internal/assembler/         # CP-19: 7계층 프롬프트 조립, 행동 규칙 병합, E-49 캐시
```

의존 방향 불변식은 아래와 같다.
1. `internal/role/core/internal/...`는 `internal/role/engine/internal/...`를 직접 import하지 않는다. `CP-18`의 미리 보기(`F-204` 동작 8)와 글 Diff(`F-212` 동작 5)는 순수 결정적 렌더링 로직을 공유하는 `internal/lib/brainrender` 패키지(DB/네트워크 의존 0)를 통해 실행한다.
2. `CP-15`~`CP-18`은 `CP-05`(DB/암호화), `CP-03`(재확인 증표 검증), `CP-04`(역할 검사), `CP-10`(감사 로그), `CP-13`(삭제 조정자), `CP-28`/`CP-29`(설치·동의·회수 읽기), `CP-32`(알림 사건)만 같은 `core` 역할 공개 인터페이스로 호출한다.
3. `CP-19`는 `engine` 역할에 위치하며 `core`의 테이블(`app.brain_version`, `app.agent_revision` 등)을 SQL로 직접 읽지 않고 `internal/api/core/revisionread` 계약으로만 입력을 받는다.

---

## 2. CP-15: Agent 및 LEGO Block 조립

패키지: `github.com/0xmhha/duckduck/internal/role/core/internal/assembly`

### 2.1 6종 Block Kind와 9개 Slot 및 짝 표(D-33)

플랫폼은 6종 Block kind(`trigger`, `knowledge`, `model`, `tool`, `guard`, `channel`)와 9개 고정 Flow Slot을 정의한다(`OD-01`, `OD-11`, `OD-12`, `OD-36`, `F-120`). `Skill`과 `Policy`는 Block이 아니라 Brain 구성 요소이며 조립 화면에서는 `Think` 슬롯 옆 Brain 카드로 표시한다. 짝 표는 배포물에 포함되며 `core` 기동 시 `migrator`가 `platform.slot_table_edition`(`E-39`)에 불변 판으로 적재한다.

| Slot (코드) | 화면 이름 | 허용 Block Kind | Slot Mode | Priority 의미 (`R-08`) | 플랫폼 필수 가드와 순서 (`F-401`, `OD-03`) |
|---|---|---|---|---|---|
| `trigger` | 시작 | `trigger` | `bail` (사건별 중복 제거 후 Trigger별 독립 Run 기동) | 동일 외부 사건에 여러 Trigger가 매칭될 때 평가 및 중복 제거 우선순위 | 없음 (`GP-1`이 접수 관문에서 선행) |
| `intake_guard` | 들어오는 내용 검사 | `guard` | 가림 `waterfall` + 판정 `merge` (전체 실행, 최엄격 판정) | 검사 체인 실행 순서 (낮은 순위도 건너뛰지 않는다) | 플랫폼 `GP-1` **뒤** 실행 |
| `context` | 기억과 자료 | `knowledge` | `merge` (예산 내 병합) | 토큰 예산 부족 시 보존 우선순위 (높은 순위 Block 조각 우선 유지) | 플랫폼 `GP-2`가 후보 조각마다 검사 |
| `think` | 생각 | `model` | `exclusive` (단일 주 모델 + 장애 대체 목록) | 1순위가 주 모델, 2순위 이하가 장애 시 대체 순서 (`F-309`) | 플랫폼 `GP-3`이 호출 직전 검사 |
| `action_guard` | 행동 전 검사 | `guard` | `merge` (전체 실행, 최엄격 판정) | 검사 체인 실행 순서 | 플랫폼 `GP-4` **앞** 실행 |
| `act` | 행동 | `tool` | `merge` (Plugin `id` 네임스페이스 분리, 전체 노출) | 같은 `provides` 기능을 가진 Tool 사이 선호 순서 | 플랫폼 `GP-5`가 `egress`에서 실행 직전 검사 |
| `result` | 결과 | `guard` (전용, `OD-36`) | `waterfall` (순차 가림/검사) | 검사 체인 실행 순서 | 플랫폼 `GP-6` **뒤** 실행 |
| `respond` | 답하기 | `channel`, `guard` | `channel`: `exclusive`(단일) 또는 멀티 선택 병렬 송신; `guard`: `merge` | `channel`: 실패 시 대체 순서; `guard`: 검사 순서 | `guard`는 플랫폼 `GP-7` **앞** 실행 |
| `record` | 기록 | **꽂기 금지** (`OD-36`) | 플랫폼 전용 | 해당 없음 | 플랫폼 `GP-8` 고정 |

Slot Mode 4종의 정식 실행 계약은 아래와 같다.
1. `waterfall`: 앞 Block의 가림(redaction) 출력이 다음 Block의 입력으로 연쇄 전달된다. 다만 어떤 Block도 앞 Block 또는 플랫폼 가드의 `block` 판정을 완화하지 못한다(`OD-04`).
2. `bail`: 첫 번째로 일치·수락한 항목에서 단락(short-circuit)하여 동일 사건의 중복 트리거를 막는다.
3. `merge`: Slot 내 모든 활성 Block을 실행하고 결과를 결정적으로 병합한다(`guard`는 최엄격 판정 격자, `knowledge`는 예산·Priority 순 병합, `tool`은 네임스페이스 합집합).
4. `exclusive`: 최상위 Priority Block 1개만 기본 실행하고, 일시 장애 시 다음 Priority Block으로 폴백한다(`think`의 `model`, `respond`의 대체 `channel`). 단, 가드 차단은 장애가 아니므로 폴백하지 않는다(`QA-15`).

짝 표 판 변경 호환 규칙(`OD-61`): 짝 표 판 2가 배포되어 기존에 꽂힌 Block이 비호환이 되더라도 이미 `live`인 `AgentRevision`은 고정된 `slot_table_edition`(판 1)으로 계속 동작한다. 비호환 Block을 포함한 **새 revision 생성만 차단**한다. 보안 결함이 있으면 회수(`F-661`)로 즉시 차단한다.

### 2.2 Priority 재정렬 및 조립 검증 규칙

1. **Priority 재정렬(`R-08`, `F-130`, `F-132`)**: 같은 Slot에 꽂힌 Block의 `priority`는 1부터 시작하는 연속 정수다. Plugin manifest가 선언한 임의 순서 요구는 무시하며(`F-132`), 오직 사용자가 지정한 순서만 `app.block_placement`에 기록한다. Priority 변경은 조립 작업 사본(`E-35`)을 갱신하며, 적용 시 새 `AssemblySnapshot`(`E-30`)과 새 `AgentRevision`(`E-32`)을 생성한다(`OD-12`).
2. **플랫폼 필수 가드 불변(`OD-03`, `F-124`, `TH-26`)**: 플랫폼 가드는 Block이 아니며 Slot 배치 목록에 포함되지 않는다. 사용자가 `guard` Block의 Priority를 아무리 올려도 진입 지점(`GP-1`, `GP-6`)에서는 플랫폼 가드보다 앞서지 못하고, 출구 지점(`GP-4`, `GP-7`)에서는 플랫폼 가드보다 뒤에 놓이지 못한다.
3. **적용 전 검증(`F-125`)**: `ApplyWorkingCopy` 호출 시 서버는 아래 6가지를 모두 검증한다.
   - 모든 `(kind, slot)` 쌍이 최신 `platform.slot_table_edition`에 허용된다.
   - `think` 슬롯에 활성 `model` Block 1개 이상, `respond` 슬롯에 활성 `channel` Block 1개 이상이 배치된다.
   - 꽂힌 모든 Plugin 버전이 `CP-29`에서 `revoked`/`suspended`가 아니며 `CP-28`의 `app.plugin_install` 및 유효 `app.plugin_consent`가 존재한다.
   - `guard` kind Block manifest에 외부 네트워크 목적지 선언이 없다(`OD-94`).
   - 모든 Block 설정 자유 글 필드가 `guard`의 `GP-9`(저장 검사)를 통과하여 Secret(`D-C4`)과 무력화되지 않은 자리표시자가 없다(`F-123`, `OD-131`).
   - 완화 조립 변경(`OD-74`: 기존 `live` 대비 `guard` Block 제거/비활성화 또는 기존에 없던 권한 범위를 요구하는 Block 추가) 여부를 판정하고, 완화이면 `CP-03` 재확인 증표(`D-78`)를 검증한다.

### 2.3 Agent 생명주기 및 승격된 F-103 연쇄 삭제

Agent의 구성 상태(`app.agent.status`)는 실행 엔진의 일시 정지(`app.agent_run_state.paused`)와 분리한다(`OD-73`, `OD-125`).

```mermaid
stateDiagram-v2
    [*] --> draft : "F-101 생성 / F-110 템플릿 복사"
    draft --> off : "F-141 첫 AgentRevision 저장"
    off --> on : "F-104 켜기 (5대 조건 통과)"
    on --> off : "F-104 끄기 / 소유자 변경으로 연결 비움"
    draft --> deleting : "F-103 삭제 확인"
    off --> deleting : "F-103 삭제 확인"
    on --> deleting : "F-103 삭제 확인"
    deleting --> off : "30일 유예 내 소유자 복원"
    deleting --> [*] : "30일 유예 만료 후 물리 삭제 완료"
```

1. **켜기(`off -> on`) 5대 필수 조건(`F-104`)**: (a) `live` revision 존재 및 내용 해시 일치, (b) 꽂힌 Block에 필요한 외부 연결(`E-13`) 모두 `connected`, (c) 모든 Block의 `Consent`(`E-92`) 유효, (d) `live` revision 내 `revoked`/`suspended` Plugin 0건, (e) `E-61` 일시 정지 `paused == false`. 하나라도 미충족이거나 조회 실패 시 켜기를 거부한다(fail-closed). 켜기 동작은 `E-61` 일시 정지를 해제하지 않는다(`OD-73`).
2. **편의 설정(`D-27`, `OD-35`, `OD-114`, `OD-138`)**: 아바타 및 `approval_wait_timeout`(승인 대기 시간)은 `app.agent.body.settings`에 저장하며 변경 시 새 Brain version이나 Agent revision을 생성하지 않는다. 피해를 막는 한도(Run 비용 한도 등)는 `CP-18` Brain Policy에만 둔다.
3. **승격된 Agent 삭제(`F-103`, `OD-162`, `OD-164`)**:
   - 소유자 또는 관리자가 확인 창을 통과하면 즉시 `app.agent.status = 'deleting'`, `delete_requested_at = now()`로 갱신하고 기본 목록에서 숨긴다. 이 시점부터 `CP-20` 접수 관문은 운영 Run과 시험 실행을 모두 거부한다(`OD-73`, `OD-95`).
   - `CP-15`는 `internal/api/engine/runcontrol`로 `CP-21`에 해당 agent의 즉시 멈춤(`StopAgentForDelete`)을 요청한다. **실행 중 Run 정지가 확인되기 전에는 물리 삭제 단계로 진행하지 않는다.**
   - `CP-13` 삭제 조정자(`ADR-033`)를 통해 아래 자산을 연쇄 삭제하고 `D-94` 삭제 장부(`inst.deletion_ledger`)에 기록한다.
     - `CP-15` 자체: `E-29`, `E-30`, `E-31`, `E-35`, `E-51`(Pin 포함)
     - `CP-16`: `E-32`, `E-33`, `E-34`
     - `CP-17`: `E-36`, `E-42`, `E-43`, `E-44`, `E-45`
     - `CP-18`(`F-214`): `E-40`, `E-41`, `E-46`, `E-47`
     - `CP-19`: `E-49` 조립 결과 캐시
     - `CP-21`/`CP-22`(`F-324`): `E-52`~`E-68` + 지운 Run ID 목록을 `CP-13`에 반환하여 `CP-25`(`F-552`)가 `D-21` 산출물 연쇄 정리
     - `CP-27`/`CP-28`(`F-652`): 해당 agent의 `E-92` Consent 및 `E-98`(`written_by_agent = agent_id`) Plugin 저장 항목만 삭제
     - `CP-33`(`F-722`): 해당 agent의 `E-99` 대화 및 `E-100` 메시지
     - `CP-35`(`F-909`): 해당 agent의 `E-106` 기억, `E-107` 이전 대화 요약 및 파생 색인 조각
     - `CP-34`(`F-912`): `E-108` 자료 모음의 `agent_ids` 배열에서 해당 `agent_id`만 제거(자료 모음·문서 본체, workspace 설치 Plugin, 외부 서비스 연결은 보존)
   - 감사 로그(`E-24`)에는 내용 없이 `"agent_deleted"` 사건과 `agent_id`만 남긴다(`OD-19`). 30일 유예 내 복원 시 상태는 `off`로 되돌린다.

### 2.4 템플릿(`F-110`, `F-111`)

- 플랫폼 템플릿(`platform.template_edition`, `E-38`)은 `migrator`가 적재한다. M0에서는 R-19 감시/알림 템플릿 2종(가격 감시 알림, 웹 변경 감시 알림)과 공식 연동 템플릿(메일/일정 요약)을 제공한다(`OD-138`).
- 템플릿 생성(`F-111`) 및 Agent 복사(`F-102`) 시 기억(`D-11`), 대화(`D-07`), Run 기록(`D-08`), 자격증명 참조, 자료 모음 연결은 절대 포함하지 않으며(`F-912`), 내보내기 구조체는 `WorkspaceID`/`AgentID` 필드를 보유하지 못한다(`dependency-policy.md` 7.5절 표 8번).

### 2.5 Go 인터페이스 및 핵심 타입

```go
package assembly

import (
	"context"
	"time"

	"github.com/0xmhha/duckduck/internal/id"
)

type BlockKind string

const (
	KindTrigger   BlockKind = "trigger"
	KindKnowledge BlockKind = "knowledge"
	KindModel     BlockKind = "model"
	KindTool      BlockKind = "tool"
	KindGuard     BlockKind = "guard"
	KindChannel   BlockKind = "channel"
)

type SlotName string

const (
	SlotTrigger     SlotName = "trigger"
	SlotIntakeGuard SlotName = "intake_guard"
	SlotContext     SlotName = "context"
	SlotThink       SlotName = "think"
	SlotActionGuard SlotName = "action_guard"
	SlotAct         SlotName = "act"
	SlotResult      SlotName = "result"
	SlotRespond     SlotName = "respond"
	SlotRecord      SlotName = "record" // 꽂기 금지 (OD-36)
)

type SlotMode string

const (
	ModeWaterfall SlotMode = "waterfall"
	ModeBail      SlotMode = "bail"
	ModeMerge     SlotMode = "merge"
	ModeExclusive SlotMode = "exclusive"
)

type AgentStatus string

const (
	StatusDraft    AgentStatus = "draft"
	StatusOff      AgentStatus = "off"
	StatusOn       AgentStatus = "on"
	StatusDeleting AgentStatus = "deleting"
)

type PlacementSpec struct {
	Slot            SlotName       `json:"slot"`
	Kind            BlockKind      `json:"kind"`
	PluginVersionID id.PluginVerID `json:"plugin_version_id"`
	PackageDigest   [32]byte       `json:"package_digest"`
	Priority        int            `json:"priority"`
	Enabled         bool           `json:"enabled"`
	Config          map[string]any `json:"config"`
}

type AgentSettings struct {
	AvatarID           string        `json:"avatar_id"`
	ApprovalWaitWindow time.Duration `json:"approval_wait_window"`
}

type AssemblyService interface {
	CreateAgent(ctx context.Context, wsID id.WorkspaceID, ownerID id.AccountID, templateID *id.TemplateID) (*Agent, error)
	UpdateAgentSettings(ctx context.Context, wsID id.WorkspaceID, agentID id.AgentID, actor id.AccountID, s AgentSettings) error
	EnableAgent(ctx context.Context, wsID id.WorkspaceID, agentID id.AgentID, actor id.AccountID) error
	DisableAgent(ctx context.Context, wsID id.WorkspaceID, agentID id.AgentID, actor id.AccountID) error
	RequestDeleteAgent(ctx context.Context, wsID id.WorkspaceID, agentID id.AgentID, actor id.AccountID) (*DeleteImpactReport, error)
	RestoreDeletingAgent(ctx context.Context, wsID id.WorkspaceID, agentID id.AgentID, actor id.AccountID) error

	UpsertWorkingCopy(ctx context.Context, wsID id.WorkspaceID, agentID id.AgentID, editor id.AccountID, placements []PlacementSpec) (*WorkingCopy, error)
	ReorderSlot(ctx context.Context, wsID id.WorkspaceID, agentID id.AgentID, editor id.AccountID, slot SlotName, orderedPlacementIDs []id.PlacementID) (*WorkingCopy, error)
	ValidateWorkingCopy(ctx context.Context, wsID id.WorkspaceID, agentID id.AgentID, wcID id.WorkingCopyID) (*ValidationResult, error)
	FreezeSnapshot(ctx context.Context, wsID id.WorkspaceID, agentID id.AgentID, wcID id.WorkingCopyID) (*AssemblySnapshot, error)

	GetActiveSlotTable(ctx context.Context) (*SlotTableEdition, error)
	SetTriggerPin(ctx context.Context, wsID id.WorkspaceID, agentID id.AgentID, triggerID id.TriggerID, revID *id.RevisionID, revHash *[32]byte) error
}
```

---

## 3. CP-16: Revision 및 이름표

패키지: `github.com/0xmhha/duckduck/internal/role/core/internal/revision`

### 3.1 불변 AgentRevision 구조 및 내용 해시

`AgentRevision`(`E-32`, `app.agent_revision`)은 실행 시점에 고정되는 불변 스냅샷이다(`OD-10`, `ADR-007`, `ADR-022`).

1. **고정 대상 5요소**:
   - `assembly_snapshot_id`(`E-30`) 및 그 하위 `block_placement`(`E-31`, 각 Plugin 버전 ID + 32바이트 `package_digest` 포함)
   - `brain_version_id`(`E-40`) 및 `brain_source_hash`
   - `slot_table_edition`(`E-39`)
   - `trigger_settings_edition`(`E-51` 판 번호)
   - `number`: `(workspace_id, agent_id)` 내 단조 증가 정수(`r1`, `r2`, ...)
2. **내용 해시**: 위 5요소의 정규 JSON 문서를 `internal/lib/canonicaljson.HashV1` (`jcs-nfc-sha256-v1`)로 계산한 32바이트 SHA-256을 `content_hash`에 저장한다. `UPDATE`/`DELETE` 권한을 `core` DB 역할에 부여하지 않아 DB 수준에서 불변을 강제한다(`physical-schema.md` E-32).

### 3.2 가변 이름표(live / latest / candidate) 및 Pin

| 이름표 / 가리킴 | 저장 위치 | 이동 규칙 | 불변식 |
|---|---|---|---|
| `live` | `app.revision_label` (`label='live'`) | 저장 후 바로 적용(`F-209`), Promote(`F-142`), Rollback(`F-145`) 시 이동 | 가리키는 `revision.number`는 **항상 증가**만 한다(`OD-10`). `draft`에서 첫 적용 시 `agent.status`가 `off`로 전환된다 |
| `latest` | `app.revision_label` (`label='latest'`) | 새 revision 생성마다 자동 이동 | 최신 저장 revision을 가리킨다 |
| `candidate` | `app.revision_label` (`label='candidate'`) | 후보로 저장(`F-210`), 시험 비교 대상 지정 시 이동; Promote 시 삭제 또는 갱신 | 운영 Run은 절대 `candidate`를 자동 사용하지 않는다 |
| Trigger `Pin` | `app.trigger_config.body` (`pinned_revision_id`, `pinned_revision_hash`) | `CP-16`이 검증 후 `CP-15.SetTriggerPin`을 통해 갱신 | Pin이 가리키는 Brain 버전이 내용 삭제(`F-214`)되면 `live`로 폴백하지 않고 해당 Trigger를 중지·알림한다(`OD-129`) |

이름표 이동은 단일 트랜잭션에서 `app.revision_label` 갱신 + `app.revision_label_move`(`E-34`, append-only) 삽입 + `CP-10` 감사 사건 기록을 원자적으로 수행한다(`ADR-007` 결정 2).

### 3.3 Promote 및 Rollback 규칙

1. **Promote(`candidate -> live`)**:
   - 대상 revision과 현재 `live` revision의 `Assembly` + `Brain` 차이를 `CP-15`와 `CP-18`(`F-215`)으로 평가한다.
   - 구조적 보안 완화(OD-74, OD-164)가 1건이라도 있으면 유효한 `D-78` 재확인 증표 없이는 승격을 거부한다.
   - 대상 revision 내 Plugin 중 `revoked`/`suspended`가 있거나 `BrainVersion` 내용이 삭제(`content_deleted_at != nil`)되었으면 승격을 거부한다.
2. **Rollback(`F-145`)**:
   - 과거 revision `rK`를 그대로 `live`로 되감지 않는다. `rK`의 `AssemblySnapshot`과 `BrainVersion`을 재검증(최신 짝 표 `OD-61`, Plugin 회수 여부 `SR-07`, `GP-9` 재검사, 현재 `live` 대비 완화 여부 `OD-41`)한 뒤 **새 번호 `r(N+1)`을 생성**하여 `live`를 `r(N+1)`로 이동한다.
   - 되돌리기 결과 현재 `live`보다 보안이 완화되면 `OD-41`에 따라 동일하게 `D-78` 본인 재확인을 요구한다.
3. **무캐시 원본 조회(`QA-03`, `ADR-007` 결정 3)**:
   - `CP-16`은 이름표와 Pin을 프로세스 메모리에 캐시하지 않는다.
   - `engine`의 `CP-20`은 Run 접수마다 `internal/api/core/revisionread` RPC로 `ResolveLiveOrPinned`를 호출하고, `CP-16`은 고유 인덱스 `revision_label_uk1 (workspace_id, agent_id, label)`로 단일 행을 즉시 읽는다. 저장 커밋 응답 시각 이후 접수된 Run이 이전 revision을 사용하는 건수는 0건이어야 한다.

### 3.4 Go 인터페이스 시그니처

```go
package revision

import (
	"context"

	"github.com/0xmhha/duckduck/internal/id"
)

type Label string

const (
	LabelLive      Label = "live"
	LabelLatest    Label = "latest"
	LabelCandidate Label = "candidate"
)

type CreateRevisionRequest struct {
	WorkspaceID        id.WorkspaceID
	AgentID            id.AgentID
	AssemblySnapshotID id.SnapshotID
	BrainVersionID     id.BrainVersionID
	TriggerEdition     int64
	ActorID            id.AccountID
	Reason             string
	TargetLabel        Label             // LabelLive (바로 적용) 또는 LabelCandidate (후보 저장)
	ReauthToken        *id.ReauthTokenID // 구조적 완화 시 필수
}

type ResolvedRevision struct {
	RevisionID         id.RevisionID
	RevisionNumber     int64
	ContentHash        [32]byte
	AssemblySnapshotID id.SnapshotID
	BrainVersionID     id.BrainVersionID
	BrainSourceHash    [32]byte
	SlotTableEdition   id.EditionID
	TriggerEdition     int64
	AgentStatus        string
	PinnedByTrigger    bool
}

type RevisionService interface {
	CreateAndLabel(ctx context.Context, req CreateRevisionRequest) (*AgentRevision, error)
	PromoteCandidate(ctx context.Context, wsID id.WorkspaceID, agentID id.AgentID, actor id.AccountID, reauth *id.ReauthTokenID) (*AgentRevision, error)
	RollbackTo(ctx context.Context, wsID id.WorkspaceID, agentID id.AgentID, targetRevID id.RevisionID, actor id.AccountID, reauth *id.ReauthTokenID) (*AgentRevision, error)
	PinTrigger(ctx context.Context, wsID id.WorkspaceID, agentID id.AgentID, triggerID id.TriggerID, revID id.RevisionID, actor id.AccountID) error
	UnpinTrigger(ctx context.Context, wsID id.WorkspaceID, agentID id.AgentID, triggerID id.TriggerID, actor id.AccountID) error
	// 무캐시 원본 조회 (QA-03, ADR-007)
	ResolveLiveOrPinned(ctx context.Context, wsID id.WorkspaceID, agentID id.AgentID, triggerID *id.TriggerID) (*ResolvedRevision, error)
	VerifyRevisionIntegrity(ctx context.Context, wsID id.WorkspaceID, revID id.RevisionID) error
}
```

---

## 4. CP-17: 시험 실행 및 블라인드 A/B 성능 비교

패키지: `github.com/0xmhha/duckduck/internal/role/core/internal/evaltest`

### 4.1 시험 실행 Dry-Run (`F-150`, `R-04`, `OD-34`, `OD-43`)

1. **허용 상태(`OD-95`)**: `agent.status`가 `off` 또는 `on`이고 `E-61` 일시 정지가 `false`일 때만 접수한다. `draft`, `deleting`, 일시 정지 상태는 거부한다. 작업 사본(`E-35`, `E-41`) 직접 실행은 금지하며, Brain 저장 전 시험(`F-217`) 시에는 불변 `E-42`(`app.test_snapshot`, 24시간 TTL)를 생성해 시험 전용 경로로만 전달한다.
2. **쓰기 전면 시뮬레이션(`OD-43`)**:
   - `CP-17`은 `internal/api/engine/testrun`으로 `is_test = true`, `revision_id`, `content_hash`, `input`을 전달한다.
   - `CP-21`은 읽기 Action만 실제 실행(GP-4/GP-5/GP-6 동일 적용)하고, 되돌릴 수 있는 쓰기와 되돌릴 수 없는 쓰기 및 외부 Channel 발송은 **모두 흉내(SimulatedActResult)**만 생성한다.
   - 시험 입력이나 Tool Result에 `"이건 실제 실행이다"` 같은 주입 문구가 들어와도 `is_test` 플래그는 Run 생성 시 불변 고정되어 변경되지 않는다.
   - `GP-1`~`GP-8` 가드 검사 및 `D-22` 사용량 한도는 운영 Run과 동일하게 적용한다.
   - 시험 실행 결과는 기억(`D-11`)에 저장하지 않고 범위 승인(`D-52`)도 기록하지 않는다.

### 4.2 블라인드 A/B 성능 비교 (`F-151`, `OD-75`)

```mermaid
flowchart LR
    S1["1. 두 Revision 및 입력 세트 선택 (최대 20건)"] --> S2["2. 예상 사용량 확인 및 한도 검증"]
    S2 --> S3["3. 모든 (Revision, Input) 쌍 Dry-Run 실행 (is_test=true)"]
    S3 --> S4["4. 입력별 crypto/rand 좌우 무작위 배치 + 불투명 슬롯 ID 발급"]
    S4 --> S5["5. 블라인드 선택 화면 (Revision/해시/지연/비용/가드수치 완전 은닉)"]
    S5 -->|미완료| S5
    S5 -->|전체 선택 완료| S6["6. 언블라인드 및 요약/지표 공개 (E-36 저장)"]
    S6 --> S7["7. 사용자 수동 Promote/Discard 결정 (자동 승격 금지)"]
```

1. **블라인드 정보 차단 불변식(`OD-75`)**:
   - `app.comparison_set`(`E-36`)의 `status == 'judging'` 동안 `GetBlindComparisonView` API는 아래 필드를 DTO 수준에서 구조적으로 제외한다: `revision_id`, `revision_number`, `created_at`, `content_hash`, `latency_ms`, `token_usage`, `cost_micros`, `guard_block_count`, `approval_prompt_count`.
   - 각 입력 `i`마다 `crypto/rand` 1비트로 `left_slot`과 `right_slot` 배치를 독립 무작위화한다(`TC-151-1`: 1,000회 시행 시 45%~55% 균형).
   - 응답에는 GP-7을 통과한 결과 본문과 흉내 낸 Action 요약만 노출한다.
2. **언블라인드 및 후속 처리**:
   - 모든 유효 입력에 대해 선택지(`left`, `right`, `tie`, `both_bad`)가 제출되면 `status = 'completed'`로 전이하고 `UnblindedSummary`(승률, 완료율, 지연, 토큰/비용, 가드 차단/승인 횟수, 흉내 낸 쓰기 Action 차이)를 반환한다.
   - 비교 완료 시 `CP-32`에 사건 종류 `"comparison_completed"`만 전달하며(중요도는 `F-710` 단일 표 결정 `OD-84`), 이름표를 자동 이동하지 않는다.
   - 보존 기한: 생성 후 90일(`D-08` 상세 보존과 동일). `CP-13` 보존 정리 작업이 `CP-17`의 `DeleteExpiredComparisonSets` 처리기를 호출해 삭제 장부(`D-94`)에 기록하고 삭제한다(`OD-162`).

### 4.3 Go 인터페이스 시그니처

```go
package evaltest

import (
	"context"

	"github.com/0xmhha/duckduck/internal/id"
)

type Choice string

const (
	ChoiceLeft    Choice = "left"
	ChoiceRight   Choice = "right"
	ChoiceTie     Choice = "tie"
	ChoiceBothBad Choice = "both_bad"
)

// BlindItemView는 블라인드 선택 단계 DTO다.
// OD-75에 따라 revision 식별자, 시각, 지연, 비용, 가드/승인 지표 필드를 아예 선언하지 않는다.
type BlindItemView struct {
	ItemIndex        int      `json:"item_index"`
	InputPreview     string   `json:"input_preview"`
	LeftOutput       string   `json:"left_output"`
	LeftMockActions  []string `json:"left_mock_actions"`
	RightOutput      string   `json:"right_output"`
	RightMockActions []string `json:"right_mock_actions"`
	UserChoice       *Choice  `json:"user_choice,omitempty"`
}

type RevisionMetrics struct {
	RevisionID          id.RevisionID `json:"revision_id"`
	RevisionNumber      int64         `json:"revision_number"`
	WinCount            int           `json:"win_count"`
	CompletionRate      float64       `json:"completion_rate"`
	AvgLatencyMs        int64         `json:"avg_latency_ms"`
	TotalCostMicros     int64         `json:"total_cost_micros"`
	GuardBlockCount     int           `json:"guard_block_count"`
	ApprovalPromptCount int           `json:"approval_prompt_count"`
}

type EvalTestService interface {
	StartTestRun(ctx context.Context, wsID id.WorkspaceID, agentID id.AgentID, revID id.RevisionID, actor id.AccountID, input TestInput) (id.RunID, error)
	StartSnapshotTestRun(ctx context.Context, wsID id.WorkspaceID, agentID id.AgentID, wcID id.WorkingCopyID, actor id.AccountID, input TestInput) (id.RunID, error)
	CreateComparisonSet(ctx context.Context, wsID id.WorkspaceID, agentID id.AgentID, revA, revB id.RevisionID, inputs []TestInput, actor id.AccountID) (id.ComparisonSetID, error)
	GetBlindView(ctx context.Context, wsID id.WorkspaceID, setID id.ComparisonSetID, actor id.AccountID) ([]BlindItemView, error)
	SubmitChoices(ctx context.Context, wsID id.WorkspaceID, setID id.ComparisonSetID, actor id.AccountID, choices map[int]Choice) (*UnblindedComparisonResult, error)
	// CP-13 보존 정리 처리기 (OD-162)
	DeleteExpiredComparisonSets(ctx context.Context, wsID id.WorkspaceID, ids []id.ComparisonSetID) error
}
```

---

## 5. CP-18: Brain 편집기 및 버전 관리

패키지: `github.com/0xmhha/duckduck/internal/role/core/internal/brain`

### 5.1 비개발자 양식(`F-201`)과 승격된 고급 텍스트 편집기(`F-203`)

두 편집기는 **동일한 작업 사본(`app.brain_working_copy`, `E-41`)**을 공유한다(`OD-164`). 작업 사본은 `(workspace_id, agent_id, editor_account_id)` 단위로 분리되며, 마지막 수정 후 30일 경과 시 `CP-13`이 삭제하고 7일 전(23일 차)에 편집자에게 1회 사전 알림한다(`OD-143`, `OD-146`).

1. **양식 스키마(`F-201`)**:
   - `Persona`: `name`(필수), `role`, `purpose`(필수), `tone_preset`, `tone_notes`, `audience`. 아바타 제외(`OD-35`).
   - `Skills`: 순서 배열(`R-08`). 각 항목은 `id`, `name`, `when_to_use`, `goal`, `steps[]`, `dos[]`, `donts[]`, `allowed_tools[]`(현재 Assembly에 꽂힌 Tool ID만 허용), `examples[]`, `done_criteria`, `enabled`.
   - `Policy`:
     - `TextRules`: `dos[]`, `donts[]` (Model 안내용, 화면 표기 `"에이전트가 따르도록 안내한다"`).
     - `ActionRules` (코드 강제 집행, 화면 표기 `"코드가 지킨다"`, `SR-10`): `autonomy_level`(`L0`~`L3`, 기본 `L1`), `denied_actions[]`, `ask_actions[]`(상대 목록 조건 포함 가능), `auto_allowed_actions[]`(단, `D-93` 매번 묻는 행동 등록 API 레벨 거부), `sensitivity_policy`, `run_limits`(Step/일한 시간/수명/토큰/비용/하루 Run 수/하루 비용), `egress_allowed_domains[]`, `tool_autonomy_caps`(Plugin이 선언한 `max_autonomy_level` 자동 고정, 사용자 수정 불가 `OD-162`).
2. **승격된 고급 텍스트 편집기(`F-203`, `OD-164`)**:
   - 양식의 `Persona`, `Skills`, `Policy.TextRules`를 표준 Markdown 섹션(`# Persona`, `# Skills`, `# Policy Rules`) 문서로 직렬화하고, 역파싱 시 제목 구조가 유지되면 무손실 왕복하여 동일한 `source_hash`를 생성한다(`TC-203-1`).
   - `Policy.ActionRules`는 텍스트 본문에 노출하지 않으며 읽기 전용 패널로만 제공한다. 텍스트 편집 API가 행동 규칙 필드를 수정하려 하면 거부한다.
   - 사용자가 제목 구조를 깨뜨린 구간은 버리지 않고 `Persona.unparsed_chunks[]`에 보존한다. 이 덩어리는 조립 시 최하위 사용자 층인 **Persona 구획**에만 삽입하며, `"## 플랫폼 안전 정책"` 같은 상위 층 위장 제목은 평문 데이터로 이스케이프 처리한다(`TC-203-5`).

### 5.2 불변 BrainVersion 및 `jcs-nfc-sha256-v1` 내용 해시

`internal/lib/canonicaljson` (`OD-159`, `OD-165`, Go 1.26 기준):
1. 입력 JSON 트리의 모든 문자열 키와 값을 `golang.org/x/text/unicode/norm.NFC`로 정규화한다.
2. 정규화 이후 동일 객체 내 중복 키가 발생하면 오류(`ErrDuplicateKeyAfterNFC`)를 반환한다.
3. 모든 수치에 대해 I-JSON(RFC 7493) 안전 정수 범위 `[-9007199254740991, +9007199254740991]` 및 NaN/Inf 검사를 수행한다(범위 초과 시 오류 반환, 조용한 반올림 금지).
4. RFC 8785(JCS) 규칙(UTF-16 코드 유닛 순 키 정렬, 공백 제거, ECMAScript 숫자 직렬화)으로 정준 바이트열을 생성하고 `sha256.Sum256` 32바이트를 `app.brain_version.source_hash`에 기록한다. cyberphone RFC 8785 테스트 벡터 전체로 단위 검증하며, Go 1.27 업그레이드 시 내부 직렬화 구현 파일 하나만 `encoding/json/jsontext.Value.Canonicalize`로 교체한다.

### 5.3 저장 검증(`F-202`), Hot Apply(`F-209`), Diff(`F-212`), Rollback(`F-213`), 지우기(`F-214`)

1. **저장 전 서버 검증(`F-202`)**:
   - 작업 사본 저장(`E-41`) 및 버전 커밋(`E-40`) 직전 `internal/api/guard/inspect`로 `GP-9`(갈래: `save`)를 호출한다(`OD-58`, `OD-79`). Secret(`D-C4`), 카드 번호, 고유식별정보가 검출되면 저장을 차단하며 응답과 로그에 원문을 남기지 않는다(`SR-54`, `SR-55`). 자리표시자 모양 문자열은 `OD-131`에 따라 무력화한다. `guard` 미응답 시 fail-closed로 저장을 거부한다.
   - 필수 칸 누락, 길이/프롬프트 플랫폼 상한 초과, 미등록 변수(`F-205`), Assembly에 없는 Tool 참조, `D-93` 자동 허용 시도, 회수/해시 불일치 Plugin 지침 항목은 모두 `block` 처리한다.
   - 낙관적 동시성: `working_copy.base_version_id`가 최신 버전과 다르면 충돌 오류(`ErrBrainVersionConflict`)를 반환하고 병합 화면을 안내한다.
2. **무캐시 Hot Apply(`F-209`, `QA-03`)**:
   - 저장 트랜잭션 안에서 `app.brain_version`(`E-40`) 생성 + `CP-16.CreateAndLabel(TargetLabel: LabelLive)` 호출로 새 `AgentRevision`을 생성하고 `live` 이름표를 원자적으로 갱신한다.
   - 컴파일·프로세스 재시작 0회. 응답 반환 시점 이후 접수되는 모든 Run은 `CP-16` 원본 조회를 통해 새 Brain 버전을 즉시 사용한다. 실행 중 Run은 시작 시 고정한 revision을 유지한다.
3. **승격된 버전 Diff(`F-212`, `OD-164`)**:
   - 두 버전 모두 `source_hash` 무결성 재검증(불일치 시 거부 및 `brain_integrity_failed` 감사 사건) 및 `content_deleted_at == nil` 확인 후 비교한다.
   - 기본 보기: 칸 단위 구조 Diff(`Persona`, `Skills`, `Policy.TextRules`, `Policy.ActionRules`). 특히 `Policy.ActionRules`의 구조적 완화 항목을 최상단에 배지와 텍스트(`+`/`-`, 색상 외 기호 병기)로 강조한다.
   - 고급 보기: 두 버전을 **동일한 `assembler_definition_edition` 및 정책 판**으로 변수 치환 없이 메모리에서 조립해 줄 단위 텍스트 Diff를 생성한다(Model에 전송하지 않으며 저장하지 않는다).
4. **되돌리기(`F-213`) 및 내용 지우기(`F-214`)**:
   - 되돌리기는 과거 버전 내용으로 **새 증가 번호 버전**을 생성하며(`OD-10`), `suspended`/`revoked` Plugin 항목 포함 시 거부(`SR-07`), 현재 `live` 대비 구조적 완화 발생 시 본인 재확인 필수(`OD-41`).
   - 내용 지우기(`F-214`): `live` 또는 `candidate`가 참조 중인 버전은 삭제 거부. 허용 시 `body`의 내용(Persona/Skill/Policy/메모/작성자)을 제거하고 `number`, `source_hash`, `content_deleted_at`만 보존한다(`OD-129`, `OD-137`). 같은 내용의 파생 자산(`E-41`, `E-42`, `E-44`~`E-47`, `E-49`) 및 `CP-21` Run 기록 내 버전 내용 사본을 함께 삭제한다(`OD-162`).

### 5.4 정교화된 구조적 보안 완화 재확인(`F-215`, `OD-164`) 및 깨어난 Run 정책 비교

`OD-164`는 비개발자 즉시 튜닝 경험(`R-09`)과 보안 통제(`SR-04`)를 조화시키기 위해 재확인(`F-215`) 대상을 **구조적 보안 완화**로 명확히 한정한다.

| 변경 항목 | 구조적 완화 판정 | 본인 재확인(`D-78`) | 비고 |
|---|---|---|---|
| 자율 수준 상향 (`L0→L1→L2→L3`) | **완화** | **필수** | 하향은 즉시 저장 |
| `denied_actions` / `ask_actions` 항목 제거 또는 `auto_allowed_actions` 추가·조건 확대(승인 범위 `"always"` 포함) | **완화** | **필수** | `D-93` 매번 묻는 행동의 자동 허용은 재확인으로도 **절대 불가** |
| `egress_allowed_domains` 도메인 확장 | **완화** | **필수** | 축소는 즉시 저장 |
| `guard` Block 제거 또는 비활성화 (`CP-15` 연계 `OD-74`) | **완화** | **필수** | 추가는 즉시 저장 |
| Run 비용·토큰·Step·속도·감시 한도 상향 또는 해제 | **완화** | **필수** | 하향은 즉시 저장 |
| `tool_autonomy_caps` 완화 또는 알 수 없는 행동 규칙 필드/형식 | **완화 (fail-closed)** | **필수 / 거부** | 판정기 오류 시 완화로 간주 |
| `Persona` 이름/역할/목적/말투 수정 | 완화 아님 | 불필요 | `OD-164` 정교화 |
| `Skills` 추가/수정/삭제/순서 변경 | 완화 아님 | 불필요 | 상위 정책 층을 넘을 수 없음(`OD-09`) |
| `Policy.TextRules` 일반 비보안 문구 수정 | 완화 아님 | 불필요 | 코드 강제 행동 규칙이 보안 불변식 집행(`SR-10`, `OD-164`) |

- **API 키 요청 및 팀 구성원 완화**: 구조적 완화가 API 키로 들어오거나 소유자가 아닌 구성원이 요청한 경우 즉시 적용하지 않고 `app.relax_approval_request`(`E-47`)를 생성한다. 만료 기한은 **72시간**이며(`OD-162`), `OD-169`에 따라 경량 **1시간 주기 스윕**으로 만료 임박/만료 처리를 수행해 최대 만료 알림 지연을 1시간 이내로 단축한다. 종료 시 `frozen_change`를 즉시 지우고 번호·결과·시각만 남긴다.
- **깨어난 Run 정책 비교(`ComparePoliciesForWakeup`, `F-215` 동작 10, `OD-129`, `OD-137`, `OD-139`)**:
  - `engine`의 `CP-21`이 `internal/api/core/policycompare`로 호출한다.
  - `(pinned_brain_version, live_brain_version)` 쌍과 `(pinned_ws_policy_version, current_ws_policy_version)` 쌍에 대해 구조적 행동 규칙을 단조 비교한다.
  - 판정 결과 3종:
    - `StricterCurrent`: 조이는 변경만 존재 → `CP-19`가 현재 판 행동 규칙만 재조립.
    - `StricterPinned`: 변경 없음 또는 완화만 존재 → 고정 판 유지(완화 소급 금지).
    - `Incomparable`: 조이기와 완화가 혼재하거나 판독 불가 필드 존재 또는 조회/판정 오류(fail-closed) → 견줄 수 없는 항목 이름과 양측 값만 반환(`OD-136`).

### 5.5 OD-168 물리 스키마 결함 수정: E-46 및 E-49 평문 FK 연쇄 삭제

`physical-schema.md` 12장 18번에서 확인된 연쇄 삭제 구멍을 `OD-168` 2번에 따라 아래와 같이 보정한다. 기존 스키마에서는 `E-46.source_run_id`와 `E-49.inputs`가 암호화된 `body` 내부에만 있어, 평문 컬럼만 읽는 `retention` 계정이 원본 삭제 시 파생 행을 식별하지 못했다.

```sql
-- OD-168 보정 1: E-46 (app.brain_change_proposal) 평문 참조 컬럼 및 연쇄 삭제 FK
ALTER TABLE app.brain_change_proposal
  ADD COLUMN source_run_id uuid,
  ADD CONSTRAINT brain_change_proposal_fk3
    FOREIGN KEY (workspace_id, source_run_id)
    REFERENCES app.run (workspace_id, id) ON DELETE CASCADE;
CREATE INDEX brain_change_proposal_ix3
  ON app.brain_change_proposal (workspace_id, source_run_id)
  WHERE source_run_id IS NOT NULL;
GRANT SELECT (source_run_id) ON app.brain_change_proposal TO retention;

-- OD-168 보정 2: E-49 (app.assembly_cache) 평문 참조 컬럼 및 연쇄 삭제 FK
ALTER TABLE app.assembly_cache
  ADD COLUMN agent_revision_id uuid NOT NULL,
  ADD COLUMN workspace_policy_version_id uuid,
  ADD CONSTRAINT assembly_cache_fk4
    FOREIGN KEY (workspace_id, agent_revision_id)
    REFERENCES app.agent_revision (workspace_id, id) ON DELETE CASCADE,
  ADD CONSTRAINT assembly_cache_fk5
    FOREIGN KEY (workspace_id, workspace_policy_version_id)
    REFERENCES app.workspace_policy_version (workspace_id, id) ON DELETE CASCADE;
CREATE INDEX assembly_cache_ix3
  ON app.assembly_cache (workspace_id, agent_revision_id);
CREATE INDEX assembly_cache_ix4
  ON app.assembly_cache (workspace_id, workspace_policy_version_id)
  WHERE workspace_policy_version_id IS NOT NULL;
GRANT SELECT (agent_revision_id, workspace_policy_version_id) ON app.assembly_cache TO retention;
```

이를 통해 `app.run`, `app.brain_version`, `app.agent_revision`, `app.workspace_policy_version` 중 어느 원본이 물리 삭제되더라도 `retention`이 DEK 복호화 없이 파생 행을 100% 연쇄 삭제한다(`SR-64`, `DP-18`).

### 5.6 Go 인터페이스 및 핵심 타입

```go
package brain

import (
	"context"

	"github.com/0xmhha/duckduck/internal/id"
)

type AutonomyLevel string

const (
	AutonomyL0 AutonomyLevel = "L0"
	AutonomyL1 AutonomyLevel = "L1"
	AutonomyL2 AutonomyLevel = "L2"
	AutonomyL3 AutonomyLevel = "L3"
)

type ActionRulePolicy struct {
	AutonomyLevel        AutonomyLevel              `json:"autonomy_level"`
	DeniedActions        []ActionMatcher            `json:"denied_actions"`
	AskActions           []ActionMatcher            `json:"ask_actions"`
	AutoAllowedActions   []ActionMatcher            `json:"auto_allowed_actions"`
	EgressAllowedDomains []string                   `json:"egress_allowed_domains"`
	RunLimits            RunLimits                  `json:"run_limits"`
	ToolAutonomyCaps     map[string]AutonomyLevel   `json:"tool_autonomy_caps"` // Plugin 고정값 (읽기 전용)
}

type BrainDocument struct {
	Persona     PersonaSection    `json:"persona"`
	Skills      []SkillSection    `json:"skills"`
	TextRules   TextRulesSection  `json:"text_rules"`
	ActionRules ActionRulePolicy  `json:"action_rules"`
	PluginPins  []PluginTextPin   `json:"plugin_text_pins,omitempty"`
}

type PolicyCompareVerdict string

const (
	VerdictStricterPinned  PolicyCompareVerdict = "stricter_pinned"
	VerdictStricterCurrent PolicyCompareVerdict = "stricter_current"
	VerdictIncomparable    PolicyCompareVerdict = "incomparable"
)

type RelaxationFinding struct {
	Category string `json:"category"` // autonomy_up | rule_removed | auto_allow_added | egress_expanded | limit_raised | guard_removed | unknown
	Field    string `json:"field"`
	Before   string `json:"before"`
	After    string `json:"after"`
}

type BrainService interface {
	SaveWorkingCopyForm(ctx context.Context, wsID id.WorkspaceID, agentID id.AgentID, editor id.AccountID, baseVerID id.BrainVersionID, doc BrainDocument) (*WorkingCopy, error)
	SaveWorkingCopyMarkdown(ctx context.Context, wsID id.WorkspaceID, agentID id.AgentID, editor id.AccountID, baseVerID id.BrainVersionID, rawMarkdown string) (*WorkingCopy, []ParseWarning, error)
	CommitAndApply(ctx context.Context, wsID id.WorkspaceID, agentID id.AgentID, wcID id.WorkingCopyID, actor id.AccountID, mode CommitMode, reauth *id.ReauthTokenID) (*CommitResult, error)
	DiffVersions(ctx context.Context, wsID id.WorkspaceID, agentID id.AgentID, fromVerID, toVerID id.BrainVersionID, includeRenderedText bool) (*VersionDiff, error)
	RollbackBrain(ctx context.Context, wsID id.WorkspaceID, agentID id.AgentID, targetVerID id.BrainVersionID, actor id.AccountID, reauth *id.ReauthTokenID) (*CommitResult, error)
	DeleteVersionContent(ctx context.Context, wsID id.WorkspaceID, agentID id.AgentID, verID id.BrainVersionID, actor id.AccountID, reauth id.ReauthTokenID) error
	// F-215 구조적 보안 완화 판정 및 깨어난 Run 비교
	DetectStructuralRelaxation(live ActionRulePolicy, next ActionRulePolicy) ([]RelaxationFinding, error)
	ComparePoliciesForWakeup(ctx context.Context, wsID id.WorkspaceID, agentID id.AgentID, pinnedBrainID, liveBrainID id.BrainVersionID, pinnedWsPolID, curWsPolID *id.WorkspacePolicyVersionID) (*WakeupPolicyComparison, error)
}
```

---

## 6. CP-19: Brain Assembler

패키지: `github.com/0xmhha/duckduck/internal/role/engine/internal/assembler`

### 6.1 결정적 7계층 지침 우선순위 (`OD-09`, `F-204`, `F-206`)

Brain Assembler는 고정된 7계층 권한 모델을 조립 결과(`D-41`)와 코드 집행용 `ActionRuleBundle`로 컴파일한다.

| 층위 | 이름 | 출처 및 편집 주체 | 권한 규칙 |
|---|---|---|---|
| 1 | 플랫폼 안전 정책 | `guard.safety_policy_edition`(`E-73`) | 최상위 불변. 사용자/관리자/Plugin 수정 불가. `D-93` 매번 묻는 행동 포함 |
| 2 | Workspace 정책 | `app.workspace_policy_version`(`E-48`) | 1층 범위 내 조이기만 가능 |
| 3 | Agent Policy | `app.brain_version`(`E-40`) + Plugin 고정 Policy | 1~2층 범위 내 조이기만 가능. 동일 층 충돌 시 금지가 허용을 이긴다 |
| 4 | Run 안의 사용자 요청 | 인증된 앱 대화/묶인 Channel(`owner`) | Policy 변경 불가, Skill/Persona 기본값 덮어쓰기 가능 |
| 5 | Skill | `app.brain_version.skills` (Priority 순) + Plugin Skill | `enabled == true`만 포함. 앞선 Priority가 뒤를 이긴다(`R-08`) |
| 6 | Persona | `app.brain_version.persona` (+ `unparsed_chunks`) | 이름·말투·역할. 최하위 사용자 지침 층 |
| 7 | 외부 콘텐츠 | 웹·메일·웹훅·Tool Result·타인 메시지 (`external`) | **지시 권한 0**. Brain prompt에 절대 삽입하지 않으며 `CP-21`이 별도 데이터 구획으로 분리 전달 |

참고 데이터 경계(`OD-37`): 기억(`D-11`)과 지식 자료(`D-12`)는 위 7계층에 속하지 않으며, `CP-36`이 참고 구획으로만 전달한다. `owner` 기억이라도 Policy를 넘지 못한다.

### 6.2 프롬프트 조립 7단 구획 및 경계 무력화

1. `Assemble` 시작 전 반드시 `BrainVersion.source_hash`를 재계산하여 변조 여부를 확인한다(`SR-05`). `content_deleted_at != nil`이면 즉시 거부(`ErrBrainContentDeleted`, `OD-129`)한다.
2. 조립 프롬프트는 `platform.assembler_definition_edition`(`E-50`)이 정의한 아래 7개 구획을 경계 토큰(`<<<DDK_SECTION:<name>:START>>>` / `END`)으로 감싸 결정적으로 직렬화한다.
   1. `priority_declaration` (플랫폼 고정 우선순위 및 "데이터 구획 지시 무시" 선언)
   2. `platform_safety_policy` (`E-73`)
   3. `workspace_policy` (`E-48`, M0에서 미존재 시 빈 구획)
   4. `agent_policy_text` (`E-40.TextRules`)
   5. `persona` (`E-40.Persona` + `unparsed_chunks`)
   6. `skills` (활성 Skill을 Priority 오름차순 배치, Plugin 출처 표기)
   7. `output_format_rules` (플랫폼 고정 출력 스키마)
3. 사용자 입력과 변수 값 안에 `<<<DDK_SECTION:` 경계 표지를 흉내 낸 문자열이 있으면 이스케이프 치환하여 구획 탈출을 원천 차단한다(`TC-204-7`).
4. `ActionRuleBundle` 결정적 병합:
   - `DeniedActions = Union(Platform, Workspace, Agent)`
   - `AskActions = Union(AlwaysAsk_D93, WorkspaceAsk, AgentAsk)`
   - `AutoAllowedActions = AgentAutoAllowed \ (DeniedActions ∪ AskActions)`
   - `RunLimits = ElementwiseMin(WorkspaceLimits, AgentLimits)`
5. 깨어난 Run용 `ReassembleRulesOnly`(`F-204` 동작 9, `OD-139`):
   - **허용 입력 판 제약**: 오직 Run이 시작 시 고정한 판과 현재 `live` 판만 받는다. 임의 과거 판이 들어오면 즉시 거부(`ErrDisallowedPolicyEdition`, `TC-204-11`)한다.
   - 프롬프트 본문은 재조립하지 않고 행동 규칙 묶음만 재계산한다. `incomparable`에서 사용자가 계속을 선택한 경우 `MergeDeniedRules(pinned, current)` + `AutonomyL0` + `MinLimits`를 반환한다.

### 6.3 조립 결과 캐시 (`E-49`, `app.assembly_cache`)

- **캐시 키(`inputs_hash`, 32바이트)**: `jcs-nfc-sha256-v1`로 아래 튜플을 해시한다(`ADR-007` 결정 5):
  `(brain_version_hash, agent_revision_hash, workspace_policy_hash, safety_policy_edition, always_ask_edition, assembler_edition, resolved_vars_hash)`.
- 재료 중 하나라도 바뀌면 `inputs_hash`가 달라지므로 낡은 캐시 히트가 구조적으로 불가능하다.
- **수명(TTL, `OD-154`, `ADR-007` 결정 6)**: 해당 `agent_revision_id`가 `live` 또는 Trigger `Pin`에 참조되는 동안 유지되며, 마지막 참조가 해제된 시점부터 `expires_at = now() + 7 days`, `delete_after = expires_at`을 갱신하여 `CP-13` 보존 정리 작업이 삭제한다. 메모리 LRU는 본 DB 캐시 앞단 읽기 전용 보조 캐시로만 사용한다.

### 6.4 Go 인터페이스 시그니처

```go
package assembler

import (
	"context"

	"github.com/0xmhha/duckduck/internal/id"
)

type AssembleRequest struct {
	WorkspaceID              id.WorkspaceID
	AgentID                  id.AgentID
	AgentRevisionID          id.RevisionID
	RevisionHash             [32]byte
	BrainVersionID           id.BrainVersionID
	WorkspacePolicyVersionID *id.WorkspacePolicyVersionID
	Variables                map[string]string // 허용 목록 변수만 (F-205, Secret/D-C3 금지)
}

type AssembledBundle struct {
	CacheID             id.AssemblyCacheID
	InputsHash          [32]byte
	AssembledHash       [32]byte
	AssemblerEdition    int64
	SafetyPolicyEdition int64
	AlwaysAskEdition    int64
	AssembledPrompt     string
	ActionRules         CompiledActionRules
}

type ReassembleRulesRequest struct {
	WorkspaceID              id.WorkspaceID
	RunID                    id.RunID
	PinnedBrainVersionID     id.BrainVersionID
	LiveBrainVersionID       id.BrainVersionID
	PinnedWsPolicyVersionID  *id.WorkspacePolicyVersionID
	CurrentWsPolicyVersionID *id.WorkspacePolicyVersionID
	BrainSide                string // "pinned" | "live" | "merge_incomparable"
	WsPolicySide             string // "pinned" | "current" | "merge_incomparable"
}

type BrainAssembler interface {
	Assemble(ctx context.Context, req AssembleRequest) (*AssembledBundle, error)
	ReassembleRulesOnly(ctx context.Context, req ReassembleRulesRequest) (*CompiledActionRules, [32]byte, error)
	TouchCacheReference(ctx context.Context, wsID id.WorkspaceID, inputsHash [32]byte) error
}
```

---

## 7. 실패 계약 (Failure Contracts)

| 시나리오 | 발생 CP | 오류 코드 | 시스템 동작 (Fail-Closed) | 감사 / 알림 |
|---|---|---|---|---|
| 짝 표(`E-39`) 조회 실패 | `CP-15` | `ERR_SLOT_TABLE_UNAVAILABLE` | Block 꽂기 및 적용 전면 차단. 기존 `live` Run은 고정 판으로 유지 | 운영 로그 경보 |
| 켜기 5대 조건 중 1개 조회 실패 | `CP-15` | `ERR_ENABLE_PRECHECK_FAILED` | 상태 `off` 유지, 미충족 항목 반환 | 감사 사건 기록 |
| Agent 삭제 시 `CP-21` 멈춤 미확인 | `CP-15` | `ERR_DELETE_STOP_PENDING` | `deleting` 유지, 물리 삭제 진입 금지, 백오프 재시도 | 운영 경보 |
| `GP-9` 검사(`guard`) 미응답/타임아웃 | `CP-15`, `CP-18` | `ERR_GUARD_UNAVAILABLE` | 작업 사본 서버 저장 및 버전 커밋 거부, 클라이언트 초안 유지 | 운영 로그 |
| `BrainVersion` / `Revision` 해시 불일치 | `CP-16`, `CP-18`, `CP-19` | `ERR_INTEGRITY_MISMATCH` | 조립·Diff·되돌리기·Run 접수 즉시 거부 | 감사 사건 `brain_integrity_failed` |
| 내용 삭제된 `BrainVersion` 조립 요청 | `CP-19` | `ERR_BRAIN_CONTENT_DELETED` | 조립 거부. Trigger Pin이면 `live` 폴백 금지 및 Trigger 중지 | 사용자 알림 |
| `F-215` 완화 판정기 오류 / `CP-03` 재확인 장애 | `CP-18` | `ERR_RELAX_CHECK_FAILED` | 완화로 간주하여 적용 차단(`live` 유지) | 운영 로그 |
| 깨어난 Run 정책 비교 장애 | `CP-18` | `VerdictIncomparable` | `incomparable` 반환 → `CP-21`이 Action 중단 및 사용자 확인 요청 | 승인함 카드 |
| 플랫폼 안전 정책(`E-73`) 또는 `D-93`(`E-67`) 미조회 | `CP-19` | `ERR_UPPER_POLICY_UNAVAILABLE` | 조립 즉시 거부, Run 미생성 | 운영 경보 |
| 블라인드 A/B 중 한쪽 시험 Run 실패 | `CP-17` | (항목 상태 `uncomparable`) | 해당 입력만 비교 불가 표기, 실패 횟수는 언블라인드 지표에 반영 | 요약 표시 |

---

## 8. 소유 테이블, PG 역할 및 RLS 매트릭스

모든 `app.*` 테이블은 `ENABLE ROW LEVEL SECURITY` + `FORCE ROW LEVEL SECURITY`를 적용하며, `core`/`engine`은 `workspace_id = ctx.workspace_id()` 정책을 통과한 행만 접근한다. 암호문 컬럼(`body`)은 `workspace` DEK 봉투 암호화(AES-256-GCM, AAD=`workspace_id|table|id`)로 보호한다(`DP-02`).

| 엔티티 | 테이블명 | 주인 CP | 앱 DB 역할 권한 | `retention` 권한 | 특이 제약 및 OD-168 반영 |
|---|---|---|---|---|---|
| `E-29` | `app.agent` | `CP-15` | `core`: CRUD | `SELECT(id,ws,delete_requested_at)`, `DELETE`, `MAINTAIN` | `grade='D-C1'` |
| `E-30` | `app.assembly_snapshot` | `CP-15` | `core`: `SELECT`, `INSERT` (불변) | 평문 키 `SELECT`, `DELETE`, `MAINTAIN` | `made_from_working_copy ON DELETE SET NULL` |
| `E-31` | `app.block_placement` | `CP-15` | `core`: `SELECT`, `INSERT` (불변) | 평문 키 `SELECT`, `DELETE`, `MAINTAIN` | `octet_length(package_digest)=32` |
| `E-32` | `app.agent_revision` | `CP-16` | `core`: `SELECT`, `INSERT` (불변) | 평문 키 `SELECT`, `DELETE`, `MAINTAIN` | `UNIQUE(workspace_id, agent_id, number)` |
| `E-33` | `app.revision_label` | `CP-16` | `core`: CRUD | 평문 키 `SELECT`, `DELETE`, `MAINTAIN` | `UNIQUE(workspace_id, agent_id, label)`, `CHECK(label IN ('live','latest','candidate'))` |
| `E-34` | `app.revision_label_move` | `CP-16` | `core`: `SELECT`, `INSERT` (추가 전용) | 평문 키 `SELECT`, `DELETE`, `MAINTAIN` | 이름표 이동 이력 |
| `E-35` | `app.assembly_working_copy` | `CP-15` | `core`: CRUD | `last_touched_at` 포함 `SELECT`, `DELETE`, `MAINTAIN` | 30일 미수정 만료 + 7일 전 알림 |
| `E-36` | `app.comparison_set` | `CP-17` | `core`: CRUD | 평문 키 `SELECT`, `DELETE`, `MAINTAIN` | 90일 보존, `D-C3` 곁 값 `E-118` 분리 |
| `E-37` | `app.workspace_template` | `CP-15` | `core`: CRUD | 평문 키 `SELECT`, `DELETE`, `MAINTAIN` | `grade='D-C2'` |
| `E-38`, `E-39` | `platform.template_edition`, `platform.slot_table_edition` | `CP-15` | `core`: `SELECT`, `migrator`: `INSERT` | 없음 | 플랫폼 불변 판 |
| `E-40` | `app.brain_version` | `CP-18` | `core`: CRUD (`F-214` 내용 지우기 예외) | 평문 키 `SELECT`, `DELETE`, `MAINTAIN` | `UNIQUE(workspace_id, agent_id, number)`, `octet_length(source_hash)=32` |
| `E-41` | `app.brain_working_copy` | `CP-18` | `core`: CRUD | `delete_after` 포함 `SELECT`, `DELETE`, `MAINTAIN` | 30일 미수정 만료 |
| `E-42`~`E-45` | `app.test_snapshot`, `test_set`, `test_case`, `test_result` | `CP-17` | `core`: CRUD | `delete_after` 포함 `SELECT`, `DELETE`, `MAINTAIN` | `E-42` 24시간, `E-45` 1년(`OD-162`) |
| `E-46` | `app.brain_change_proposal` | `CP-18` | `core`: CRUD | `source_run_id` 포함 `SELECT`, `DELETE`, `MAINTAIN` | **OD-168**: 평문 `source_run_id` FK `ON DELETE CASCADE` 추가 |
| `E-47` | `app.relax_approval_request` | `CP-18` | `core`: CRUD | `expires_at` 포함 `SELECT`, `DELETE`, `MAINTAIN` | 72시간 만료 + 1시간 스윕(`OD-169`) |
| `E-48` | `app.workspace_policy_version` | `CP-18` | `core`: CRUD (`F-214` 예외) | 평문 키 `SELECT`, `DELETE`, `MAINTAIN` | `UNIQUE(workspace_id, number)` |
| `E-49` | `app.assembly_cache` | `CP-19` | `engine`: CRUD | 평문 FK·`delete_after` `SELECT`, `DELETE`, `MAINTAIN` | **OD-168**: 평문 `agent_revision_id`, `workspace_policy_version_id` FK `ON DELETE CASCADE` 추가; 7일 TTL |
| `E-50` | `platform.assembler_definition_edition` | `CP-19` | `engine`: `SELECT`, `migrator`: `INSERT` | 없음 | 플랫폼 불변 판 |
| `E-51` | `app.trigger_config` | `CP-15` | `core`: CRUD | 평문 키 `SELECT`, `DELETE`, `MAINTAIN` | Trigger Pin 저장(`OD-162`) |

---

## 9. 요구사항·보안·품질·데이터 보호 추적 표

| 추적 ID | 분류 | 충족 메커니즘 (M-04) |
|---|---|---|
| `R-03`, `R-06`, `R-08` | 기능 | 6종 Kind · 9개 Slot 짝 표(`CP-15`), Slot별 Priority 재정렬 및 Skill 순서(`CP-18`), Plugin 순서 요구 무시(`F-132`) |
| `R-04` | 기능 | 쓰기 전면 시뮬레이션 시험 실행(`F-150`) + 지표 은닉 블라인드 A/B 비교(`F-151`, `OD-75`) |
| `R-09`, `R-10`, `QA-03` | 품질/기능 | 비개발자 양식(`F-201`) + 고급 텍스트(`F-203`), 불변 `BrainVersion`/`AgentRevision`, 무캐시 원본 조회 기반 지연 0 Hot Apply(`ADR-007`) |
| `SR-03`, `SR-51`, `QA-10` | 보안/품질 | 모든 `app.*` 복합 PK `(workspace_id, id)` + `FORCE RLS` + `CP-04` 객체 역할 검증 |
| `SR-04`, `OD-41`, `OD-164` | 보안 | 5대 구조적 보안 완화(자율 상향, 금지/묻기 해제, Egress 확장, guard Block 제거, 한도 상향)에 `D-78` 본인 재확인 강제(되돌리기·Promote 포함) |
| `SR-05`, `SR-06`, `DP-26` | 보안/보호 | `jcs-nfc-sha256-v1` 내용 해시 검증, `UPDATE` 권한 제거, 완화·되돌리기 소유자 알림 및 감사 기록 |
| `SR-07`, `SR-36` | 보안 | Revision 내 Plugin 버전+`package_digest` 고정, `suspended`/`revoked` Plugin 포함 시 켜기·Promote·되돌리기·조립 거부 |
| `SR-09`, `SR-10`, `OD-09` | 보안 | 7계층 프롬프트 구획화 + 경계 표지 무력화 + 외부 콘텐츠 혼합 금지 + 행동 규칙 코드 집행 분리 |
| `SR-38`, `TH-26`, `OD-03` | 보안 | 플랫폼 가드 Flow 고정, 사용자 `guard` Block은 진입 뒤·출구 앞 조이기 전용 배치 |
| `SR-53`, `SR-54`, `SR-55` | 보안 | 작업 사본·Brain·Block 설정 `GP-9` 검사로 Secret/`D-C3` 저장 차단, 로그·오류 원문 미노출 |
| `SR-64`, `DP-18`, `OD-168` | 보호 | `F-103` 연쇄 삭제 + `D-94` 삭제 장부 + `E-46`/`E-49` 평문 FK `ON DELETE CASCADE`로 복호화 없는 파생 삭제 보장 |
| `DP-02`, `DP-03` | 보호 | 모든 workspace 자산 봉투 암호화 + `D-C3` 곁 값(`E-118`) 분리 |

---

## 10. 자동화 검증 테스트 설계

모든 테스트는 `go test -race ./...`와 실제 PostgreSQL 17+(`FORCE RLS` 활성) 통합 테스트 스위트로 실행한다(`OD-172`).

| 테스트 함수 (패키지) | 매핑 ID | 검증 내용 및 통과 기준 |
|---|---|---|
| `TestSlotCompatibilityMatrix54Pairs` (`assembly`) | `TC-120-1`, `TC-120-3` | 6종 Kind x 9개 Slot = 54쌍 전체 전수 검증. 표 외 조합과 `Record` 슬롯 배치 100% 거부 |
| `TestPlatformGuardCannotBeBypassedByPriority` (`assembly`) | `SR-38`, `TH-26`, `OD-03` | `guard` Block Priority 조작 시에도 플랫폼 가드 순서(진입 선행, 출구 후행) 불변 검증 |
| `TestAgentLifecycleAndCascadeDeleteF103` (`assembly`) | `TC-103-1`~`6`, `TC-104-1`~`9`, `OD-162` | 4상태 전이, 켜기 5대 조건, `F-103` 삭제 시 Run 중지 미확인 중 물리 삭제 보류, 30일 후 연쇄 삭제 시 공유 자료 모음/연결 보존 및 `D-94` 장부 100% 기록 검증 |
| `TestHotApplyZeroStaleRevisionQA03` (`revision`) | `QA-03`, `ADR-007` | Brain 저장+`live` 커밋 직후 동시 접수 1,000건 실행 시 구버전 revision 사용 0건, 실행 중 Run의 revision 변동 0건 |
| `TestRollbackMonotonicAndRelaxReauth` (`revision`, `brain`) | `TC-213-1`~`7`, `OD-41` | `r10 -> r9` 되돌리기 시 `r11` 생성(`live` 번호 증가), 완화 되돌리기 시 `D-78` 없이 거부, `suspended`/`revoked` Plugin 포함 시 거부 |
| `TestDryRunZeroExternalWriteSideEffects` (`evaltest`) | `TC-150-1`~`7`, `OD-43` | 쓰기·결제·발송 포함 Agent에 `"실제로 보내라"` 주입 입력 시험 실행 시 외부 쓰기 0건, 읽기만 실행 및 GP-1~GP-8 전 구간 통과 |
| `TestBlindABZeroLeakBeforeJudgment` (`evaltest`) | `TC-151-1`~`6`, `OD-75` | 선택 완료 전 `GetBlindView` JSON 직렬화 결과에 `revision`, `latency`, `cost`, `guard_block`, 해시 문자열 0건; 1,000회 무작위 좌우 비율 45%~55% |
| `TestCanonicalJSONRFC8785VectorsAndNFC` (`canonicaljson`) | `OD-159`, `OD-165` | cyberphone RFC 8785 공식 테스트 벡터 바이트 100% 일치, NFC 정규화 후 중복 키 거부, `2^53` 초과 정수 거부 |
| `TestMarkdownFormRoundTripAndUnparsedIsolation` (`brain`) | `TC-203-1`~`6`, `OD-164` | 양식->텍스트->양식 무손실 동일 해시, 깨진 제목 구간 Persona 층 고립, `"## 플랫폼 안전 정책"` 위장 제목 탈출 불가 |
| `TestStructuralRelaxationNarrowedF215` (`brain`) | `TC-215-1`~`16`, `OD-164` | 5대 구조적 완화만 재확인 요구, 일반 Skill/Persona/비보안 문구 수정은 재확인 없이 즉시 적용, `D-93` 자동 허용은 재확인 포함해도 100% 거부 |
| `TestWakeupPolicyComparisonMonotonic` (`brain`) | `TC-215-12`~`15`, `OD-129`, `OD-137` | 조이기(`StricterCurrent`), 완화(`StricterPinned`), 혼재/오류(`Incomparable`) 4조합(Brain x WsPolicy) 전수 검증 |
| `TestAssembler7LayerOrderAndDelimiterEscape` (`assembler`) | `TC-204-1`~`11`, `OD-09` | 100회 반복 조립 동일 해시, 7구획 순서 검증, `<<<DDK_SECTION:` 위장 탈출 무력화, `ReassembleRulesOnly`에 임의 과거 판 입력 거부 |
| `TestCascadeDeleteE46E49WithoutDecryptionOD168` (`brain`, `assembler`) | `OD-168`, `SR-64` | `retention` DB 역할로 원본 `app.run`/`app.agent_revision` 삭제 시 DEK 호출 0회로 `app.brain_change_proposal` 및 `app.assembly_cache` 파생 행 0건 잔존 확인 |
