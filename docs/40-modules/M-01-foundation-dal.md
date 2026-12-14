# M-01 상세 모듈 설계: 기반 라이브러리, 데이터 접근 계층, 관측, 대기열 및 경계 검사

이 문서는 모든 서버 역할이 공유하는 기반 모듈 `M-01`의 상세 설계를 정의한다. `CP-05`(데이터 접근 계층), `CP-11`(관측), `CP-37`(작업 대기열과 시계)과 공용 라이브러리(`ids`, `envelope`, `canonicaljson`, `outboxappend`) 및 정적 경계 검사 도구(`tools/archcheck`)의 Go 패키지 구조, 인터페이스 계약, 오류 처리, RLS 문맥 규칙, 자동화 시험을 명세한다.

- 담당 구성 요소: `CP-05`, `CP-11`, `CP-37` + 공유 라이브러리(`ids`, `envelope`, `canonicaljson`, `outboxappend`, `tools/archcheck`)
- 배치 역할: 6개 역할 공유 라이브러리(`CP-05`, `CP-11`, `ids`, `envelope`, `canonicaljson`), `core`·`engine` 전용(`CP-37`), `CP-02`·`CP-21` 전용(`outboxappend`)
- 근거 결정: `ADR-002`, `ADR-003`, `ADR-008`, `ADR-010`, `ADR-012`, `ADR-013`, `ADR-020`, `ADR-022`, `ADR-025`, `ADR-026`, `ADR-035`, `ADR-036`, `ADR-041`, `OD-154`~`OD-172`
- 닫는 인계 항목: `phase3-notes.md` `#17`, `#21`, `#23`(본문 직렬화), `#33`(규칙 파일 동기화), `OD-165`, `OD-168`(1번 outbox 잠금), `OD-169`(JSON 본문)

---

## 1. Go 패키지 구성 및 의존 규칙

`internal/lib/...` 아래 패키지는 역할 트리(`internal/roles/...`)와 내부 API 계약(`internal/contracts/...`)을 절대 import하지 않는다(`dependency-policy.md` 7.4절 규칙 5). DEK 생성/복호와 로그용 키 조회는 호출하는 역할이 인터페이스로 주입한다.

| 패키지 경로 (`github.com/0xmhha/duckduck/...`) | 담당 | 허용되는 import 대상 | 가져올 수 있는 트리 |
|---|---|---|---|
| `internal/lib/ids` | 범위별 강타입 UUID | Go 표준 라이브러리만 | 저장소 내 모든 핵심 패키지 |
| `internal/lib/canonicaljson` | `jcs-nfc-sha256-v1` 정준화·해시 | 표준 라이브러리, `golang.org/x/text/unicode/norm` | `core`, `engine`, `guard`, `spec` 검사 도구 |
| `internal/lib/envelope` | AES-256-GCM 본문·DEK 봉투 코덱, AAD 빌더, `{"v":1,...}` 코덱 | 표준 라이브러리, `ids` | 6역할 전체, `dal`, `outboxappend` |
| `internal/lib/obs` | `CP-11` 허용 목록 `slog` 래퍼, 탐지 마스킹, 지표 | 표준 라이브러리, `ids`, `github.com/VictoriaMetrics/metrics` | 6역할 전체, `dal`, `queue`, `outboxappend`, `contracts/transport` |
| `internal/lib/dal` | `CP-05` fail-closed DB 래퍼, `ObjectStore`, 트랜잭션 인터페이스 | 표준 라이브러리, `ids`, `envelope`, `obs`, `dal/ctxset`, `github.com/jackc/pgx/v5` | 6역할 전체, `queue`, `outboxappend` |
| `internal/lib/dal/ctxset` | 유일한 `ddk.*` `set_config` 문맥 설정기 | 표준 라이브러리, `ids`, `pgx/v5` | `internal/lib/dal`, `internal/lib/dal/multiws`, `internal/lib/dal/roles/...` (스키마 시험 트리 1개 예외) |
| `internal/lib/dal/multiws` | 다중 workspace 읽기 전용 (`E-112` SSE, `E-27`->`E-28` 집계) | `dal`, `dal/ctxset`, `ids`, `obs` | `core/internal/gateway` (`CP-02`), `core/internal/usage` (`CP-12`) 2곳만 |
| `internal/lib/dal/roles/<role>` | 12개 DB 역할별 자격 파일 로더 및 풀 오픈 함수 | `dal`, `obs`, `pgx/v5/pgxpool` | 아래 2.1절 표의 지정 트리 1곳씩만 |
| `internal/lib/queue` | `CP-37` PG `SKIP LOCKED` 대기열·임대·예약 시계·`NOTIFY` | `dal`, `dal/roles/queuepicker`, `ids`, `obs` | `core` 역할 트리, `engine` 역할 트리 |
| `internal/lib/outboxappend` | `ops.realtime_event` 덧붙이기 (`CP-02` 소유) | `dal`, `envelope`, `ids`, `obs` | `core/internal/gateway` (`CP-02`), `engine/internal/runner` (`CP-21`) 2곳만 |
| `tools/archcheck` | 정적 경계·라이선스·리터럴·타입 분석기 (독립 `go.mod`) | 표준 라이브러리, `golang.org/x/tools/go/analysis` | CI 및 개발 CLI 전용 (배포 바이너리 미포함) |

---

## 2. `CP-05` 데이터 접근 계층 (`internal/lib/dal`)

### 2.1 12개 PostgreSQL 역할과 자격증명 파일 계약

`CP-05`는 임의 연결 문자열이나 환경 변수로 DB 풀을 여는 공개 함수를 제공하지 않는다. 12개 DB 역할마다 전용 패키지가 자신의 `D-96` 자격 파일만 읽어 `pgxpool.Config` 필드를 직접 채운다(`dependency-policy.md` 7.4절 규칙 8).

| DB 역할 | 패키지 경로 (`internal/lib/dal/roles/...`) | 대상 DB | 허용 호출 트리 | 기본 자격 파일 경로 (`<cred_dir>` 하위) | 핵심 권한 요약 |
|---|---|---|---|---|---|
| `migrator` | `.../roles/migrator` | 본 DB | `roles/core`, `roles/core/internal/migrate` | `core/migrator.cred` | 본 DB 객체 소유자, DDL 및 `platform.*` 삽입만 |
| `guard_migrator` | `.../roles/guardmigrator` | 가드 DB | `roles/guard`, `roles/guard/internal/migrate` | `guard/guard_migrator.cred` | 가드 DB 객체 소유자, DDL 및 `E-73`/`E-74` 초기 삽입 |
| `core` | `.../roles/core` | 본 DB | `roles/core/...` | `core/core.cred` | `core` 소유 테이블 CRUD (`NOINHERIT`, `NOBYPASSRLS`) |
| `engine` | `.../roles/engine` | 본 DB | `roles/engine/...` | `engine/engine.cred` | `engine` 소유 테이블 CRUD + `ops.realtime_event` `INSERT` |
| `egress` | `.../roles/egress` | 본 DB | `roles/egress/...` | `egress/egress.cred` | `inst.model_provider_terms`, `app.proxy_value_map` |
| `sandboxd` | `.../roles/sandboxd` | 본 DB | `roles/sandboxd/...` | `sandboxd/sandboxd.cred` | `sandbox.*` CRUD + `platform.sandbox_profile_edition` `SELECT` |
| `keys` | `.../roles/keys` | 본 DB | `roles/keys/...` | `keys/keys.cred` | `secret.*` CRUD |
| `queue_picker` | `.../roles/queuepicker` | 본 DB | `internal/lib/queue` | `<process_role>/queue_picker.cred` (`core`, `engine` 각각 독립 파일) | `ops.workspace_job`·`ops.installation_job` 꺼내기 컬럼 `SELECT`, 임대 컬럼 `UPDATE` |
| `audit_writer` | `.../roles/auditwriter` | 본 DB | `roles/core/internal/audit` | `core/audit_writer.cred` | `audit.audit_event` `INSERT`+tail 3컬럼 `SELECT`, `audit_pseudo.pseudonym_map` `INSERT` |
| `pseudonym_reader` | `.../roles/pseudonymreader` | 본 DB | `roles/core/internal/audit` | `core/pseudonym_reader.cred` | `audit_pseudo.pseudonym_map` `SELECT` 전용 |
| `retention` | `.../roles/retention` | 본 DB | `roles/core/internal/retention` | `core/retention.cred` | 범위·보존·참조 컬럼 `SELECT`, `DELETE`, `MAINTAIN` + `E-24`(`retention_cut`)/`E-115` `INSERT` |
| `guard` | `.../roles/guard` | 가드 DB | `roles/guard/...` | `guard/guard.cred` | `guard.*` CRUD (`E-73`/`E-74`는 `SELECT`/`INSERT`만) |

자격 파일 로드 규칙(`phase3-notes.md` `#17`, `#21`):
1. 파일 권한 검사: `os.Stat` 후 `(info.Mode().Perm() & 0o077) != 0`이면 `ErrInsecureCredFilePermissions`를 반환하고 프로세스 기동을 즉시 중단한다(예: Vault Agent 기본값 `0644` 차단). 심볼릭 링크 대상도 동일하게 검사한다.
2. 환경 변수 무시: `pgconn.ParseConfig("")`가 `PGPASSWORD`, `PGPASSFILE`, `PGHOST`, `PGSSLMODE`를 읽지 않도록 빈 구조체 기반 또는 `ParseConfig` 직후 `Host`, `Port`, `Database`, `User`, `Password`, `TLSConfig`, `RuntimeParams` 전 필드를 설정 파일과 `.cred` 파일 값으로 무조건 덮어쓴다.
3. 손잡이 타입 비노출: 각 역할 트리는 `dal.RolePool` 핸들을 공개 함수 반환값이나 공개 구조체 필드로 노출하지 않으며 `tools/archcheck`가 타입 정보로 강제한다.

### 2.2 5종 `ddk.*` 트랜잭션 문맥과 `ctxset` 계약

모든 DB 접근은 `internal/lib/dal`의 문맥별 트랜잭션 메서드를 통해서만 수행한다. `ctxset`은 트랜잭션 시작 직후 단일 SQL 왕복으로 `set_config(name, val, true)`를 호출한다.

| 문맥 종류 (`ddk.ctx`) | 설정되는 `ddk.*` 키 | 진입 함수 (`dal.DB`) | 허용 범위 및 비고 |
|---|---|---|---|
| `workspace` | `ddk.ctx='workspace'`, `ddk.workspace_id`, `ddk.account_id`(선택), `ddk.retention_cutoff`(보존 계정만) | `WithWorkspaceTx(ctx, wsID, actorOpt, fn)` | `app.*`, `sandbox.*`, `secret.*`, `guard.*`, `ops.workspace_job`, `audit.*`(workspace 사슬) |
| `account` | `ddk.ctx='account'`, `ddk.account_id` | `WithAccountTx(ctx, acctID, fn)` | `acct.*`, `app.workspace_member`(`account_id` 본인 조회), `ops.installation_job`(`context_kind='account'`) |
| `members` | 1단계 `account`로 `app.workspace_member` 조회 -> 동일 Tx 내 `ddk.ctx='members'`, `ddk.account_id`, `ddk.member_workspaces` 승격 | `multiws.WithMembersTx(ctx, acctID, fn)` | `ops.realtime_event` SSE 조회(`Q26`), `app.workspace` 소속 목록 조회. `CP-02` 전용 |
| `lookup` | `ddk.ctx='lookup'`, `ddk.lookup_kind`, `ddk.lookup_hash`(1개 또는 키 교체 중 2개 쉼표 연결) | `WithLookupTx(ctx, kind, hashes, fn)` | 로그인 전 9종 조회(`session_access`, `session_refresh`, `login_email`, `external_login`, `reset_link`, `messenger_address`, `messenger_link_code`, `workspace_invite`, `installation_invite`). 수정 필요 시 동일 Tx 내 `ElevateToAccount(acctID)` 호출 |
| `installation` | `ddk.ctx='installation'`, `ddk.retention_cutoff`(보존 계정만) | `WithInstallationTx(ctx, reason, fn)` | `inst.*`, `market.*`, `platform.*`, `audit.*`(플랫폼 사슬 및 삭제 완료 workspace 사슬), `ops.installation_job`. `CP-14` 관리자 재확인 또는 설치본 작업만 허용 |
| `usage_agg` (확장 읽기, `#21`) | `ddk.ctx='usage_agg'` | `multiws.WithUsageAggTx(ctx, fn)` | `app.workspace_usage_stat`(`E-27`) `SELECT` 정책 1개에만 매칭되는 최소 다중 workspace 집계 읽기. 타 모든 표는 `0행` 반환. `CP-12` 집계 패키지 전용 |

`E-27 -> E-28` 다중 workspace 집계 이중 경로(`phase3-notes.md` `#21` 닫힘):
- **기본 경로 (`ADR-010` 결정 10)**: 각 workspace의 일일 `cleanup` 작업(`ops.workspace_job`)이 `WithWorkspaceTx` 안에서 자기 `E-27`을 읽어 익명 델타(`AnonUsageDelta`)를 계산하고, 이어서 `WithInstallationTx`로 `inst.anonymous_usage_stat`(`E-28`)에 반영한다.
- **보정 재집계 경로 (`multiws.WithUsageAggTx`)**: 일괄 재집계나 누락 복구 시 `core/internal/usage`의 집계 패키지 하나만 `internal/lib/dal/multiws`를 import한다. `migrations/main/`은 `app.workspace_usage_stat`에 한해 `CREATE POLICY workspace_usage_stat_agg ON app.workspace_usage_stat FOR SELECT TO core USING (ctx.kind() = 'usage_agg');`를 부여한다. `multiws`의 반환 구조체 `AnonUsageRow`는 `WorkspaceID`·`AccountID` 필드를 구조적으로 배제하고 `tools/archcheck`가 이를 정적 검증한다. `BYPASSRLS`는 어떤 경우에도 사용하지 않는다.

### 2.3 Go 인터페이스 시그니처 (`dal`, `envelope`, `multiws`)

```go
package dal // github.com/0xmhha/duckduck/internal/lib/dal

import (
	"context"
	"time"

	"github.com/0xmhha/duckduck/internal/lib/ids"
)

type ContextKind string

const (
	CtxWorkspace    ContextKind = "workspace"
	CtxAccount      ContextKind = "account"
	CtxMembers      ContextKind = "members"
	CtxLookup       ContextKind = "lookup"
	CtxInstallation ContextKind = "installation"
	CtxUsageAgg     ContextKind = "usage_agg"
)

type LookupKind string

const (
	LookupSessionAccess      LookupKind = "session_access"
	LookupSessionRefresh     LookupKind = "session_refresh"
	LookupLoginEmail         LookupKind = "login_email"
	LookupExternalLogin      LookupKind = "external_login"
	LookupResetLink          LookupKind = "reset_link"
	LookupMessengerAddress   LookupKind = "messenger_address"
	LookupMessengerLinkCode  LookupKind = "messenger_link_code"
	LookupWorkspaceInvite    LookupKind = "workspace_invite"
	LookupInstallationInvite LookupKind = "installation_invite"
)

// Tx는 원시 pgxpool 노출 없이 문맥이 강제된 단일 트랜잭션 쿼리 인터페이스다.
type Tx interface {
	ContextKind() ContextKind
	QueryRow(ctx context.Context, sql string, args ...any) Row
	Query(ctx context.Context, sql string, args ...any) (Rows, error)
	Exec(ctx context.Context, sql string, args ...any) (CommandTag, error)
	// AssertWorkspaceRow는 반환된 레코드의 workspace_id가 현재 문맥과 일치하는지 2차 검증한다.
	// 불일치 시 ErrWorkspaceBoundaryViolation을 반환하고 경계 위반 사건을 올린다(DP-23).
	AssertWorkspaceRow(rowWS ids.WorkspaceID) error
}

// WorkspaceTx는 workspace 문맥이 고정된 트랜잭션이다.
type WorkspaceTx interface {
	Tx
	WorkspaceID() ids.WorkspaceID
	ActorAccountID() (ids.AccountID, bool)
}

// LookupTx는 로그인 전 단건 탐색 후 동일 트랜잭션 내에서 계정 문맥 승격을 지원한다.
type LookupTx interface {
	Tx
	ElevateToAccount(ctx context.Context, acctID ids.AccountID) error
}

// DB는 역할별 로더(dal/roles/*)가 반환하는 추상 저장소 핸들이다.
type DB interface {
	WithWorkspaceTx(ctx context.Context, wsID ids.WorkspaceID, actor *ids.AccountID, fn func(WorkspaceTx) error) error
	WithAccountTx(ctx context.Context, acctID ids.AccountID, fn func(Tx) error) error
	WithLookupTx(ctx context.Context, kind LookupKind, hashes [][32]byte, fn func(LookupTx) error) error
	WithInstallationTx(ctx context.Context, fn func(Tx) error) error
	WithRetentionTx(ctx context.Context, wsID *ids.WorkspaceID, cutoff time.Time, fn func(Tx) error) error
	Close()
}

// ObjectStore는 로컬 디스크 또는 객체 저장소를 숨기며 workspace 접두사를 강제한다(DP-24).
type ObjectStore interface {
	PutWorkspaceObject(ctx context.Context, wsID ids.WorkspaceID, relKey string, ciphertext []byte) (storageKey string, err error)
	GetWorkspaceObject(ctx context.Context, wsID ids.WorkspaceID, storageKey string) ([]byte, error)
	DeleteWorkspaceObject(ctx context.Context, wsID ids.WorkspaceID, storageKey string) error
	// DeleteWorkspacePrefix는 "workspaces/<wsID>/" 정확한 접두사로만 삭제한다([O6]).
	DeleteWorkspacePrefix(ctx context.Context, wsID ids.WorkspaceID) (int64, error)
}
```

```go
package envelope // github.com/0xmhha/duckduck/internal/lib/envelope

import (
	"context"

	"github.com/0xmhha/duckduck/internal/lib/ids"
)

const (
	FormatVersion1 uint8  = 1
	BodyAADPrefix  string = "dd-body-aad-v1"
	DEKAADPrefix   string = "dd-dek-aad-v1"
)

type ScopeKind string

const (
	ScopeWorkspace    ScopeKind = "workspace"
	ScopeAccount      ScopeKind = "account"
	ScopeInstallation ScopeKind = "installation"
	ScopeMarket       ScopeKind = "market"
)

// RecordRef는 본문/DEK 연관 데이터(AAD)를 구성하는 불변 메타데이터다(data-protection.md 6.13절).
type RecordRef struct {
	Table       string     // "schema.table" ASCII
	Scope       ScopeKind  // workspace|account|installation|market
	ScopeKey    []byte     // 16바이트 UUID 원시 바이트 (installation은 길이 0)
	RecordID    [16]byte   // 레코드 UUID 원시 바이트
	C3OwnerTbl  string     // E-118 곁 값일 때만 설정
	C3OwnerID   *[16]byte  // E-118 곁 값일 때만 설정
}

// DEKMaterial은 키 관리 호출로부터 잠시 빌린 평문 DEK와 감싼 DEK다.
type DEKMaterial struct {
	PlaintextDEK []byte // 사용 직후 Zeroize() 호출
	WrappedDEK   []byte // [ver:1][nonce:12][gcm(dek)+tag]
	KeyVersion   int32
}

// KeyProvider는 역할이 keysclient를 감싸 dal/envelope에 주입하는 콜백이다(규칙 5).
type KeyProvider interface {
	CreateDEK(ctx context.Context, keyClass string, ref RecordRef) (DEKMaterial, error)
	UnwrapDEK(ctx context.Context, keyClass string, ref RecordRef, wrappedDEK []byte, keyVersion int32) ([]byte, error)
	UnwrapDEKBatch(ctx context.Context, keyClass string, reqs []BatchUnwrapItem) ([][]byte, error)
}

type SealedRecord struct {
	WrappedDEK []byte
	KeyVersion int32
	Body       []byte // [ver:1][nonce:12][aes256gcm({"v":1,...}, AAD)]
}

// SealJSON은 버전을 붙인 JSON({"v":1,...})을 AES-256-GCM으로 암호화하고 DEK 평문을 제로화한다.
func SealJSON(ctx context.Context, kp KeyProvider, keyClass string, ref RecordRef, schemaVer int, payload any) (SealedRecord, error)

// OpenJSON은 AAD 검증과 복호화 후 버전을 확인해 dst로 역직렬화한다.
func OpenJSON(ctx context.Context, kp KeyProvider, keyClass string, ref RecordRef, rec SealedRecord, dst any) (schemaVer int, err error)

// BuildBodyAAD는 2바이트 big-endian 길이 접두사로 dd-body-aad-v1 바이트열을 조립한다.
func BuildBodyAAD(ref RecordRef) ([]byte, error)

// Zeroize는 슬라이스 메모리를 0으로 덮어쓴다(최선 노력, DP-05).
func Zeroize(b []byte)
```

```go
package multiws // github.com/0xmhha/duckduck/internal/lib/dal/multiws

import (
	"context"

	"github.com/0xmhha/duckduck/internal/lib/dal"
	"github.com/0xmhha/duckduck/internal/lib/ids"
)

// MembersTx는 CP-02 SSE 전달 전용으로 동일 트랜잭션 내 소속 workspace 목록을 확정한다.
type MembersTx interface {
	dal.Tx
	AccountID() ids.AccountID
	MemberWorkspaces() []ids.WorkspaceID
}

// AnonUsageDelta는 WorkspaceID와 AccountID를 구조적으로 포함하지 않는다(archcheck 강제).
type AnonUsageDelta struct {
	PeriodBucket string // 예: "2026-12-14"
	Subject      string // "platform" 또는 "plugin:<id>@<ver>"
	Metric       string // spec/registries/usage_metrics.json 코드
	Value        string // 고정소수점 문자열(numeric)
}

func WithMembersTx(ctx context.Context, db dal.DB, acctID ids.AccountID, fn func(MembersTx) error) error
func WithUsageAggTx(ctx context.Context, db dal.DB, fn func(tx dal.Tx) ([]AnonUsageDelta, error)) ([]AnonUsageDelta, error)
```

### 2.4 오류 및 실패 계약 (`CP-05`)

- `ErrMissingContext`: `wsID`/`acctID`가 영값(zero UUID)이거나 `hashes`가 비거나 3개 이상이면 쿼리를 생성하지 않고 즉시 실패한다(fail-closed, `TC-809-2`).
- `ErrWorkspaceBoundaryViolation`: `AssertWorkspaceRow` 불일치 시 결과를 즉시 폐기하고 `CP-10`에 `workspace_boundary_violation` 감사 사건을 기록한다(`TC-809-5`).
- `ErrInsecureCredFilePermissions`: `.cred` 파일 권한이 `0400`/`0600` 초과이거나 파일이 비어 있으면 기동을 거부한다(`TC-824-19`).
- `ErrAADVerificationFailed`: 타 workspace/타 레코드 암호문 이식 시 AES-256-GCM 태그 검증 실패를 반환하고 평문 폴백을 금지한다(`TC-810-4`).
- `ErrObjectPathTraversal`: `relKey`에 `..`, 선행 `/`, NUL 바이트가 포함되거나 `storageKey`가 `workspaces/<wsID>/`로 시작하지 않으면 거부한다(`TC-809-1`).

---

## 3. `CP-11` 허용 목록 운영 로거 및 관측 (`internal/lib/obs`)

`CP-11`은 6개 서버 역할 전체에서 유일하게 허용된 로그·지표 출력 창구다(`ADR-012`, `ADR-035`, `F-439`). 표준 `log`, `slog.New`, `slog.Info`, `fmt.Print*`, `println`의 직접 호출은 `tools/archcheck`가 CI에서 차단한다.

### 3.1 처리 파이프라인

1. **사건별 필드 허용 목록 적용**: 이벤트 코드(`EventCode`)에 등록된 허용 필드 키만 통과시킨다. 미등록 이벤트 코드이거나 빈 허용 목록이면 사용자 지정 필드를 전부 버린다(기본 거부).
2. **상관 ID 자동 부착**: `context.Context`에서 `request_id`, `workspace_id`, `run_id`, `step_id`, `role`만 허용 메타 필드로 자동 주입한다.
3. **비교용 값 HMAC**: `HashedAttr(wsID, fieldName, raw)`는 주입된 `LogKeyProvider`로 해당 workspace의 1시간 캐시 로그용 키(`D-84`)를 가져와 `HMAC-SHA-256(key, fieldName || 0x00 || raw)`의 16진 앞 16바이트를 남긴다. 키 조회 실패 시 키 없는 해시로 폴백하지 않고 해당 필드를 드롭한다(`ADR-035` 결정 4).
4. **2차 탐지 마스킹(GP-8 동등 규칙)**: 허용된 문자열 필드 값에 대해 컴파일된 비밀·PII 정규식(API 키 접두사, JWT, Bearer 토큰, 카드번호, 주민등록번호, 이메일, DB DSN 패턴)을 검사해 일치 시 `[REDACTED:<kind>]`로 치환하고 `obs_redaction_hits_total` 카운터를 증가시킨다.
5. **오류 살균(SanitizeError)**: `SafeError(field, kind, code)` 형식으로 필드명·유형·오류 코드만 남기고 원시 입력값이나 외부 응답 본문은 제거한다.

### 3.2 Go 인터페이스 시그니처 (`obs`)

```go
package obs // github.com/0xmhha/duckduck/internal/lib/obs

import (
	"context"
	"io"
	"log/slog"

	"github.com/0xmhha/duckduck/internal/lib/ids"
)

type EventCode string

// LogKeyProvider는 역할이 keysclient로 1시간 캐시한 workspace 로그용 키를 주입한다.
type LogKeyProvider interface {
	GetLogKey(ctx context.Context, wsID ids.WorkspaceID) (key []byte, ok bool)
}

type AllowlistRegistry interface {
	AllowedFields(code EventCode) (fields map[string]struct{}, exists bool)
}

type Logger interface {
	Log(ctx context.Context, level slog.Level, code EventCode, attrs ...Attr)
	Error(ctx context.Context, code EventCode, err error, attrs ...Attr)
	WithComponent(cp string) Logger
}

type Attr struct {
	Key        string
	Value      any
	NeedsHMAC  bool
	HMACScope  *ids.WorkspaceID
}

func SafeAttr(key string, val any) Attr
func HashedAttr(key string, wsID ids.WorkspaceID, rawValue string) Attr
func NewLogger(role string, out io.Writer, reg AllowlistRegistry, kp LogKeyProvider) Logger

// Metrics는 Prometheus 텍스트 형식을 내놓으며 라벨 값에 PII·workspace 이름을 금지한다.
type Metrics interface {
	IncCounter(name string, labels map[string]string)
	ObserveDurationMs(name string, labels map[string]string, ms float64)
	WritePrometheus(w io.Writer)
}
```

---

## 4. `CP-37` PostgreSQL `SKIP LOCKED` 대기열과 시계 (`internal/lib/queue`)

`CP-37`은 `core`와 `engine`이 공유하는 내구 작업 대기열과 예약 시계다(`ADR-003`). 외부 브로커 없이 PostgreSQL 테이블 2개(`ops.workspace_job` `E-111`, `ops.installation_job` `E-119`)와 `LISTEN`/`NOTIFY`로 동작한다.

### 4.1 핵심 동작 매개변수 및 2단계 꺼내기 흐름

| 항목 | 확정값 | 근거 |
|---|---|---|
| 임대 기간 (`LeaseDuration`) | `30s` (출발값) | `ADR-003` 결정 3, `OD-154` |
| 임대 갱신 주기 (`RenewInterval`) | `10s` | `ADR-003` 결정 3 |
| 폴링 백업 주기 (`PollInterval`) | `1s` (`NOTIFY` 유실 대비) | `ADR-003` 결정 10 |
| 깨우기 채널 (`NOTIFY`) | `dd_ws_job`, `dd_inst_job` (식별자/힌트만 전달, 본문 없음) | `ADR-008` 결정 8 |
| 끝난 작업 보존 기한 | 완료 후 `7d` (`retention`이 정리) | `ADR-003` 결정 14 |
| 최대 재시도 및 지수 백오프 | 기본 5회, `min(5m, 2^attempts * 1s)` + 지터 | `ADR-003`, `F-307` |

2단계 꺼내기(격리 보장):
1. **1단계 (`queue_picker` 계정)**: `ops.workspace_job`의 꺼내기 컬럼만 읽어 `FOR UPDATE SKIP LOCKED`로 행 1건을 선택하고 `lease_owner`, `lease_expires_at = now() + 30s`, `lease_generation = lease_generation + 1`을 갱신한다. `target_ref`는 `queue_picker`에 `SELECT` 권한이 없으므로 읽지 못한다. SaaS 모드에서는 최근 실행이 적은 `workspace_id` 우선 순위(공정성 쿼리)를 적용한다.
2. **2단계 (역할 앱 계정 + RLS 문맥)**: 얻은 `(job_id, workspace_id, lease_generation)`으로 `dal.DB.WithWorkspaceTx(ctx, wsID, nil, ...)`를 열어 `target_ref`를 읽고, 작업 행의 `workspace_id`와 문맥 일치 여부를 재검증한다(`DP-24`). `ops.installation_job`은 `context_kind`에 따라 `WithInstallationTx` 또는 `WithAccountTx`로 전환한다.
3. **임대 갱신 및 세대 펜싱**: 워커 백그라운드 고루틴이 `10s`마다 `UPDATE ops.workspace_job SET lease_expires_at = now() + interval '30 seconds' WHERE workspace_id = $1 AND id = $2 AND lease_owner = $3 AND lease_generation = $4 AND finished_at IS NULL`을 실행한다. 영향 행이 `0`이면 임대 상실로 판정하고 작업 `context.CancelFunc`를 즉시 호출해 실행을 중단한다(`QA-21`).

### 4.2 Go 인터페이스 시그니처 (`queue`)

```go
package queue // github.com/0xmhha/duckduck/internal/lib/queue

import (
	"context"
	"encoding/json"
	"time"

	"github.com/0xmhha/duckduck/internal/lib/dal"
	"github.com/0xmhha/duckduck/internal/lib/ids"
)

type WorkspaceJobKind string

const (
	JobStepRun       WorkspaceJobKind = "step_run"
	JobWakeup        WorkspaceJobKind = "wakeup"
	JobDeadline      WorkspaceJobKind = "deadline"
	JobScheduleCheck WorkspaceJobKind = "schedule_check"
	JobNotifySend    WorkspaceJobKind = "notify_send"
	JobCleanup       WorkspaceJobKind = "cleanup"
)

type InstallationJobKind string

const (
	InstJobMarketListFetch     InstallationJobKind = "market_list_fetch"
	InstJobRevocationListFetch InstallationJobKind = "revocation_list_fetch"
	InstJobChainEndSign        InstallationJobKind = "chain_end_sign"
	InstJobRetention           InstallationJobKind = "installation_retention"
	InstJobAccountCleanup      InstallationJobKind = "account_cleanup"
	InstJobWorkspaceDelete     InstallationJobKind = "workspace_delete"
	InstJobWithdrawal          InstallationJobKind = "withdrawal"
)

type Lease struct {
	JobID      ids.JobID
	Generation int64
	Owner      string
	ExpiresAt  time.Time
}

type WorkspaceJob struct {
	Lease
	WorkspaceID ids.WorkspaceID
	Kind        WorkspaceJobKind
	TargetRef   json.RawMessage // 내용 원문 금지, 참조 ID·단계만 허용
	RunAt       time.Time
	Attempts    int64
}

type Enqueuer interface {
	// EnqueueWorkspaceTx는 호출자의 workspace 트랜잭션 안에서 작업을 넣고 커밋 시 NOTIFY를 쏜다.
	EnqueueWorkspaceTx(ctx context.Context, tx dal.WorkspaceTx, kind WorkspaceJobKind, targetRef any, runAt time.Time) (ids.JobID, error)
	EnqueueInstallationTx(ctx context.Context, tx dal.Tx, kind InstallationJobKind, acctID *ids.AccountID, wsID *ids.WorkspaceID, targetRef any, runAt time.Time) (ids.JobID, error)
}

type WorkspaceHandler func(ctx context.Context, job WorkspaceJob) error
type InstallationHandler func(ctx context.Context, job InstallationJob) error

type Worker interface {
	RegisterWorkspace(kind WorkspaceJobKind, h WorkspaceHandler)
	RegisterInstallation(kind InstallationJobKind, h InstallationHandler)
	Run(ctx context.Context) error
}

// Clock은 단위 시험에서 가상 시각을 주입하기 위한 시계 인터페이스다.
type Clock interface {
	Now() time.Time
}
```

### 4.3 소유 테이블 및 PG 역할 (`CP-37`)

| 테이블 | 엔티티 | 소유 | 읽기/쓰기 PG 역할 | RLS 정책 |
|---|---|---|---|---|
| `ops.workspace_job` | `E-111` | `CP-37` | `core`(SIUD), `engine`(SIUD), `queue_picker`(컬럼 한정 S, 임대 컬럼 U), `retention`(sDM) | `workspace_job_ws` (`workspace_id = ctx.workspace_id()`), `workspace_job_pick`/`lease` (`queue_picker` 전용) |
| `ops.installation_job` | `E-119` | `CP-37` | `core`(SIUD), `engine`(SIUD), `queue_picker`(컬럼 한정 S, 임대 컬럼 U) | `installation_job_ctx` (`installation` 또는 본인 `account`), `installation_job_pick`/`lease` (`queue_picker` 전용) |

---

## 5. `internal/lib/canonicaljson` (`jcs-nfc-sha256-v1`, Go 1.26)

`OD-165`와 `data-protection.md` 6.10절에 따라 Brain version(`D-05`), Agent revision(`D-06`), Action 인자 지문, 정책 해시의 결정적 해시를 계산한다. Go 1.26에서 구현하되 Go 1.27 표준 `encoding/json/jsontext.Value.Canonicalize`로 파일 1개만 교체할 수 있도록 인터페이스를 분리한다.

### 5.1 5단계 정준화 파이프라인

1. **원시 UTF-8 및 대리 코드값 검사**: 유효하지 않은 UTF-8 바이트 시퀀스와 짝 없는 UTF-16 대리 코드포인트(`\uD800`~`\uDFFF`)를 즉시 거부한다(`ErrInvalidUTF8`, `ErrLoneSurrogate`).
2. **문자열 값·키 정규화**: JSON 구문 트리 파싱 후 모든 객체 키와 문자열 값에 대해 `\r\n` 및 `\r`을 `\n`으로 통일하고 `golang.org/x/text/unicode/norm.NFC.String`을 적용한다. NFKC는 절대 사용하지 않는다.
3. **정규화 후 중복 키 거부**: NFD 키와 NFC 키가 정규화 뒤 충돌하는 경우를 포함해 동일 객체 내 중복 키가 발견되면 즉시 `ErrDuplicateKey`를 반환한다(조용히 덮어쓰지 않는다).
4. **I-JSON 숫자 엄격 검사**: `NaN`, `Infinity`, `-Infinity`, IEEE-754 배정밀도로 정확히 표현 불가한 수, 정수 리터럴 중 `|n| > 9007199254740991` (`2^53 - 1`) 또는 정밀도 손실이 발생하는 수는 `ErrUnsafeNumber`로 거부한다. 큰 정수와 정밀 금액은 문자열로 표기해야 한다.
5. **RFC 8785 직렬화 및 SHA-256**: 객체 키를 UTF-16 코드 단위 사전순(RFC 8785 3.2.3절)으로 정렬하고, 숫자는 ES6 `Number.prototype.toString()` 규칙(RFC 8785 3.2.2.3절)으로 직렬화하며, 공백 없는 UTF-8 바이트에 SHA-256을 계산한다.

### 5.2 Go 인터페이스 시그니처

```go
package canonicaljson // github.com/0xmhha/duckduck/internal/lib/canonicaljson

const SchemeJCSNFCSHA256V1 = "jcs-nfc-sha256-v1"

type Digest struct {
	Scheme    string   // "jcs-nfc-sha256-v1"
	Canonical []byte   // RFC 8785 정준 UTF-8 바이트 (저장용 NFC 정규화 완료본)
	SHA256    [32]byte // SHA-256(Canonical)
}

type Canonicalizer interface {
	Scheme() string
	// Canonicalize는 원시 JSON 입력을 검증·정규화·정준화하고 SHA-256 해시를 반환한다.
	Canonicalize(rawJSON []byte) (Digest, error)
	// VerifySaved는 이미 정규화되어 저장된 본문을 재정규화 없이 정준화해 해시를 대조한다.
	VerifySaved(savedCanonical []byte, expected [32]byte) error
}

// NewGo126는 Go 1.26용 RFC 8785 + NFC 구현체를 반환한다(OD-165).
func NewGo126() Canonicalizer
```

---

## 6. `internal/lib/outboxappend` (`CP-02`/`CP-21` 공유 Outbox 덧붙이기)

`OD-162`, `OD-168`(1번), `dependency-policy.md` 7.4절 규칙 10에 따라 실시간 사건 outbox(`ops.realtime_event`, `E-112`)에 쓰는 유일한 패키지다. `CP-02`(`core/internal/gateway`)와 `CP-21`(`engine/internal/runner`)만 import할 수 있다.

### 6.1 `pg_advisory_xact_lock` 커밋 순서 보장 (`OD-168` 1번)

`ops.realtime_event.seq`는 `GENERATED ALWAYS AS IDENTITY` 컬럼이므로 동시 트랜잭션 2개가 각각 `seq=101`, `seq=102`를 할당받은 뒤 `102`가 먼저 커밋되면 SSE 클라이언트가 `Last-Event-ID: 102`로 전진해 뒤늦게 커밋된 `101`을 영구 누락하는 경합이 발생한다(`physical-schema.md` 12장 8번). 이를 원천 차단하기 위해 `AppendTx`는 `INSERT` 직전에 동일 트랜잭션 안에서 수신 계정별 권고 잠금을 건다.

```sql
-- 1. 수신 계정 단위 트랜잭션 권고 잠금 (고정 도메인 상수 0x4F555442 = 'OUTB' + account_id 해시)
SELECT pg_advisory_xact_lock(hashtextextended('dd-outbox-v1:' || $1::text, 0));
-- 2. seq 할당 및 암호문 삽입 (커밋 순서 == seq 단조 증가 순서 보장)
INSERT INTO ops.realtime_event
  (id, workspace_id, recipient_account_id, kind, source_ref, grade, provenance, suspicion, delete_after, wrapped_dek, key_version, body)
VALUES (...) RETURNING seq;
-- 3. 커밋 시점에 리스너 깨우기 (식별자만 전달, 내용 없음)
SELECT pg_notify('dd_realtime', $1::text);
```

### 6.2 `D-C3` 비적재 불변식 및 Go 인터페이스

`grade == "D-C3"` 또는 `"D-C4"`인 사건은 본문 조각을 outbox에 싣지 않는다(`ADR-016` 결정 10, `architecture.md` 3.4절). `AppendTx`는 `payload`를 무시하고 `{"v":1,"mode":"ref_only","source_ref":...}` 포인터만 암호화해 저장한다. 클라이언트는 해당 이벤트를 받으면 API로 원본을 다시 조회해 행 정책과 등급 검사를 재통과한다.

```go
package outboxappend // github.com/0xmhha/duckduck/internal/lib/outboxappend

import (
	"context"
	"encoding/json"

	"github.com/0xmhha/duckduck/internal/lib/dal"
	"github.com/0xmhha/duckduck/internal/lib/envelope"
	"github.com/0xmhha/duckduck/internal/lib/ids"
)

type EventKind string

const (
	KindAnswerChunk        EventKind = "answer_chunk"
	KindNotification       EventKind = "notification"
	KindApprovalCardUpdate EventKind = "approval_card_update"
	KindReadMark           EventKind = "read_mark"
)

type SourceRef struct {
	EntityKind string `json:"entity_kind"` // "message" | "notification" | "approval_request"
	EntityID   string `json:"entity_id"`
}

type EventInput struct {
	RecipientAccountID ids.AccountID
	Kind               EventKind
	SourceRef          SourceRef
	Grade              string   // "D-C2" | "D-C3" (D-C0/D-C1은 D-C2로 승격, D-C4는 거부)
	Provenance         []string // owner|platform|external|model
	Suspicion          bool
	GP7VerdictID       string          // GP-7 판정 통과 증빙 ID (비어 있으면 거부)
	Payload            json.RawMessage // Grade >= D-C3이면 자동 제거 후 ref_only 저장
}

// AppendTx는 호출자의 WorkspaceTx 안에서 잠금·암호화·삽입·NOTIFY를 원자적으로 수행한다.
// 읽기·수정·삭제 함수는 의도적으로 제공하지 않는다(규칙 10).
func AppendTx(ctx context.Context, tx dal.WorkspaceTx, kp envelope.KeyProvider, in EventInput) (seq int64, err error)
```

---

## 7. `tools/archcheck` 정적 경계 검사기

`tools/archcheck`는 `dependency-policy.md` 7.3~7.6절의 모든 경계 규칙을 CI와 로컬 개발에서 강제한다(`OD-167`, `OD-171`). 단일 규칙 파일 `tools/archcheck/rules.yaml`이 `internal/contracts/allowlist` 런타임 호출 허용 표 생성 및 정적 검사의 단일 정본 역할을 한다.

### 7.1 6대 검사기 구성

| 검사기 ID | 구현 방식 | 강제하는 규칙 (`dependency-policy.md` 7장) |
|---|---|---|
| `AC-01` Apache-2.0 라이선스 격리 | `GOWORK=off go list -deps -test -json ./...` + `package.json` 파서 + `tsc --build` | `spec/`, `sdk/`, `clients/`의 `go.mod`·`Deps`에 핵심 모듈 `Module.Path` 0건. `sdk/`<->`clients/` 상호 import 금지 |
| `AC-02` 역할 트리·계약 경계 | `go list -deps -test -json ./...` | 역할 간 `internal/roles/A`->`internal/roles/B` 금지. 역할 시작 패키지는 `cmd/duckduck`, `cmd/duckduck-dev`, 통합 시험 트리만 import. 배포 바이너리(`cmd/duckduck`) `Deps`에 통합 시험 트리 0건. 호출 허용 표에 없는 계약 import 금지 |
| `AC-03` 능력 및 DB 계정 경계 | `go list` + `go/analysis` | 바깥 HTTP/Dial은 `egress`만(`keys/internal/rootprotect` 예외: `DefaultTransport`, `ProxyFromEnvironment`, `InsecureSkipVerify` 금지). `docker`/`containerd`/`runsc`는 `sandboxd`만. `pgx`는 `dal`만. 12개 `dal/roles/*`는 지정 트리 1곳만. `slog`/`log`/`fmt.Print*`는 `obs` 밖 금지. `ed25519.Sign`/`ecdsa.Sign*`은 `keys`(및 `guard` 증표 서명)만 |
| `AC-04` 문맥·Outbox 리터럴 검사 | `go/analysis` AST 문자열 리터럴 스캐너 + SQL 스캐너 | `dal/ctxset` 밖 Go 코드에 `"ddk."` 또는 대소문자 무관 `"set_config"` 리터럴 금지. `migrations/` SQL에서 `"ddk."`는 `ctx.*` 함수 본문 외 금지, `set_config` 금지. `"ops.realtime_event"` 리터럴은 `gateway`와 `outboxappend` 밖 금지 |
| `AC-05` 타입 누출 및 동시 import 금지 | `go/analysis` 타입 그래프 순회 | `multiws.AnonUsageDelta`, 신고 타입(`guardreport`, `E-94`), 에이전트 내보내기 타입 내부 재귀 필드에 `ids.WorkspaceID`·`ids.AgentID`·`ids.RunID` 금지. DB 역할 핸들 공개 반환/필드 금지. 평가 저장 패키지와 `egressproxy` 동시 import 금지 |
| `AC-06` `keys` 5역할 계약·공용 라이브러리 순수성 | `go list` | `internal/lib/*`가 `internal/roles/*` 또는 `internal/contracts/*` import 금지. `keysclient/<role>`은 해당 `<role>` 트리만 import, `keysclient/bootstrap`은 5역할 시작 패키지만 import |

```go
package archcheck // github.com/0xmhha/duckduck/tools/archcheck

type Violation struct {
	RuleID  string // "AC-01" .. "AC-06"
	Package string
	File    string
	Line    int
	Message string
}

type Runner interface {
	CheckAll(repoRoot string, rulesPath string) ([]Violation, error)
}
```

---

## 8. `SR` / `QA` / `DP` 추적표 및 자동화 시험 계획

### 8.1 추적표

| 요구 ID | 충족 설계 메커니즘 | 검증 시험 ID |
|---|---|---|
| `SR-03`, `SR-51`, `QA-10`, `DP-23`, `DP-24` | `CP-05` 문맥 강제 Tx, `FORCE RLS` + 12개 `NOBYPASSRLS` 역할, `AssertWorkspaceRow`, `ObjectStore` 접두사 | `TC-809-1`~`TC-809-7`, `SP-03` |
| `SR-52`, `DP-02` | `envelope` AES-256-GCM + `dd-body-aad-v1`/`dd-dek-aad-v1` 바인딩 | `TC-810-1`, `TC-810-4`, `SP-01` |
| `SR-55`, `QA-12`, `DP-13` | `CP-11` 허용 목록 우선 로거, 로그용 키 HMAC(미가용 시 드롭), GP-8 마스킹, `archcheck` `AC-03` | `TC-439-1`~`TC-439-4`, `TC-812-6` |
| `SR-05`, `DP-26` | `canonicaljson` `jcs-nfc-sha256-v1` (NFC + LF + 중복키·수 검사 + RFC 8785) | `TC-208-1`, `SP-05` |
| `QA-04`, `QA-06`, `QA-21`, `QA-22` | `CP-37` `SKIP LOCKED`, 30s 임대/10s 갱신, `lease_generation` 펜싱, `NOTIFY`+1s 폴링 | `M01-Q-01`~`M01-Q-05` |
| `QA-05`, `ADR-008`, `OD-168` | `outboxappend` `pg_advisory_xact_lock` + `D-C3` `ref_only` 강제 | `SP-06`, `M01-OB-01`~`M01-OB-03` |
| `ADR-013`, `ADR-041` | `tools/archcheck` 6대 검사기 + 규칙 위반 음성 시험 패키지 | `M01-AC-01`~`M01-AC-06` |

### 8.2 자동화 시험 케이스

| 시험 ID | 수준 | 시나리오 | 통과 조건 |
|---|---|---|---|
| `M01-DAL-01` (`TC-809-2`) | 통합 | 영값 `WorkspaceID` 및 문맥 미설정 쿼리를 `dal` 및 원시 `core` 역할 연결로 실행한다 | `dal`은 `ErrMissingContext` 반환, 원시 연결은 `FORCE RLS`로 전 표 `0행` 반환 |
| `M01-DAL-02` (`SP-03`) | 보안 | 10개 앱·좁은 DB 역할로 타 workspace 조회, `SET ROLE`, `PGPASSWORD=wrong` 환경 변수 주입을 수행한다 | 타 workspace 반환 `0건`, 권한 상승 `0건`, 환경 변수 무시 100% |
| `M01-DAL-03` (`TC-824-19`) | 단위 | 권한 `0644`인 `.cred` 파일과 심볼릭 링크 대상 `0640` 파일로 `dal/roles/core.Open`을 호출한다 | 모두 `ErrInsecureCredFilePermissions`로 기동 실패 |
| `M01-DAL-04` (`TC-809-5`) | 단위 | 모의 `Tx`가 타 `WorkspaceID` 행을 반환하도록 주입하고 `AssertWorkspaceRow`를 호출한다 | `ErrWorkspaceBoundaryViolation` 반환 및 경계 위반 감사 콜백 1회 호출 |
| `M01-DAL-05` (`#21`) | 통합 | `multiws.WithUsageAggTx` 안에서 `app.workspace_usage_stat`과 `app.message`를 각각 조회한다 | `E-27`만 반환되고 `app.message` 등 타 표는 `0행` 반환. 반환값에 ID 필드 0건 |
| `M01-ENV-01` (`TC-810-4`) | 단위 | `SealJSON`으로 생성한 `Body`를 다른 `RecordID` 또는 `WorkspaceID`의 `RecordRef`로 `OpenJSON`한다 | `ErrAADVerificationFailed` 반환, `KeyVersion`만 바뀐 re-wrap 뒤에는 기존 `Body` 정상 복호 |
| `M01-OBS-01` (`TC-439-1`~`4`) | 보안 | 미등록 필드·가짜 Bearer 토큰·가짜 주민등록번호·키 미가용 HMAC 필드를 `obs.Logger`에 전달한다 | 미등록 필드 드롭, 민감값 `[REDACTED:*]` 치환, 키 미가용 해시 필드 0건 출력 |
| `M01-Q-01` (`QA-21`) | 통합 | 워커 3대가 `ops.workspace_job` 200건을 동시 소비하고 1대를 임대 중간에 정지(SIGKILL)한다 | 동일 `JobID` 동시 실행 `0건`, 30초 임대 만료 뒤 세대 증가(`lease_generation+1`)로 인계 완료 |
| `M01-Q-02` | 보안 | `queue_picker` 계정으로 `ops.workspace_job.target_ref` `SELECT` 및 `app.run` 조회를 시도한다 | PostgreSQL `permission denied` 오류 100% |
| `M01-CJ-01` (`SP-05`) | 단위 | cyberphone RFC 8785 공식 테스트 벡터, NFD/NFC 키 충돌 JSON, `9007199254740992` 정수, 중복 키를 입력한다 | 공식 벡터 바이트 100% 일치, 금지 입력 4종 모두 오류 반환 |
| `M01-OB-01` (`SP-06`) | 통합 | 50개 고루틴이 동일 수신 계정에 `outboxappend.AppendTx`를 동시 호출하고 SSE 소비자가 `Last-Event-ID`로 100회 재연결한다 | 수신 사건 누락 `0건`, 중복 `0건`, `seq` 역전 `0건` |
| `M01-OB-02` | 단위 | `Grade: "D-C3"`, `Payload: {"secret_text":"민감"}`으로 `AppendTx`를 호출한 뒤 복호화한다 | 저장 본문이 `{"v":1,"mode":"ref_only",...}`이며 원문 문자열 `0건` |
| `M01-AC-01`~`06` | 정적 | `tools/archcheck/testdata/violations/`에 6대 규칙별 의도적 위반 패키지를 두고 `archcheck`를 실행한다 | 모든 위반 케이스에서 기대 `RuleID`로 비정상 종료(exit != 0) |
