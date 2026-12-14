# M-08 상세 모듈 설계: Plugin 규격·SDK, 마켓플레이스, 자동 검증, 설치·동의·회수

- 문서 ID: `M-08`
- 단계: Phase 4 (상세 모듈 설계)
- 작성일: 2026-12-14
- 담당 구성 요소: `CP-31` Plugin 규격(`spec/`, `sdk/`, `clients/`), `CP-29` 마켓 목록과 패키지 저장(`core`), `CP-30` Verification(`core` + 릴리스 CLI), `CP-28` Plugin 설치와 동의(`core`)
- 근거 문서: `docs/30-architecture/architecture.md`, `docs/30-architecture/physical-schema.md`, `docs/30-architecture/data-protection.md`, `docs/30-architecture/dependency-policy.md`, `docs/00-governance/decisions.md` (OD-13, OD-14, OD-57~OD-65, OD-94, OD-105, OD-112, OD-132, OD-140, OD-142, OD-145, OD-147, OD-153, OD-157, OD-160, OD-163~OD-171), `ADR-005`, `ADR-013`, `ADR-041`, `ADR-045`
- 상태: 확정 초안 (M0 구현 기준)

---

## 1. 모듈 범위와 라이선스·데이터 경계

이 문서는 DuckDuck Plugin 생태계의 공개 규격·SDK(`Apache-2.0`)와 설치본 내부 마켓·검증·설치·회수 엔진(`AGPL-3.0-only`)의 상세 설계를 정한다.

1. **`CP-31` Plugin 규격 (`spec/`, `sdk/`, `clients/`, Apache-2.0)**: `duckduck.plugin.v1.schema.json`, Go `sdk` 모듈(`github.com/0xmhha/duckduck/sdk`), MCP stdio 프로토콜 래퍼, OpenAPI 3.1 계약, 핵심 모듈 의존성 0개(`ADR-013`).
2. **`CP-29` 마켓 목록과 패키지 저장 (`core`)**: Ed25519 서명 공식 정적 카탈로그, 설치본 관리자가 추가하는 사용자 지정 마켓(`Plugin@Market`), 단조 판 번호 롤백 방지·만료·SHA-256 다이제스트 검증(`QA-14`), 로컬 설치본 단위 평가(`F-670`, `F-671`), 내장 기본 플랫폼 Block(`OD-140`, `OD-142`, `OD-145`).
3. **`CP-30` 자동 검증 엔진 (`core` + 릴리스 검증 CLI)**: 3단계 자동 검증(정적 manifest 검사 `F-623` + `OD-94` + `OD-153` 사칭 검사, `GP-9` 글·프롬프트 검사 `F-624`, `CP-25` 동적 샌드박스 검사 `F-625`), Verification Report(`F-627`), 사용자 지정 마켓의 고위험 종류 즉시 거부(`OD-132`).
4. **`CP-28` Plugin 설치, 동의, 회수 (`core`)**: workspace 단위 설치·제거(`F-650`, `F-652`), 에이전트별 세분화 권한 동의(`F-651`), 권한 증가 업데이트 재동의(`OD-14`, `F-660`), 공식 회수 목록·다이제스트 단위 회수 및 `deprecated`/`suspended`/`revoked` 전파(`QA-13`, `OD-60`, `OD-140`), `engine` `CP-27`용 실행 전 확인 API(`ADR-005` 결정 6).

```mermaid
flowchart TB
  subgraph apache["Apache-2.0 영역 (핵심 import 0건, ADR-013)"]
    SPEC["spec/: plugin.v1.schema.json, catalog/revocation 스키마, OpenAPI 3.1, registries"]
    SDK["sdk/: github.com/0xmhha/duckduck/sdk (manifest 검사기, mcpstdio)"]
    CLIENTS["clients/: Go / TS 공개 API 클라이언트"]
    SDK --> SPEC
    CLIENTS --> SPEC
  end

  subgraph core["core 역할 (AGPL-3.0-only)"]
    CP29["CP-29 마켓 목록·패키지·평가 (market/inst 스키마)"]
    CP30["CP-30 자동 검증 엔진 (E-87 리포트)"]
    CP28["CP-28 workspace 설치·에이전트 동의·회수 집행 (app 스키마)"]
    CP28 -- "단방향 읽기 (설치/버전/회수)" --> CP29
    CP28 -- "설치 시 검증 실행" --> CP30
    CP30 -- "패키지·리포트 저장" --> CP29
  end

  subgraph others["외부 경계 역할"]
    CP26["egress CP-26 (카탈로그·패키지·회수 목록 위임 수신)"]
    CP23["guard CP-23 (GP-9 글·설명 검사)"]
    CP25["sandboxd CP-25 (plugin_check 동적 검사 + E-83 격리 조회)"]
    CP27["engine CP-27 (Tool 호출 전 실행 확인 + LISTEN/NOTIFY 무효화)"]
  end

  core --> SDK
  core --> SPEC
  CP29 -- "위임 요청" --> CP26
  CP30 -- "GP-9 검사" --> CP23
  CP30 -- "F-541 동적 검사" --> CP25
  CP28 -- "E-83 격리 상태 조회" --> CP25
  CP27 -- "CheckPluginExecution (30초 캐시)" --> CP28
```

### 1.1 의존 방향 불변식 (`dependency-policy.md` 7.3절, 7.5절)

- **라이선스 경계**: `spec/`, `sdk/`, `clients/`는 독립된 `go.mod`와 `package.json`을 갖는다. `GOWORK=off go list -deps -test -json ./...` 결과에 핵심 모듈(`github.com/0xmhha/duckduck`) 패키지가 0개여야 한다.
- **범위 경계 (단방향 참조)**: 마켓 운영(`CP-29`)과 검증(`CP-30`) 코드는 workspace 범위 저장소(`CP-28`, `CP-15`, `app.plugin_install` 등)를 import하지 않는다. 예외적으로 `OD-153` 워크스페이스 내 사칭 검사는 호출자인 `CP-28`이 현재 워크스페이스에 설치된 이름 목록(문자열 슬라이스)만 값으로 `CP-30` 순수 검사 함수에 전달해 경계를 지킨다.
- **평가 비유출 경계**: `CP-29`의 로컬 평가 저장 패키지는 `internal/contracts/egressproxy` 위임 요청 클라이언트를 import하지 않는다(`OD-132`, `dependency-policy.md` 7.5절 5번).

---

## 2. CP-31 Apache-2.0 규격, SDK, 클라이언트 (`spec/`, `sdk/`, `clients/`)

### 2.1 디렉터리 및 모듈 배치 (`ADR-013`)

```text
spec/
  LICENSE                                 # Apache-2.0
  go.mod                                  # module github.com/0xmhha/duckduck/spec (외부 의존성 0)
  schemas/
    duckduck.plugin.v1.schema.json        # F-601~F-605 Plugin manifest JSON Schema (Draft 2020-12)
    duckduck.catalog.v1.schema.json       # F-663 서명된 정적 마켓 카탈로그 스키마
    duckduck.revocation.v1.schema.json    # F-661 공식 회수 목록 스키마
  openapi/
    duckduck.v1.yaml                      # OpenAPI 3.1 REST + SSE 계약 (ADR-008)
  registries/
    audit_events.json                     # E-24 닫힌 event_kind 단일 정본 (OD-168)
    notification_events.json              # F-710 / E-105 닫힌 중요도 단일 정본 (OD-84, OD-168)
  embed.go                                # //go:embed 로 Go 모듈에 스키마·레지스트리 내장

sdk/
  LICENSE                                 # Apache-2.0
  go.mod                                  # module github.com/0xmhha/duckduck/sdk (require spec)
  manifest/
    types.go                              # ManifestV1, BlockDecl, ToolDecl, PermissionDecl, ConnectionDecl
    validate.go                           # 구조·규칙 검사기 (핵심과 Plugin 작성자가 동일 코드 사용)
    summary.go                            # 권한 요약(permission_summary) 및 결정적 SHA-256 다이제스트 계산
  mcpstdio/
    protocol.go                           # JSON-RPC 2.0 MCP stdio 프레임 정의 및 크기 제한(4 MiB)
    server.go                             # Plugin 작성자용 MCP stdio 서버 래퍼 (stdout 오염 방지)
    client.go                             # 호스트용 MCP stdio 클라이언트 어댑터 (OD-13 규격 격리)
  ts/
    package.json                          # @duckduck/sdk (Apache-2.0, web/ 의존 금지)
    tsconfig.json                         # "composite": true, include: ["src"]

clients/
  LICENSE                                 # Apache-2.0
  go/
    go.mod                                # module github.com/0xmhha/duckduck/clients/go (require spec)
    client.go                             # OpenAPI 3.1 기반 REST + SSE 클라이언트
  ts/
    package.json                          # @duckduck/client (Apache-2.0, sdk/·web/ 의존 금지)
    tsconfig.json                         # "composite": true, include: ["src"]
    src/index.ts                          # 타입 안전 REST + EventSource/Last-Event-ID 클라이언트
```

모든 소스 파일 첫 줄에 `// SPDX-License-Identifier: Apache-2.0` 헤더를 강제하며 CI에서 누락 0건을 검사한다(`ADR-013` 확인 방법 2).

### 2.2 `duckduck.plugin.v1.schema.json` 핵심 구조와 Go 타입 (`github.com/0xmhha/duckduck/sdk/manifest`)

```go
// SPDX-License-Identifier: Apache-2.0
package manifest

// RuntimeKind는 OD-13 및 ADR-005의 4가지 실행 방식이다.
type RuntimeKind string

const (
	RuntimeDeclarative RuntimeKind = "declarative" // 코드 없음, CP-26 위임 요청
	RuntimeContainer   RuntimeKind = "container"   // Sandbox 안 MCP stdio 서버
	RuntimeRemoteMCP   RuntimeKind = "remote_mcp"  // P1
	RuntimeWASM        RuntimeKind = "wasm"        // P2
)

// BlockKind는 OD-11의 6가지 Block kind다.
type BlockKind string

const (
	BlockTrigger   BlockKind = "trigger"
	BlockKnowledge BlockKind = "knowledge"
	BlockModel     BlockKind = "model"
	BlockTool      BlockKind = "tool"
	BlockGuard     BlockKind = "guard"
	BlockChannel   BlockKind = "channel"
)

// RiskTier는 OD-08 및 F-603의 3단계 Action 위험 등급이다.
type RiskTier string

const (
	RiskRead              RiskTier = "read"
	RiskReversibleWrite   RiskTier = "reversible_write"
	RiskIrreversibleWrite RiskTier = "irreversible_write"
)

type ManifestV1 struct {
	SchemaVersion string           `json:"schema_version"` // 반드시 "duckduck.plugin.v1"
	ID            string           `json:"id"`             // "<namespace>/<name>", 정규식 ^[a-z0-9-]+/[a-z0-9-]+$
	Name          string           `json:"name"`
	Version       string           `json:"version"`        // SemVer 2.0.0
	Publisher     string           `json:"publisher"`
	Description   string           `json:"description"`
	FlowSummary   string           `json:"flow_summary"`   // UX-P-05: "시작 > 행동 > 결과 > 답하기"
	Runtime       RuntimeSpec      `json:"runtime"`
	Blocks        []BlockDecl      `json:"blocks"`
	Permissions   PermissionDecl   `json:"permissions"`
	Connections   []ConnectionDecl `json:"connections,omitempty"`
	SBOMDigest    string           `json:"sbom_digest"`    // CycloneDX JSON SHA-256 (OD-157, ADR-045)
}

type RuntimeSpec struct {
	Kind           RuntimeKind `json:"kind"`
	ImageDigest    string      `json:"image_digest,omitempty"`    // container 시 필수 (sha256:...)
	Entrypoint     []string    `json:"entrypoint,omitempty"`      // container 시 필수
	MemoryLimitMiB int         `json:"memory_limit_mib,omitempty"` // F-501 프로파일 상한으로 잘림
	CPUMilli       int         `json:"cpu_milli,omitempty"`
}

type BlockDecl struct {
	ID            string         `json:"id"`
	Kind          BlockKind      `json:"kind"`
	Title         string         `json:"title"`
	AllowedSlots  []string       `json:"allowed_slots"` // F-120 짝 표와 대조
	Tools         []ToolDecl     `json:"tools,omitempty"`
	DeclarativeOp *DeclarativeOp `json:"declarative_op,omitempty"`
}

type ToolDecl struct {
	Name               string                 `json:"name"`
	Description        string                 `json:"description"`
	RiskTier           RiskTier               `json:"risk_tier"`
	MaxAutonomyLevel   string                 `json:"max_autonomy_level"` // "L0"|"L1"|"L2"|"L3" (OD-162)
	IdempotencyKeyPath string                 `json:"idempotency_key_path,omitempty"` // 쓰기 Tool 필수(F-603)
	DryRunSupported    bool                   `json:"dry_run_supported"`
	UndoTool           string                 `json:"undo_tool,omitempty"`
	InputSchema        map[string]any         `json:"input_schema"`
	RequiredScopes     []string               `json:"required_scopes,omitempty"`
}

type PermissionDecl struct {
	NetworkHosts    []string `json:"network_hosts"`    // 정확 호스트만, 와일드카드 금지(OD-112)
	DataGradeCap    string   `json:"data_grade_cap"`   // "D-C0"|"D-C1"|"D-C2"|"D-C3" (M0/커스텀은 D-C2 상한)
	Secrets         []string `json:"secrets,omitempty"` // 참조 이름만 선언
	StorageQuotaMiB int      `json:"storage_quota_mib,omitempty"` // OD-59 workspace+Plugin 저장 영역
	OptionalScopes  []string `json:"optional_scopes,omitempty"`
	PublicService   bool     `json:"public_service,omitempty"`
	PaymentAgency   bool     `json:"payment_agency,omitempty"`
}

type ConnectionDecl struct {
	ServiceID       string   `json:"service_id"`
	Method          string   `json:"method"`          // M0: "delegated_auth" | "api_key" ("browser_session" 반려)
	ServiceDomains  []string `json:"service_domains"` // OD-46: 공식 연동 우선 판단 도메인
	AvailableScopes []string `json:"available_scopes"`
	RelayNotice     string   `json:"relay_notice,omitempty"` // OD-53: 메신저 중계 열람 고지
}

// Validate는 구조, F-601~F-605 규칙, OD-94(guard 네트워크 금지)를 검증한다.
func Validate(raw []byte) (ManifestV1, []ValidationError)
```

### 2.3 MCP stdio 프로토콜 래퍼 (`github.com/0xmhha/duckduck/sdk/mcpstdio`)

- **stdout 순수성 보장 (`ADR-005`)**: `NewServer` 생성 시 프로세스의 기존 `os.Stdout`을 프로토콜 전용 라이터로 분리하고, `os.Stdout`을 `os.Stderr`로 재지정해 제3자 라이브러리의 우발적 로그 출력이 JSON-RPC 스트림을 깨뜨리지 않게 한다.
- **프레임 경계 및 퍼징 방어**: 줄바꿈(`\n`) 구분 JSON-RPC 2.0 메시지당 최대 크기 4 MiB, 중첩 깊이 32단계, 호출당 타임아웃(기본 30초)을 강제한다. 형식 오류 시 호스트 프로세스는 죽지 않고 해당 Tool 호출만 `ERR_MCP_PROTOCOL_VIOLATION`으로 실패 처리한다(`ADR-005` 확인 방법 4).
- **버전 어댑터 (`OD-13`)**: MCP 규격 판 번호(예: `2025-06-18`) 협상은 `mcpstdio` 내부에 캡슐화해 외부 규격이 변경되어도 `CP-27`과 Plugin 비즈니스 핸들러가 흔들리지 않게 한다.

---

## 3. CP-29 마켓 목록과 패키지 저장 (`core`)

### 3.1 Go 패키지 구조

```text
internal/roles/core/internal/marketplace/
  catalog.go                  # 공식 정적 카탈로그·사용자 지정 마켓 갱신 및 Ed25519/롤백/만료 검증(F-663, QA-14)
  revocation_sync.go          # 공식 회수 목록 5분 주기 동기화 및 E-96 저장(OD-140, OD-142)
  bundled.go                  # 설치본 내장 기본 플랫폼 Block 5종 로드(OD-105, OD-140, OD-142, OD-145)
  package_store.go            # SHA-256 내용 주소 패키지 저장·무결성 확인(CP-05 파일 저장소)
  listing.go                  # F-640/F-641 카탈로그 검색, Plugin@Market 표시명 생성
  rating.go                   # F-670/F-671 설치본 로컬 평가 작성(GP-9 검사, CP-12 자격 조회, 외부 미전송)
  store.go                    # CP-05 기반 E-84, E-85, E-86, E-88, E-89, E-90, E-96 저장소
```

### 3.2 서명 카탈로그 검증, 롤백 방지 및 내장 기본 Block (`QA-14`, `OD-132`, `OD-169`)

```go
package marketplace

import (
	"context"
	"time"

	"github.com/0xmhha/duckduck/internal/lib/ids"
)

type SignedCatalog struct {
	SchemaVersion string         `json:"schema_version"` // "duckduck.catalog.v1"
	MarketName    string         `json:"market_name"`    // 공식: "official", 커스텀: 관리자 지정 슬러그
	Edition       int64          `json:"edition"`        // 단조 증가 판 번호 (롤백 방지)
	IssuedAt      time.Time      `json:"issued_at"`
	ExpiresAt     time.Time      `json:"expires_at"`     // 기본 24시간
	Entries       []CatalogEntry `json:"entries"`
	Signature     []byte         `json:"signature"`      // Ed25519(jcs-nfc-sha256-v1(payload without signature))
}

type CatalogEntry struct {
	PluginID      string   `json:"plugin_id"`
	Version       string   `json:"version"`
	PackageURL    string   `json:"package_url"`
	PackageDigest [32]byte `json:"package_digest"` // SHA-256 32바이트
	ListingCopy   string   `json:"listing_copy"`
	ManifestJSON  []byte   `json:"manifest_json"`
}

type AddCustomMarketInput struct {
	AdminAccountID       ids.AccountID
	ReauthToken          string   // OD-140: 설치본 관리자 본인 재확인 필수
	Name                 string   // "official" 예약어 금지
	ListURL              string   // https:// 전용
	MirrorURL            string   // 선택
	PublicKey            [32]byte // Ed25519 공개 키
	PublicKeyFingerprint [32]byte // 관리자가 직접 입력한 SHA-256(PublicKey) 지문(OD-132, OD-140)
}

type CatalogService interface {
	SyncMarket(ctx context.Context, marketID ids.MarketID) (SyncResult, error)
	AddCustomMarket(ctx context.Context, in AddCustomMarketInput) (MarketConnection, error)
	RemoveCustomMarket(ctx context.Context, adminID ids.AccountID, reauthToken string, marketID ids.MarketID) error
	FetchAndVerifyPackage(ctx context.Context, versionID ids.PluginVersionID) (VerifiedPackage, error)
	SyncOfficialRevocations(ctx context.Context) (RevocationSyncResult, error)
	SearchListings(ctx context.Context, q SearchQuery) ([]ListingCard, error)
}
```

#### 카탈로그·패키지 5단계 검증 (`QA-14`)

1. **공개 키 지문 일치**: `inst.market_connection`(`E-84`)에 고정된 `public_key_fingerprint`(SHA-256 32바이트)와 검증 키 일치 확인.
2. **Ed25519 서명 검증 (`OD-169`)**: 서명 필드를 제외한 카탈로그 본문을 `jcs-nfc-sha256-v1`로 정준화해 `ed25519.Verify` 수행. 실패 시 거부(`ERR_CATALOG_SIGNATURE_INVALID`).
3. **단조 판 번호 롤백 방지**: `catalog.Edition > conn.LastListEdition` 검증(동일 판이면 무변경, 낮은 판이면 `ERR_CATALOG_ROLLBACK_DETECTED` 거부 및 감사 기록).
4. **만료 검증**: `now < catalog.ExpiresAt` 확인. 만료 카탈로그는 신규 설치를 차단(`ERR_CATALOG_EXPIRED`)하고 `market_catalog_verification_failed` 알림을 보낸다.
5. **패키지 SHA-256 검증**: `CP-26` 위임 요청으로 내려받은 패키지 바이트의 `sha256.Sum256`이 카탈로그 `PackageDigest`와 일치할 때만 `CP-05` 내용 주소 저장소에 기록한다. 불일치 시 즉시 폐기(`ERR_PACKAGE_DIGEST_MISMATCH`).

#### 내장 기본 플랫폼 Block 5종 (`OD-105`, `OD-140`, `OD-142`, `OD-145`)

설치본 바이너리와 함께 플랫폼 전용 이름공간(`platform/*`)과 내장 플랫폼 신뢰 키로 서명된 기본 Block 5종을 동봉한다.

| Block ID | Block Kind | 역할 | 망 분리 환경 동작 (`OD-145`) |
|---|---|---|---|
| `platform/default-model` | `model` | `CP-09` 연결 모델 어댑터(OpenAI/Anthropic/LocalMock) | 회수 목록 미수신 시에도 정상 동작 |
| `platform/schedule-trigger` | `trigger` | 예약(Cron)·감시 주기 Trigger (`F-302`) | 회수 목록 미수신 시에도 정상 동작 |
| `platform/user-request-trigger` | `trigger` | 앱 대화 사용자 요청 Trigger (`OD-142`) | 회수 목록 미수신 시에도 정상 동작 |
| `platform/app-chat-channel` | `channel` | 앱 대화·SSE 응답 Channel (`F-702`) | 회수 목록 미수신 시에도 정상 동작 |
| `platform/safe-web-read` | `tool` | `CP-25` `web_read` 안전 웹 읽기 Tool (`F-520`) | 회수 목록 미수신 시에도 정상 동작 |

단, 공식 회수 목록을 수신하는 설치본에서 회수 목록에 기본 Block 다이제스트가 오르면 즉시 실행을 멈춘다(`OD-145`).

#### 설치본 로컬 평가 (`F-670`, `F-671`, `OD-132`)

- 평가는 `inst.rating`(`E-90`)에 설치본 단위로만 저장하며 외부 마켓 서버로 전송하지 않는다.
- 자격 검사: `CP-12` 사용량 통계 읽기 함수로 해당 계정이 해당 Plugin 버전을 1회 이상 실제 실행했는지 확인한다.
- 후기 본문은 저장 전 `guard` `GP-9` 검사를 통과해야 하며, 표출 시 평가 건수가 10건 미만이면 `low_sample_badge: true`(`"평가가 아직 적어요"`)를 내려준다(`ux-concept.md` UX-S-07).

### 3.3 소유 테이블과 PG 역할 (`CP-29`)

| 테이블 | 엔티티 | 범위 | 암호화 키 | PG 역할 권한 |
|---|---|---|---|---|
| `inst.market_connection` | `E-84` | 설치본 | 평문(호스트 암호화) | `core`(S,I,U,D) |
| `market.plugin` | `E-85` | 마켓 운영 | 평문(호스트 암호화) | `core`(S,I,U,D) |
| `market.plugin_version` | `E-86` | 마켓 운영 | 평문(호스트 암호화) | `core`(S,I,U,D) |
| `market.listing` | `E-88` | 마켓 운영 | 평문(호스트 암호화) | `core`(S,I,U,D) |
| `market.publisher_profile` | `E-89` | 마켓 운영 | 평문(호스트 암호화) | `core`(S,I,U,D) |
| `inst.rating` | `E-90` | 설치본 | 평문(`data-protection.md` 6.8절) | `core`(S,I,U,D) |
| `market.revocation_record` | `E-96` | 마켓 운영 | 평문(추가 전용) | `core`(S,I) |

---

## 4. CP-30 자동 검증 엔진 (`core` + 릴리스 검증 CLI)

### 4.1 Go 패키지 구조

```text
internal/roles/core/internal/verification/
  engine.go                   # 3단계 검증 오케스트레이터 및 E-87 Verification Report 생성(F-627)
  stage1_static.go            # F-623 정적 manifest 검사, OD-94, OD-132 고위험 거부, SBOM 검증
  typosquat.go                # OD-153 정규화·혼동 문자(confusable)·편집 거리 사칭 탐지기
  stage2_text.go              # F-624 GP-9 프롬프트·설명·권한 불일치 검사
  stage3_dynamic.go           # F-625 CP-25 plugin_check 동적 샌드박스 검사 및 합성 카나리 시험
  store.go                    # CP-05 기반 E-87, E-93, E-94, E-95, E-97, market.plugin_report_c3_value 저장소
```

### 4.2 인터페이스 시그니처와 3단계 검증 규칙

```go
package verification

import (
	"context"

	"github.com/0xmhha/duckduck/internal/lib/ids"
	"github.com/0xmhha/duckduck/sdk/manifest"
)

type VerifyInput struct {
	MarketKind            string   // "official" | "custom"
	MarketName            string
	PluginVersionID       ids.PluginVersionID
	PackageArchivePath    string
	ExpectedDigest        [32]byte
	SignatureVerified     bool
	OfficialPluginIDs     []string // OD-153 공식 목록 이름 비교용
	OfficialDisplayNames  []string
	WorkspaceInstalledIDs []string // OD-153 워크스페이스 내 타 마켓 설치 이름(값으로만 전달)
	WorkspaceDisplayNames []string
}

type StageOutcome struct {
	Stage      string   `json:"stage"`  // "static" | "text_gp9" | "dynamic_sandbox"
	Status     string   `json:"status"` // "pass" | "fail" | "skipped"
	Findings   []Finding `json:"findings"`
	DurationMs int64    `json:"duration_ms"`
}

type Finding struct {
	Code     string `json:"code"`     // 예: "OD94_GUARD_NETWORK", "OD132_CUSTOM_HIGH_RISK", "OD153_TYPOSQUAT"
	Severity string `json:"severity"` // "reject" | "warn"
	Field    string `json:"field"`
	Message  string `json:"message"`
}

type Report struct {
	ReportID       ids.VerificationReportID
	Passed         bool
	Stages         []StageOutcome
	ListingSummary string
	ReportDigest   [32]byte // jcs-nfc-sha256-v1(report)
}

type Engine interface {
	VerifyPackage(ctx context.Context, in VerifyInput) (Report, error)
	CheckTyposquat(candidateID, candidateName string, existingIDs, existingNames []string) []Finding
}
```

#### 3단계 검증 상세 규칙

| 단계 | 기능 ID | 검사 항목 및 반려 조건 (Fail-Closed) |
|---|---|---|
| **1단계: 정적 검사** | `F-623` | 1) `sdk/manifest.Validate` 스키마·필수 칸 검증 및 `ExpectedDigest` 일치 확인.<br>2) CycloneDX JSON SBOM 존재·형식·해시(`SBOMDigest`) 검증(`OD-157`, `ADR-045`).<br>3) **`OD-94` 규칙**: `BlockKind == "guard"`인 Block이 포함된 Plugin이 `permissions.network_hosts`를 1개 이상 선언하면 무조건 반려(`OD94_GUARD_NETWORK`).<br>4) **`OD-132`/`OD-57` 고위험 종류 반려**: 사용자 지정 마켓(`custom`)에서 다음 7종 중 하나라도 선언하면 무조건 설치 거부(`OD132_CUSTOM_HIGH_RISK`): (a) `guard` kind Block, (b) `payment_agency: true`, (c) `browser_session` 연결, (d) `public_service: true`, (e) `data_grade_cap == "D-C3"`, (f) 와일드카드 도메인(`*`), (g) 정책 완화 포함 Policy. (M0에서는 `F-626` 사람 검토 부재로 공식 마켓도 동일 반려 `OD-112`).<br>5) **`SR-67`/`OD-140`**: 자동화 차단 우회·CAPTCHA 풀이 선언 반려.<br>6) **`OD-153` 사칭·타이포스쿼팅 검사**: Unicode NFKC + 혼동 문자(homoglyph, 예: `0`/`o`, `1`/`l`/`I`, 키릴 유사 문자) 정규화 후 Damerau-Levenshtein 거리 <= 2 또는 접두·접미 위장 탐지. 공식 Plugin과 동일 ID·유사 이름이면 거부하고, 대상 workspace에 이미 설치된 **다른 마켓** Plugin과 유사해도 거부한다(같은 마켓 동일 Plugin의 신규 버전은 통과). |
| **2단계: 글·프롬프트 검사** | `F-624` | `manifest.Description`, `FlowSummary`, 각 `ToolDecl.Description`, `InputSchema` 설명 문자열, `ListingCopy`를 모두 `guard` `GP-9`(`OD-58`)로 전송한다. 숨은 prompt injection 지시(`TH-23`, `SR-37`), 하드코딩된 Secret, 개인정보, 자리표시자 모양(`{{pii:...}}`, `OD-131`)이 탐지되면 반려한다. |
| **3단계: 동적 샌드박스 검사** | `F-625` | `runtime.kind == "container"` 또는 실행 검증이 필요한 경우 `CP-25`의 `plugin_check` 프로파일(`F-541`)에서 기동한다. 먼저 `E-83` 격리 상태를 확인해 `no_isolation`이면 즉시 거부한다(`OD-65`, `OD-132`). `CP-30`이 검사마다 생성한 합성 카나리 문자열을 주입해 (a) MCP stdio 핸드셰이크 및 퍼징 내성, (b) 선언하지 않은 Tool 노출 여부(`SR-34`), (c) 선언 외 호스트 Egress 시도, (d) 카나리 외부 반출 시도, (e) 자원 폭주 여부를 판정한다. |

모든 검증 결과는 `market.verification_report`(`E-87`, 주인 `CP-30`, `architecture.md` 3.4절)에 `report_digest`(SHA-256)와 평이한 한국어 요약(`listing_summary`)으로 영구 기록한다(`F-627`).

### 4.3 소유 테이블과 PG 역할 (`CP-30`)

| 테이블 | 엔티티 | 범위 | 암호화 키 | PG 역할 권한 |
|---|---|---|---|---|
| `market.verification_report` | `E-87` | 마켓 운영 | 평문(호스트 암호화) | `core`(S,I,U,D) |
| `market.namespace_verification` | `E-93` | 마켓 운영 | 평문(호스트 암호화) | `core`(S,I,U,D) |
| `market.plugin_report` | `E-94` | 마켓 운영 | 마켓 운영 데이터 키 | `core`(S,I,U,D) |
| `market.human_review` | `E-95` | 마켓 운영 | 평문(호스트 암호화) | `core`(S,I,U,D) |
| `inst.rating_manipulation_signal` | `E-97` | 설치본 | 설치본 데이터 키 | `core`(S,I,U,D), `retention`(s,D,M) |
| `market.plugin_report_c3_value` | `E-118` | 마켓 운영 | 마켓 운영 데이터 키 | `core`(S,I,U,D) |

---

## 5. CP-28 Plugin 설치, 동의, 회수 (`core`)

### 5.1 Go 패키지 구조

```text
internal/contracts/coreinternal/
  plugincheck.go              # engine CP-27 전용 Plugin 실행 확인 계약(ADR-005 결정 6)

internal/roles/core/internal/plugininstall/
  install.go                  # F-650 workspace 설치, 호환성·E-83·OD-153 검사, 버전/다이제스트 고정
  consent.go                  # F-651 에이전트별 권한 동의, 동의 철회, NOTIFY 발송
  update.go                   # F-660 버전 업데이트, 권한 확대 비교 및 재동의 흐름(OD-14)
  revocation.go               # F-661 회수 전파, OD-60 에이전트 일시 정지 판정, 다이제스트 회수(OD-140)
  uninstall.go                # F-652 제거 및 E-98 저장 영역 정리(OD-59)
  exec_check_server.go        # F-610 CheckPluginExecution RPC 구현
  store.go                    # CP-05 기반 app.plugin_install(E-91), app.plugin_consent(E-92) 저장소
```

### 5.2 인터페이스 시그니처 (`F-650`, `F-651`, `F-660`, `F-661`, `F-610`)

```go
package plugininstall

import (
	"context"
	"time"

	"github.com/0xmhha/duckduck/internal/lib/ids"
)

type InstallInput struct {
	WorkspaceID     ids.WorkspaceID
	ActorID         ids.AccountID
	MarketID        ids.MarketID
	PluginVersionID ids.PluginVersionID
}

type ConsentInput struct {
	WorkspaceID             ids.WorkspaceID
	AgentID                 ids.AgentID
	PluginInstallID         ids.PluginInstallID
	ActorID                 ids.AccountID
	GrantedOptionalScopes   []string
	PermissionSummaryDigest [32]byte // 사용자가 화면에서 확인한 요약의 해시와 일치해야 함
}

type RevocationState string

const (
	RevokeActive     RevocationState = "published"
	RevokeDeprecated RevocationState = "deprecated"
	RevokeSuspended  RevocationState = "suspended" // 화면 표기: "잠시 사용 중지"(OD-140)
	RevokeRevoked    RevocationState = "revoked"
)

// ExecCheckRequest는 engine CP-27이 Tool 호출마다 보내는 F-610 실행 확인 요청이다(ADR-005 결정 6).
type ExecCheckRequest struct {
	WorkspaceID     ids.WorkspaceID
	AgentID         ids.AgentID
	AgentRevisionID ids.AgentRevisionID
	PluginID        string
	MarketName      string
	Version         string
	PackageDigest   [32]byte
	ToolName        string
}

type ExecCheckResponse struct {
	Allowed                  bool
	DenyReason               string          // "" | "revoked" | "suspended" | "revocation_list_stale" | "digest_mismatch" | "consent_missing" | "no_isolation"
	RevocationState          RevocationState
	RevocationReasonCategory string          // "security" | "rights" | "not_working" | "author_request"
	RevocationFetchedAt      time.Time
	IsBundledPlatformBlock   bool            // OD-145 망 분리 기본 Block 예외 판정용
	GrantedScopes            []string
	CheckedAt                time.Time
}

type Service interface {
	Install(ctx context.Context, in InstallInput) (PluginInstall, error)
	Uninstall(ctx context.Context, wsID ids.WorkspaceID, installID ids.PluginInstallID, actorID ids.AccountID) error
	GrantConsent(ctx context.Context, in ConsentInput) (PluginConsent, error)
	RevokeConsent(ctx context.Context, wsID ids.WorkspaceID, agentID ids.AgentID, installID ids.PluginInstallID, actorID ids.AccountID) error
	CheckUpdate(ctx context.Context, wsID ids.WorkspaceID, installID ids.PluginInstallID, targetVersionID ids.PluginVersionID) (UpdatePlan, error)
	ApplyRevocationSync(ctx context.Context, changedDigests [][32]byte, changedVersionIDs []ids.PluginVersionID) (RevocationImpact, error)
	CheckPluginExecution(ctx context.Context, req ExecCheckRequest) (ExecCheckResponse, error)
}
```

### 5.3 핵심 동작 계약

1. **설치 (`F-650`, `OD-14`, `OD-65`, `OD-132`, `OD-153`)**:
   - `CP-25` 읽기 계약으로 `E-83` 격리 상태를 조회한다. `runtime.kind == "container"` 또는 사용자 지정 마켓 Plugin인데 `E-83.status == "no_isolation"`이면 설치를 거부한다(`ERR_ISOLATION_REQUIRED`).
   - 사용자 지정 마켓 Plugin이면 `CP-30.VerifyPackage`를 설치본 내에서 즉시 실행해 3단계 모두 `pass`일 때만 설치한다. 공식 마켓 Plugin은 서명된 `E-87` 통과 리포트와 `published` 상태를 확인한다.
   - `app.plugin_install`(`E-91`)에 `plugin_version_id`와 `package_digest`(SHA-256)를 불변 고정 저장한다(`DP-02`). 설치만으로는 어떤 에이전트에도 권한이 부여되지 않는다(`OD-14`).
2. **에이전트별 세분화 동의 (`F-651`) 및 권한 증가 재동의 (`F-660`, `OD-14`)**:
   - 에이전트 조립에 Block을 꽂거나 활성화하려면 해당 `(agent_id, plugin_install_id)`에 대한 `app.plugin_consent`(`E-92`)가 필수다. 선택 권한을 끈 채 동의하면 해당 선택 권한을 요구하는 Tool 호출만 `CP-27` 실행 확인에서 거부된다.
   - 업데이트 시 `ComparePermissions(oldManifest, newManifest)`가 아래 중 하나라도 증가를 감지하면 **자동 업데이트를 금지**하고 `plugin_reconsent_request` 알림을 생성한다(`SR-36`, `TH-24`).
     - `network_hosts`에 새 호스트 추가
     - `data_grade_cap` 상향
     - 새 `secrets` 참조 추가 또는 `connections.available_scopes` 확대
     - 새 `ToolDecl` 추가 또는 기존 Tool의 `risk_tier` 상향(`read -> reversible_write -> irreversible_write`) 또는 `max_autonomy_level` 상향
   - 권한이 동일하거나 축소된 수정 판이고 버전 상태가 `published`일 때만 자동 업데이트를 허용한다(`OD-14`).
   - 사용자 지정 마켓이 관리자에 의해 제거되면 해당 마켓 출처의 모든 설치 Plugin을 `suspended` 상태로 전환한다(`OD-140`).
3. **회수 전파 및 에이전트 중단 기준 (`F-661`, `QA-13`, `OD-60`, `OD-140`, `OD-142`)**:
   - 공식 회수 목록(`E-96`)은 **버전 ID 단위**와 **패키지 SHA-256 다이제스트 단위**를 모두 지원해, 공식에서 회수된 악성 패키지가 사용자 지정 마켓에 재업로드되어도 차단한다(`OD-140`).
   - 회수 상태가 `suspended` 또는 `revoked`로 기록되면 동일 DB 트랜잭션에서 `NOTIFY duckduck_plugin_invalidation, '{"kind":"revocation","digest":"..."}'`를 발행한다(`ADR-008` 결정 8, `OD-160`). `engine`의 `CP-27`은 30초 실행 확인 캐시를 즉시 파기한다.
   - **`OD-60` 에이전트 안전 중단 판정**: 회수·중지된 Plugin의 Block을 현재 `live` revision에 사용 중인 에이전트를 조회해 다음 규칙을 적용한다.
     - 해당 Block이 `trigger`, `think`(`model`), `respond`(`channel`) Slot의 **유일한** Block이거나, **`guard` kind Block**이거나, 조이는 Policy를 제공한 경우: 에이전트를 즉시 **일시 정지(`paused`)** 하고 `agent_stopped_plugin_revoked` **긴급** 알림을 발송한다(가드가 줄어든 상태로 몰래 계속 실행 금지, `OD-14`).
     - `act` Slot의 여러 `tool` Block 중 하나인 경우: 해당 Tool Block만 비활성화하고 `running_without_revoked_tool` **보통** 알림을 발송한다.
   - **실행 확인 신선도 (`F-610`, `QA-13`, `OD-145`)**: 마켓에서 설치한 Plugin에 대해 `now - RevocationFetchedAt > 5m`이고 관리자가 망 분리 회수 비활성화를 명시 설정하지 않았으면 `Allowed = false`(`revocation_list_stale`)로 fail-closed 거부한다.
4. **제거와 데이터 정리 (`F-652`, `OD-59`)**:
   - Plugin 제거 시 `E-92` 동의, `E-91` 설치 기록, 그리고 `CP-27`이 소유한 `app.plugin_storage_item`(`E-98`)을 삭제 조정자(`CP-13`)를 통해 일괄 삭제하고 `D-94` 장부에 기록한다.

### 5.4 소유 테이블과 PG 역할 (`CP-28`)

| 테이블 | 엔티티 | 범위 | 암호화 키 | PG 역할 권한 |
|---|---|---|---|---|
| `app.plugin_install` | `E-91` | workspace | `E-18` workspace 데이터 키 | `core`(S,I,U,D), `retention`(s,D,M) |
| `app.plugin_consent` | `E-92` | agent | `E-18` workspace 데이터 키 | `core`(S,I,U,D), `retention`(s,D,M) |

---

## 6. 실패 계약 요약 (Fail-Closed)

| 오류 코드 | 발생 CP | 조건 | 시스템 반응 |
|---|---|---|---|
| `ERR_MANIFEST_INVALID` | `CP-31` | JSON Schema 또는 F-601~F-605 규칙 위반 | 접수·설치 거부, 상세 필드 오류 목록 반환 |
| `ERR_CATALOG_SIGNATURE_INVALID` | `CP-29` | Ed25519 서명 불일치 또는 키 지문 불일치 | 카탈로그 폐기, `market_catalog_verification_failed` 알림 |
| `ERR_CATALOG_ROLLBACK_DETECTED` | `CP-29` | `catalog.edition < last_list_edition` | 카탈로그 폐기, 보안 감사 사건 기록(`QA-14`) |
| `ERR_CATALOG_EXPIRED` | `CP-29` | `now >= catalog.expires_at` | 신규 설치 차단, 목록 재동기화 안내 |
| `ERR_PACKAGE_DIGEST_MISMATCH` | `CP-29` | 다운로드 패키지 SHA-256 불일치 | 파일 즉시 삭제, `plugin_signature_mismatch` 긴급 알림 |
| `ERR_CUSTOM_MARKET_HIGH_RISK` | `CP-30` | 사용자 지정 마켓 Plugin이 `OD-132`/`OD-57` 7종 해당 | 설치 무조건 거부, `E-87` 반려 보고서 저장 |
| `ERR_GUARD_NETWORK_FORBIDDEN` | `CP-30` | `guard` Block Plugin이 `network_hosts` 선언(`OD-94`) | 정적 검사 즉시 반려 |
| `ERR_PLUGIN_TYPOSQUAT` | `CP-30` | 공식 또는 workspace 내 타 마켓 Plugin과 사칭·유사 이름(`OD-153`) | 설치 거부 및 충돌 이름 안내 |
| `ERR_ISOLATION_REQUIRED` | `CP-28` | `E-83 == no_isolation`에서 `container`/커스텀 마켓 설치(`OD-65`) | 설치 차단 |
| `ERR_RECONSENT_REQUIRED` | `CP-28` | 업데이트에서 권한 증가 감지(`OD-14`) | 자동 업데이트 보류, `plugin_reconsent_request` 발송 |
| `ERR_EXEC_CHECK_DENIED` | `CP-28` | 회수·중지·5분 초과 회수 목록·동의 부재·다이제스트 불일치 | `Allowed=false`, `CP-27` 실행 0건(`QA-13`) |

---

## 7. 요구사항·보안·품질 추적 표

| 항목 | 덮는 구성 요소 | 구현 메커니즘 |
|---|---|---|
| `QA-13` (회수 5분 내 즉시 차단) | `CP-28`, `CP-29` (+ `CP-27`) | 5분 TTL 회수 목록 + `NOTIFY` 캐시 즉시 무효화 + 다이제스트 단위 회수 |
| `QA-14` (마켓 목록 바꿔치기 0건) | `CP-29` | Ed25519 서명 + 단조 `edition` 롤백 차단 + 만료 시각 + SHA-256 다이제스트 |
| `SR-34`, `SR-36`, `SR-37`, `SR-39`~`SR-43` | `CP-28`, `CP-29`, `CP-30`, `CP-31` | manifest 검증, 권한 증가 재동의, `GP-9` 설명 검사, SBOM, 사칭 차단 |
| `DP-02`, `DP-09`, `DP-24` | `CP-28`, `CP-30` | `E-91`/`E-92` workspace DEK 봉투 암호화, `E-98` workspace+Plugin 분리 |
| `ADR-013`, `ADR-041`, `ADR-045` | `CP-31`, `CP-30` | Apache-2.0 디렉터리 물리 분리, `go list` 무의존 검사, CycloneDX JSON SBOM |

---

## 8. 검증 시험 계획

1. **`TestApacheBoundaryZeroCoreImport` (`ADR-013`, `OD-171`)**: `spec/`, `sdk/`, `clients/` 각각에서 `GOWORK=off go list -deps -test -json ./...`를 실행해 핵심 모듈 import 0건과 모든 파일 `SPDX-License-Identifier: Apache-2.0` 헤더 존재를 검증한다.
2. **`TestCatalogAntiRollbackAndDigest` (`QA-14`)**: 변조 서명, 낮은 판 번호(`edition-1`), 만료 카탈로그, 1바이트 변조 패키지를 각각 주입해 수용 건수 0건을 검증한다.
3. **`TestStaticVerificationRules` (`F-623`, `OD-94`, `OD-132`, `OD-153`)**: 네트워크 선언 `guard` Block 반려, 커스텀 마켓 7종 고위험 Plugin 반려, 공식 이름 유사(`0`/`o` 치환) 및 workspace 내 타 마켓 유사 이름 반려, 반대로 다른 workspace 설치 이름이 충돌 정보를 누출하지 않음을 검증한다.
4. **`TestTextAndDynamicVerification` (`F-624`, `F-625`, `F-627`)**: 숨은 지시가 포함된 Tool 설명이 `GP-9`에서 반려되는지, 미선언 호스트로 합성 카나리를 송출하려는 시험용 `container` Plugin이 `plugin_check` 동적 검사에서 반려되고 `E-87` 리포트가 저장되는지 확인한다.
5. **`TestConsentAndReconsentOnPermissionIncrease` (`OD-14`, `F-651`, `F-660`)**: 권한 불변 패치 업데이트는 자동 적용되고, 새 호스트·새 쓰기 Tool이 추가된 업데이트는 자동 적용이 중단되며 재동의 전까지 구 버전 다이제스트로만 실행되는지 확인한다.
6. **`TestRevocationPropagationAndAgentPause` (`QA-13`, `OD-60`, `OD-140`, `OD-145`)**: 공식 회수 목록에 패키지 SHA-256 다이제스트가 등록되면 다른 커스텀 마켓에서 설치한 동일 패키지도 차단되고, `guard` Block 제공 Plugin 회수 시 에이전트가 즉시 `paused` 상태로 전환되며 `agent_stopped_plugin_revoked` 긴급 알림이 발행되는지 검증한다. 망 분리 기본 플랫폼 Block 5종이 회수 목록 미수신 상태에서도 정상 동작하는지 확인한다.
7. **`TestMCPStdioFuzzing` (`ADR-005` 확인 방법 4)**: 깨진 JSON, 5 MiB 초과 라인, stdout 비프로토콜 잡음을 내는 모의 MCP 서버에 대해 `sdk/mcpstdio` 클라이언트가 패닉 없이 호출 실패만 반환하는지 검증한다.
